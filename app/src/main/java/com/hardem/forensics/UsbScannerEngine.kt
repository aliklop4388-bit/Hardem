package com.hardem.forensics

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.atomic.AtomicBoolean

class UsbScannerEngine(
    private val usbManager: UsbManager,
    private val outputDir: File
) {

    class Signature(
        val ext: String,
        val label: String,
        val header: ByteArray,
        val footer: ByteArray? = null,
        val maxBytes: Int = 10 * 1024 * 1024
    ) {
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Signature) return false
            return ext == other.ext &&
                label == other.label &&
                maxBytes == other.maxBytes &&
                header.contentEquals(other.header) &&
                footer.contentEquals(other.footer)
        }

        override fun hashCode(): Int {
            var result = ext.hashCode()
            result = 31 * result + label.hashCode()
            result = 31 * result + maxBytes
            result = 31 * result + header.contentHashCode()
            result = 31 * result + (footer?.contentHashCode() ?: 0)
            return result
        }
    }

    data class RecoveredFile(
        val name: String,
        val ext: String,
        val sector: Long,
        val offsetHex: String,
        val sizeBytes: Long,
        val file: File
    )

    interface Listener {
        fun onLog(line: String, isMatch: Boolean = false)
        fun onProgress(scannedSectors: Long, totalSectors: Long, speedMbPerSec: Double)
        fun onFileRecovered(item: RecoveredFile)
        fun onFinished(totalFound: Int)
        fun onError(message: String)
    }

    private data class ActiveCarve(
        val sig: Signature,
        val startSector: Long,
        val offsetHex: String,
        val fileName: String,
        val outFile: File,
        val stream: FileOutputStream,
        var writtenBytes: Int = 0,
        var tailMatchIdx: Int = 0
    )

    private val isRunning = AtomicBoolean(false)

    private val signatures = listOf(
        Signature(
            ext = "jpg",
            label = "JPEG",
            header = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()),
            footer = byteArrayOf(0xFF.toByte(), 0xD9.toByte()),
            maxBytes = 8 * 1024 * 1024
        ),
        Signature(
            ext = "png",
            label = "PNG",
            header = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A),
            footer = byteArrayOf(0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(), 0x42, 0x60, 0x82.toByte()),
            maxBytes = 8 * 1024 * 1024
        ),
        Signature(
            ext = "pdf",
            label = "PDF",
            header = byteArrayOf(0x25, 0x50, 0x44, 0x46, 0x2D),
            footer = byteArrayOf(0x25, 0x25, 0x45, 0x4F, 0x46),
            maxBytes = 15 * 1024 * 1024
        ),
        Signature(
            ext = "zip",
            label = "ZIP",
            header = byteArrayOf(0x50, 0x4B, 0x03, 0x04),
            footer = null,
            maxBytes = 20 * 1024 * 1024
        ),
        Signature(
            ext = "mp4",
            label = "MP4",
            header = byteArrayOf(0x66, 0x74, 0x79, 0x70),
            footer = null,
            maxBytes = 25 * 1024 * 1024
        )
    )

    fun stop() {
        isRunning.set(false)
    }

    suspend fun startRawScan(device: UsbDevice, listener: Listener) = withContext(Dispatchers.IO) {
        if (!outputDir.exists() && !outputDir.mkdirs()) {
            listener.onError("تعذر إنشاء مجلد الإخراج: ${outputDir.absolutePath}")
            return@withContext
        }

        val targetInterface = findMassStorageInterface(device)
        if (targetInterface == null) {
            listener.onError("لم يتم العثور على واجهة تخزين USB Mass Storage متوافقة.")
            return@withContext
        }

        val (inEp, outEp) = findBulkEndpoints(targetInterface)
        if (inEp == null || outEp == null) {
            listener.onError("تعذر الوصول إلى نقاط الاتصال (Bulk Endpoints) للجهاز.")
            return@withContext
        }

        val connection = usbManager.openDevice(device)
        if (connection == null) {
            listener.onError("لم يتم منح صلاحية الوصول إلى جهاز USB.")
            return@withContext
        }

        var interfaceClaimed = false
        var activeCarve: ActiveCarve? = null
        var recoveredCount = 0

        try {
            interfaceClaimed = connection.claimInterface(targetInterface, true)
            if (!interfaceClaimed) {
                listener.onError("فشل حجز واجهة USB.")
                return@withContext
            }

            isRunning.set(true)
            var tagCounter = 1
            var consecutiveReadErrors = 0
            var totalBytesRead = 0L

            listener.onLog("SYS.HARDEM :: INITIALIZING STRICT READ-ONLY LOCK...", false)
            listener.onLog(
                "USB_EP :: IN=0x${inEp.address.toString(16)} (${inEp.maxPacketSize}B) | OUT=0x${outEp.address.toString(16)} (${outEp.maxPacketSize}B)",
                false
            )

            val capInfo = readCapacity(connection, inEp, outEp, nextTag(tagCounter++), listener)
            if (capInfo == null) {
                listener.onError("تعذر قراءة سعة القطاعات الخام من الفلاشة.")
                return@withContext
            }

            val totalSectors = capInfo.first
            val sectorSize = capInfo.second
            if (totalSectors <= 0L || sectorSize <= 0) {
                listener.onError("بيانات سعة غير صالحة.")
                return@withContext
            }

            val totalBytes = totalSectors * sectorSize.toLong()
            listener.onLog(
                "TARGET LOCKED :: SECTORS=$totalSectors | BLOCK=${sectorSize}B | SIZE=${totalBytes / (1024 * 1024)}MB",
                false
            )
            listener.onLog("WRITE_BLOCK: ACTIVE [0x00 WRITE COMMANDS ALLOWED]", false)

            val chunkSectors = 64
            val buffer = ByteArray(chunkSectors * sectorSize)
            val startTime = System.currentTimeMillis()
            var sector = 0L

            while (isRunning.get() && sector < totalSectors) {
                val count = minOf(chunkSectors.toLong(), totalSectors - sector).toInt()
                val tag = nextTag(tagCounter++)
                val readLen = readSectors(
                    conn = connection,
                    inEp = inEp,
                    outEp = outEp,
                    tag = tag,
                    lba = sector,
                    count = count,
                    sectorSize = sectorSize,
                    dest = buffer,
                    listener = listener
                )

                if (readLen <= 0) {
                    consecutiveReadErrors++
                    if (consecutiveReadErrors == 1 || consecutiveReadErrors % 32 == 0) {
                        val hexAddr = "0x%08X".format(sector * sectorSize)
                        listener.onLog(
                            "$hexAddr :: BAD_SECTOR / IO_ERR (#$consecutiveReadErrors) AT LBA=$sector",
                            false
                        )
                    }
                    sector += count
                    val elapsedSec = maxOf((System.currentTimeMillis() - startTime) / 1000.0, 0.1)
                    val speedMb = totalBytesRead / (1024.0 * 1024.0) / elapsedSec
                    listener.onProgress(sector, totalSectors, speedMb)

                    if (consecutiveReadErrors >= 256 && totalBytesRead == 0L) {
                        listener.onError("توقف القراءة: فشل متكرر في قراءة القطاعات.")
                        return@withContext
                    }
                    continue
                }

                consecutiveReadErrors = 0
                totalBytesRead += readLen

                activeCarve = processChunk(
                    buffer = buffer,
                    validLen = readLen,
                    baseSector = sector,
                    sectorSize = sectorSize,
                    currentCarve = activeCarve,
                    nextIndexProvider = { recoveredCount + 1 },
                    onCarveFinished = { item ->
                        recoveredCount++
                        listener.onFileRecovered(item)
                    },
                    listener = listener
                )

                if (sector % (chunkSectors * 32L) == 0L) {
                    val hexAddr = "0x%08X".format(sector * sectorSize)
                    listener.onLog("$hexAddr :: RAW SCAN [OK] -> SECTOR #$sector", false)
                }

                sector += count

                val elapsedSec = maxOf((System.currentTimeMillis() - startTime) / 1000.0, 0.1)
                val speedMb = totalBytesRead / (1024.0 * 1024.0) / elapsedSec
                listener.onProgress(sector, totalSectors, speedMb)
            }

            activeCarve?.let { carve ->
                val finished = finalizeCarve(carve)
                recoveredCount++
                listener.onFileRecovered(finished)
            }

            listener.onLog("SCAN COMPLETE :: RECOVERED $recoveredCount ARTIFACTS.", false)
            listener.onFinished(recoveredCount)
        } catch (e: Exception) {
            listener.onError("خطأ أثناء الفحص الخام: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            isRunning.set(false)
            activeCarve?.let {
                try {
                    it.stream.flush()
                    it.stream.close()
                } catch (_: Exception) {
                }
            }
            if (interfaceClaimed) {
                try {
                    connection.releaseInterface(targetInterface)
                } catch (_: Exception) {
                }
            }
            try {
                connection.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun processChunk(
        buffer: ByteArray,
        validLen: Int,
        baseSector: Long,
        sectorSize: Int,
        currentCarve: ActiveCarve?,
        nextIndexProvider: () -> Int,
        onCarveFinished: (RecoveredFile) -> Unit,
        listener: Listener
    ): ActiveCarve? {
        var carve = currentCarve
        var pos = 0

        while (pos < validLen) {
            if (carve != null) {
                val remainingCap = carve.sig.maxBytes - carve.writtenBytes
                if (remainingCap <= 0) {
                    onCarveFinished(finalizeCarve(carve))
                    carve = null
                    continue
                }

                val avail = validLen - pos
                val toWrite = minOf(avail, remainingCap)
                val footer = carve.sig.footer

                if (footer != null && footer.isNotEmpty()) {
                    var matchedEnd = -1
                    var idx = 0
                    while (idx < toWrite) {
                        val b = buffer[pos + idx]
                        if (b == footer[carve.tailMatchIdx]) {
                            carve.tailMatchIdx++
                            if (carve.tailMatchIdx == footer.size) {
                                matchedEnd = pos + idx + 1
                                break
                            }
                        } else {
                            carve.tailMatchIdx = if (b == footer[0]) 1 else 0
                        }
                        idx++
                    }

                    if (matchedEnd != -1) {
                        val writeLen = matchedEnd - pos
                        carve.stream.write(buffer, pos, writeLen)
                        carve.writtenBytes += writeLen
                        pos = matchedEnd
                        onCarveFinished(finalizeCarve(carve))
                        carve = null
                        continue
                    }
                }

                carve.stream.write(buffer, pos, toWrite)
                carve.writtenBytes += toWrite
                pos += toWrite
                continue
            }

            if (pos % sectorSize != 0) {
                pos += (sectorSize - (pos % sectorSize)).coerceAtMost(validLen - pos)
                continue
            }

            val matchedSig = findHeaderAt(buffer, pos, validLen)
            if (matchedSig != null) {
                val sector = baseSector + (pos / sectorSize)
                val offsetHex = "0x%08X".format(sector * sectorSize)
                val idx = nextIndexProvider()
                val fileName = "HARDEM_%04d_S%d.%s".format(idx, sector, matchedSig.ext)
                val outFile = File(outputDir, fileName)
                val fos = FileOutputStream(outFile)

                val hexHeader = matchedSig.header.joinToString(" ") { "%02X".format(it) }
                listener.onLog("$offsetHex :: $hexHeader -> [${matchedSig.label}] CARVING // $fileName", true)

                carve = ActiveCarve(
                    sig = matchedSig,
                    startSector = sector,
                    offsetHex = offsetHex,
                    fileName = fileName,
                    outFile = outFile,
                    stream = fos
                )
                continue
            }

            pos += sectorSize
        }

        return carve
    }

    private fun finalizeCarve(carve: ActiveCarve): RecoveredFile {
        carve.stream.flush()
        carve.stream.close()
        val actualSize = carve.outFile.length().coerceAtLeast(carve.writtenBytes.toLong())
        return RecoveredFile(
            name = carve.fileName,
            ext = carve.sig.ext,
            sector = carve.startSector,
            offsetHex = carve.offsetHex,
            sizeBytes = actualSize,
            file = carve.outFile
        )
    }

    private fun findHeaderAt(data: ByteArray, offset: Int, validLen: Int): Signature? {
        for (sig in signatures) {
            if (sig.ext == "mp4") {
                if (offset + 8 <= validLen && matchesAt(data, offset + 4, sig.header)) {
                    return sig
                }
            } else {
                if (offset + sig.header.size <= validLen && matchesAt(data, offset, sig.header)) {
                    return sig
                }
            }
        }
        return null
    }

    private fun matchesAt(data: ByteArray, offset: Int, pattern: ByteArray): Boolean {
        if (offset < 0 || offset + pattern.size > data.size) return false
        for (j in pattern.indices) {
            if (data[offset + j] != pattern[j]) return false
        }
        return true
    }

    private fun nextTag(counter: Int): Int {
        val v = counter and 0x7FFFFFFF
        return if (v == 0) 1 else v
    }

    private fun readCapacity(
        conn: UsbDeviceConnection,
        inEp: UsbEndpoint,
        outEp: UsbEndpoint,
        tag: Int,
        listener: Listener
    ): Pair<Long, Int>? {
        val cdb = ByteArray(10)
        cdb[0] = 0x25
        val cbw = buildCbw(tag, 8, 0x80.toByte(), 10, cdb)
        val sent = conn.bulkTransfer(outEp, cbw, cbw.size, 3000)
        if (sent < 0) {
            listener.onLog("SCSI_ERR :: READ_CAPACITY CBW failed ($sent)", false)
            return null
        }

        val data = ByteArray(8)
        val read = conn.bulkTransfer(inEp, data, data.size, 3000)
        val cswOk = readAndValidateCsw(conn, inEp, tag)

        if (read < 8 || !cswOk) {
            listener.onLog("SCSI_ERR :: READ_CAPACITY failed (read=$read, cswOk=$cswOk)", false)
            return null
        }
        val bb = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN)
        val lastLba = bb.int.toLong() and 0xFFFFFFFFL
        val blockSize = bb.int
        return Pair(lastLba + 1, if (blockSize > 0) blockSize else 512)
    }

    private fun readSectors(
        conn: UsbDeviceConnection,
        inEp: UsbEndpoint,
        outEp: UsbEndpoint,
        tag: Int,
        lba: Long,
        count: Int,
        sectorSize: Int,
        dest: ByteArray,
        listener: Listener
    ): Int {
        val byteLen = count * sectorSize
        if (dest.size < byteLen) return -1

        val cdb = ByteArray(10)
        cdb[0] = 0x28
        cdb[2] = ((lba shr 24) and 0xFF).toByte()
        cdb[3] = ((lba shr 16) and 0xFF).toByte()
        cdb[4] = ((lba shr 8) and 0xFF).toByte()
        cdb[5] = (lba and 0xFF).toByte()
        cdb[7] = ((count shr 8) and 0xFF).toByte()
        cdb[8] = (count and 0xFF).toByte()

        val cbw = buildCbw(tag, byteLen, 0x80.toByte(), 10, cdb)
        val sent = conn.bulkTransfer(outEp, cbw, cbw.size, 5000)
        if (sent < 0) {
            if (tag <= 5) listener.onLog("SCSI_ERR :: READ(10) CBW failed ($sent) at LBA=$lba", false)
            return -1
        }

        val read = conn.bulkTransfer(inEp, dest, byteLen, 8000)
        val cswOk = readAndValidateCsw(conn, inEp, tag)

        if (read < 0 || !cswOk) {
            if (tag <= 5) listener.onLog("SCSI_ERR :: READ(10) DATA failed (read=$read, cswOk=$cswOk) at LBA=$lba", false)
            return -1
        }
        return read
    }

    private fun readAndValidateCsw(
        conn: UsbDeviceConnection,
        inEp: UsbEndpoint,
        expectedTag: Int
    ): Boolean {
        val csw = ByteArray(13)
        val r = conn.bulkTransfer(inEp, csw, csw.size, 3000)
        if (r < 13) return false
        val bb = ByteBuffer.wrap(csw).order(ByteOrder.LITTLE_ENDIAN)
        val sig = bb.int
        val tag = bb.int
        bb.int
        val status = bb.get().toInt() and 0xFF
        return sig == 0x53425355 && tag == expectedTag && status == 0
    }

    private fun buildCbw(
        tag: Int,
        transferLength: Int,
        flags: Byte,
        cdbLength: Int,
        cdb: ByteArray
    ): ByteArray {
        val cbw = ByteBuffer.allocate(31).order(ByteOrder.LITTLE_ENDIAN)
        cbw.putInt(0x43425355)
        cbw.putInt(tag)
        cbw.putInt(transferLength)
        cbw.put(flags)
        cbw.put(0.toByte())
        cbw.put(cdbLength.toByte())
        cbw.put(cdb, 0, cdbLength)
        return cbw.array()
    }

    private fun findMassStorageInterface(device: UsbDevice): UsbInterface? {
        for (i in 0 until device.interfaceCount) {
            val intf = device.getInterface(i)
            if (intf.interfaceClass == UsbConstants.USB_CLASS_MASS_STORAGE) {
                return intf
            }
        }
        return null
    }

    private fun findBulkEndpoints(intf: UsbInterface): Pair<UsbEndpoint?, UsbEndpoint?> {
        var inEp: UsbEndpoint? = null
        var outEp: UsbEndpoint? = null
        for (i in 0 until intf.endpointCount) {
            val ep = intf.getEndpoint(i)
            if (ep.type == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                if (ep.direction == UsbConstants.USB_DIR_IN) inEp = ep
                else outEp = ep
            }
        }
        return Pair(inEp, outEp)
    }
}
