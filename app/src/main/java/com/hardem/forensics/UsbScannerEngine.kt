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

/**
 * Hardem Forensic Raw-Sector File Carving Engine
 * Mode: STRICT READ-ONLY (Zero write commands issued to USB media)
 * Developer: Bilal Shehadeh Abu Ali
 */
class UsbScannerEngine(
    private val usbManager: UsbManager,
    private val outputDir: File
) {

    data class Signature(
        val ext: String,
        val label: String,
        val header: ByteArray,
        val footer: ByteArray? = null,
        val maxBytes: Int = 10 * 1024 * 1024
    )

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
        if (!outputDir.exists()) outputDir.mkdirs()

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

        if (!connection.claimInterface(targetInterface, true)) {
            connection.close()
            listener.onError("فشل حجز واجهة USB.")
            return@withContext
        }

        isRunning.set(true)
        var tag = 1
        var recoveredCount = 0
        var consecutiveReadErrors = 0
        var totalBytesRead = 0L

        try {
            listener.onLog("SYS.HARDEM :: INITIALIZING STRICT READ-ONLY LOCK...", false)
            listener.onLog(
                "USB_EP :: IN=0x${inEp.address.toString(16)} (${inEp.maxPacketSize}B) | OUT=0x${outEp.address.toString(16)} (${outEp.maxPacketSize}B)",
                false
            )

            val capInfo = readCapacity(connection, inEp, outEp, tag++, listener)
            if (capInfo == null) {
                listener.onError("تعذر قراءة سعة القطاعات الخام من الفلاشة (READ_CAPACITY فشل).")
                return@withContext
            }

            val totalSectors = capInfo.first
            val sectorSize = capInfo.second
            val totalBytes = totalSectors * sectorSize.toLong()

            listener.onLog(
                "TARGET LOCKED :: SECTORS=$totalSectors | BLOCK=${sectorSize}B | SIZE=${totalBytes / (1024 * 1024)}MB",
                false
            )
            listener.onLog("WRITE_BLOCK: ACTIVE [0x00 WRITE COMMANDS ALLOWED]", false)

            // 8 sectors (4KB) per read pass improves compatibility on strict Android OTG controllers
            val chunkSectors = 8
            val bufferSize = chunkSectors * sectorSize
            val buffer = ByteArray(bufferSize)
            val startTime = System.currentTimeMillis()
            var sector = 0L

            while (isRunning.get() && sector < totalSectors) {
                val count = minOf(chunkSectors.toLong(), totalSectors - sector).toInt()
                val readLen = readSectors(
                    conn = connection,
                    inEp = inEp,
                    outEp = outEp,
                    tag = tag++,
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
                        listener.onError("توقف القراءة: فشل متكرر في قراءة القطاعات (تحقق من كابل/محول OTG أو تغذية الفلاشة).")
                        return@withContext
                    }
                    continue
                }

                consecutiveReadErrors = 0
                totalBytesRead += readLen

                val foundList = scanBufferForSignatures(
                    buffer = buffer,
                    validLen = readLen,
                    baseSector = sector,
                    sectorSize = sectorSize,
                    startIndex = recoveredCount + 1,
                    listener = listener
                )

                for (found in foundList) {
                    recoveredCount++
                    listener.onFileRecovered(found)
                }

                if (foundList.isEmpty() && sector % (chunkSectors * 64L) == 0L) {
                    val hexAddr = "0x%08X".format(sector * sectorSize)
                    listener.onLog("$hexAddr :: RAW SCAN [OK] -> SECTOR #$sector", false)
                }

                sector += count

                val elapsedSec = maxOf((System.currentTimeMillis() - startTime) / 1000.0, 0.1)
                val speedMb = totalBytesRead / (1024.0 * 1024.0) / elapsedSec
                listener.onProgress(sector, totalSectors, speedMb)
            }

            listener.onLog("SCAN COMPLETE :: RECOVERED $recoveredCount ARTIFACTS.", false)
            listener.onFinished(recoveredCount)
        } catch (e: Exception) {
            listener.onError("خطأ أثناء الفحص الخام: ${e.message}")
        } finally {
            isRunning.set(false)
            connection.releaseInterface(targetInterface)
            connection.close()
        }
    }

    private fun scanBufferForSignatures(
        buffer: ByteArray,
        validLen: Int,
        baseSector: Long,
        sectorSize: Int,
        startIndex: Int,
        listener: Listener
    ): List<RecoveredFile> {
        val results = mutableListOf<RecoveredFile>()
        var i = 0
        while (i <= validLen - 8) {
            var matched = false
            for (sig in signatures) {
                val matchOffset = if (sig.ext == "mp4") i + 4 else i
                if (matchOffset + sig.header.size <= validLen && matchesAt(buffer, matchOffset, sig.header)) {
                    val sector = baseSector + (i / sectorSize)
                    val offsetHex = "0x%08X".format(sector * sectorSize + (i % sectorSize))
                    val hexHeader = sig.header.joinToString(" ") { "%02X".format(it) }

                    val endIdx = findEndOfFile(buffer, i, validLen, sig)
                    val size = (endIdx - i).coerceAtLeast(512).coerceAtMost(validLen - i)
                    val idx = startIndex + results.size
                    val fileName = "HARDEM_%04d_S%d.%s".format(idx, sector, sig.ext)
                    val outFile = File(outputDir, fileName)

                    FileOutputStream(outFile).use { fos ->
                        fos.write(buffer, i, size)
                    }

                    listener.onLog(
                        "$offsetHex :: $hexHeader -> [${sig.label}] CARVED // $fileName",
                        true
                    )

                    results.add(
                        RecoveredFile(
                            name = fileName,
                            ext = sig.ext,
                            sector = sector,
                            offsetHex = offsetHex,
                            sizeBytes = size.toLong(),
                            file = outFile
                        )
                    )
                    i += size
                    matched = true
                    break
                }
            }
            if (!matched) {
                i += 512
            }
        }
        return results
    }

    private fun matchesAt(data: ByteArray, offset: Int, pattern: ByteArray): Boolean {
        if (offset < 0 || offset + pattern.size > data.size) return false
        for (j in pattern.indices) {
            if (data[offset + j] != pattern[j]) return false
        }
        return true
    }

    private fun findEndOfFile(data: ByteArray, start: Int, validLen: Int, sig: Signature): Int {
        val footer = sig.footer ?: return validLen
        val limit = minOf(validLen - footer.size, start + sig.maxBytes)
        var i = start + sig.header.size
        while (i <= limit) {
            if (matchesAt(data, i, footer)) {
                return i + footer.size
            }
            i++
        }
        return validLen
    }

    private fun readCapacity(
        conn: UsbDeviceConnection,
        inEp: UsbEndpoint,
        outEp: UsbEndpoint,
        tag: Int,
        listener: Listener
    ): Pair<Long, Int>? {
        val cdb = ByteArray(10)
        cdb[0] = 0x25 // SCSI READ CAPACITY (10)
        val cbw = buildCbw(tag, 8, 0x80.toByte(), 10, cdb)
        val sent = conn.bulkTransfer(outEp, cbw, cbw.size, 3000)
        if (sent < 0) {
            listener.onLog("SCSI_ERR :: READ_CAPACITY CBW failed ($sent)", false)
            return null
        }

        val data = ByteArray(8)
        val read = conn.bulkTransfer(inEp, data, data.size, 3000)
        val cswOk = readAndValidateCsw(conn, inEp, tag)

        if (read < 8) {
            listener.onLog("SCSI_ERR :: READ_CAPACITY short read ($read) | CSW_OK=$cswOk", false)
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
        val cdb = ByteArray(10)
        cdb[0] = 0x28 // SCSI READ (10) — STRICTLY READ-ONLY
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

        if (read < 0) {
            if (tag <= 5) listener.onLog("SCSI_ERR :: READ(10) DATA failed ($read) CSW_OK=$cswOk at LBA=$lba", false)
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
        bb.int // residue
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
        cbw.putInt(0x43425355) // 'USBC' signature
        cbw.putInt(tag)
        cbw.putInt(transferLength)
        cbw.put(flags)
        cbw.put(0.toByte()) // LUN 0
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
        return if (device.interfaceCount > 0) device.getInterface(0) else null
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
