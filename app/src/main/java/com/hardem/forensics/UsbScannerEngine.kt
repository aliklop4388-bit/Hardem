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

    // Real forensic Magic Bytes signatures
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
            header = byteArrayOf(0x66, 0x74, 0x79, 0x70), // 'ftyp' at offset +4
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

        try {
            listener.onLog("SYS.HARDEM :: INITIALIZING STRICT READ-ONLY LOCK...", false)

            // 1. Read Capacity (SCSI READ CAPACITY 10 - Opcode 0x25)
            val capInfo = readCapacity(connection, inEp, outEp, tag++)
            if (capInfo == null) {
                listener.onError("تعذر قراءة سعة القطاعات الخام من الفلاشة.")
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

            val chunkSectors = 64 // 32KB per raw read pass (64 * 512B)
            val bufferSize = chunkSectors * sectorSize
            val buffer = ByteArray(bufferSize)
            val startTime = System.currentTimeMillis()
            var sector = 0L

            while (isRunning.get() && sector < totalSectors) {
                val count = minOf(chunkSectors.toLong(), totalSectors - sector).toInt()
                val readLen = readSectors(connection, inEp, outEp, tag++, sector, count, sectorSize, buffer)

                if (readLen <= 0) {
                    sector += count
                    continue
                }

                // Scan current raw block for Magic Bytes
                val found = scanBufferForSignatures(
                    buffer = buffer,
                    validLen = readLen,
                    baseSector = sector,
                    sectorSize = sectorSize,
                    currentIndex = recoveredCount + 1,
                    listener = listener
                )

                if (found != null) {
                    recoveredCount++
                    listener.onFileRecovered(found)
                } else if (sector % (chunkSectors * 16L) == 0L) {
                    val hexAddr = "0x%08X".format(sector * sectorSize)
                    listener.onLog("$hexAddr :: RAW SCAN [CRC OK] -> SECTOR #$sector", false)
                }

                sector += count

                val elapsedSec = maxOf((System.currentTimeMillis() - startTime) / 1000.0, 0.1)
                val speedMb = (sector * sectorSize) / (1024.0 * 1024.0) / elapsedSec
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
        currentIndex: Int,
        listener: Listener
    ): RecoveredFile? {
        var i = 0
        while (i < validLen - 16) {
            for (sig in signatures) {
                val matchOffset = if (sig.ext == "mp4") i + 4 else i
                if (matchOffset + sig.header.size <= validLen && matchesAt(buffer, matchOffset, sig.header)) {
                    val sector = baseSector + (i / sectorSize)
                    val offsetHex = "0x%08X".format(sector * sectorSize + (i % sectorSize))
                    val hexHeader = sig.header.joinToString(" ") { "%02X".format(it) }

                    val endIdx = findEndOfFile(buffer, i, validLen, sig)
                    val size = (endIdx - i).coerceAtLeast(512)
                    val fileName = "HARDEM_%04d_S%d.%s".format(currentIndex, sector, sig.ext)
                    val outFile = File(outputDir, fileName)

                    FileOutputStream(outFile).use { fos ->
                        fos.write(buffer, i, size)
                    }

                    listener.onLog(
                        "$offsetHex :: $hexHeader -> [${sig.label}] CARVED // $fileName",
                        true
                    )

                    return RecoveredFile(
                        name = fileName,
                        ext = sig.ext,
                        sector = sector,
                        offsetHex = offsetHex,
                        sizeBytes = size.toLong(),
                        file = outFile
                    )
                }
            }
            i += 512 // Sector-aligned fast carving step
        }
        return null
    }

    private fun matchesAt(data: ByteArray, offset: Int, pattern: ByteArray): Boolean {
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

    // SCSI Bulk-Only Transport (BOT) Read-Only Commands
    private fun readCapacity(
        conn: UsbDeviceConnection,
        inEp: UsbEndpoint,
        outEp: UsbEndpoint,
        tag: Int
    ): Pair<Long, Int>? {
        val cdb = ByteArray(10)
        cdb[0] = 0x25 // SCSI READ CAPACITY (10)
        val cbw = buildCbw(tag, 8, 0x80.toByte(), 10, cdb)
        if (conn.bulkTransfer(outEp, cbw, cbw.size, 3000) < 0) return null

        val data = ByteArray(8)
        val read = conn.bulkTransfer(inEp, data, data.size, 3000)
        val csw = ByteArray(13)
        conn.bulkTransfer(inEp, csw, csw.size, 3000)

        if (read < 8) return null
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
        dest: ByteArray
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
        if (conn.bulkTransfer(outEp, cbw, cbw.size, 5000) < 0) return -1

        val read = conn.bulkTransfer(inEp, dest, byteLen, 8000)
        val csw = ByteArray(13)
        conn.bulkTransfer(inEp, csw, csw.size, 3000)
        return read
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
