package com.hardem.forensics

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class UsbScannerEngine(
    private val usbManager: UsbManager,
    private val outputFolder: File
) {

    data class RecoveredFile(
        val name: String,
        val ext: String,
        val sector: Long,
        val offsetHex: String,
        val sizeBytes: Long
    )

    interface Listener {
        fun onLog(line: String, isMatch: Boolean = false)
        fun onProgress(scannedSectors: Long, totalSectors: Long, speedMbPerSec: Double)
        fun onFileRecovered(item: RecoveredFile)
        fun onFinished(totalFound: Int)
        fun onError(message: String)
    }

    private val stopRequested = AtomicBoolean(false)
    private val tagCounter = AtomicInteger(0x10000001)

    @Volatile
    private var activeConnection: UsbDeviceConnection? = null

    @Volatile
    private var activeInterface: UsbInterface? = null

    fun stop() {
        stopRequested.set(true)
        val conn = activeConnection
        val iface = activeInterface
        if (conn != null && iface != null) {
            try {
                conn.releaseInterface(iface)
            } catch (_: Exception) {
            }
        }
        try {
            conn?.close()
        } catch (_: Exception) {
        }
    }

    suspend fun startRawScan(device: UsbDevice, listener: Listener) = withContext(Dispatchers.IO) {
        stopRequested.set(false)
        var connection: UsbDeviceConnection? = null
        var claimedInterface: UsbInterface? = null

        try {
            currentCoroutineContext().ensureActive()

            if (!outputFolder.exists() && !outputFolder.mkdirs()) {
                listener.onError("FAILED_CREATE_OUTPUT_DIR: ${outputFolder.absolutePath}")
                return@withContext
            }

            val resolved = findMassStorageEndpoints(device)
            if (resolved == null) {
                listener.onError("NO_USB_MASS_STORAGE_BULK_ENDPOINTS")
                return@withContext
            }
            val (iface, epIn, epOut) = resolved

            connection = usbManager.openDevice(device)
            if (connection == null) {
                listener.onError("USB_OPEN_DEVICE_FAILED")
                return@withContext
            }
            activeConnection = connection

            if (!connection.claimInterface(iface, true)) {
                listener.onError("USB_CLAIM_INTERFACE_FAILED")
                return@withContext
            }
            claimedInterface = iface
            activeInterface = iface

            listener.onLog(
                "OTG :: INTERFACE=${iface.id} EP_IN=0x${Integer.toHexString(epIn.address)} EP_OUT=0x${Integer.toHexString(epOut.address)}"
            )

            val maxLun = queryMaxLun(connection, iface, listener)
            val lunCandidates = (0..maxLun).toList()

            // Drain any stale bulk-in data before issuing SCSI commands
            drainBulkIn(connection, epIn)

            // 1. SCSI INQUIRY on LUN 0 (best-effort identity log)
            val inquiryBuf = ByteArray(36)
            val inqResult = executeScsiReadWithRecovery(
                connection = connection,
                epIn = epIn,
                epOut = epOut,
                lun = 0,
                cdb = buildInquiryCdb(inquiryBuf.size),
                expectedBytes = inquiryBuf.size,
                outBuffer = inquiryBuf,
                timeoutMs = 1800,
                listener = listener,
                label = "INQUIRY"
            )
            if (inqResult.status == CswStatus.PASSED && inqResult.transferredBytes >= 36) {
                val vendor = sanitizeAscii(inquiryBuf, 8, 8)
                val product = sanitizeAscii(inquiryBuf, 16, 16)
                listener.onLog("SCSI :: INQUIRY -> $vendor $product")
            }

            // Probe LUNs for a ready medium & valid READ CAPACITY (10)
            var selectedLun = -1
            var lastLba = 0L
            var blockSize = 0
            val capBuf = ByteArray(8)

            for (lun in lunCandidates) {
                currentCoroutineContext().ensureActive()
                if (stopRequested.get()) return@withContext

                var ready = false
                for (attempt in 1..3) {
                    currentCoroutineContext().ensureActive()
                    if (stopRequested.get()) return@withContext
                    val tur = executeScsiNoDataWithRecovery(
                        connection = connection,
                        epIn = epIn,
                        epOut = epOut,
                        lun = lun,
                        cdb = buildTestUnitReadyCdb(),
                        timeoutMs = 1800,
                        listener = listener,
                        label = "TUR_L$lun"
                    )
                    if (tur.status == CswStatus.PASSED) {
                        ready = true
                        break
                    }
                    if (tur.status == CswStatus.FAILED) {
                        probeRequestSense(connection, epIn, epOut, lun, listener)
                    }
                    Thread.sleep(160L)
                }

                if (!ready) {
                    listener.onLog("SCSI :: TEST_UNIT_READY NOT READY (LUN=$lun) — ATTEMPTING CAPACITY PROBE")
                }

                val capResult = executeScsiReadWithRecovery(
                    connection = connection,
                    epIn = epIn,
                    epOut = epOut,
                    lun = lun,
                    cdb = buildReadCapacity10Cdb(),
                    expectedBytes = capBuf.size,
                    outBuffer = capBuf,
                    timeoutMs = 2500,
                    listener = listener,
                    label = "READ_CAP_L$lun"
                )

                if (capResult.status == CswStatus.PASSED && capResult.transferredBytes >= 8) {
                    val candLastLba = readUInt32Be(capBuf, 0).toLong() and 0xFFFFFFFFL
                    val candBlockSize = (readUInt32Be(capBuf, 4).toLong() and 0xFFFFFFFFL).toInt()
                    if (candBlockSize > 0 && candLastLba > 0L) {
                        selectedLun = lun
                        lastLba = candLastLba
                        blockSize = candBlockSize
                        break
                    }
                } else if (capResult.status == CswStatus.FAILED) {
                    probeRequestSense(connection, epIn, epOut, lun, listener)
                }
            }

            if (selectedLun < 0 || blockSize <= 0 || lastLba == 0L) {
                listener.onError("SCSI_READ_CAPACITY_FAILED (STATUS=TRANSPORT_ERROR_OR_NO_MEDIA)")
                return@withContext
            }

            val totalSectors = lastLba + 1L
            listener.onLog("SCSI :: CAPACITY LUN=$selectedLun TOTAL_SECTORS=$totalSectors BLOCK_SIZE=${blockSize}B")

            // 4. Raw sequential read-only sector scan + carving
            val sectorsPerChunk = (262144 / blockSize).coerceIn(1, 128)
            val chunkBytes = sectorsPerChunk * blockSize
            val chunkBuf = ByteArray(chunkBytes)

            var currentLba = 0L
            var totalFound = 0
            var activeCarve: ActiveCarve? = null
            var consecutiveErrors = 0

            val startNs = System.nanoTime()
            var bytesSinceRateSample = 0L
            var lastRateNs = startNs
            var currentSpeedMb = 0.0

            while (currentLba < totalSectors && !stopRequested.get()) {
                currentCoroutineContext().ensureActive()

                val remainingSectors = totalSectors - currentLba
                val toReadSectors = remainingSectors.coerceAtMost(sectorsPerChunk.toLong()).toInt()
                val expectedBytes = toReadSectors * blockSize

                val readResult = executeScsiReadWithRecovery(
                    connection = connection,
                    epIn = epIn,
                    epOut = epOut,
                    lun = selectedLun,
                    cdb = buildRead10Cdb(currentLba, toReadSectors),
                    expectedBytes = expectedBytes,
                    outBuffer = chunkBuf,
                    timeoutMs = 5500,
                    listener = listener,
                    label = "READ10"
                )

                if (readResult.status != CswStatus.PASSED || readResult.transferredBytes < blockSize) {
                    consecutiveErrors++
                    listener.onLog(
                        "SCSI_ERR :: LBA=$currentLba STATUS=${readResult.status} RESIDUE=${readResult.residue} RX=${readResult.transferredBytes}"
                    )
                    if (readResult.status == CswStatus.FAILED) {
                        probeRequestSense(connection, epIn, epOut, selectedLun, listener)
                    }
                    if (consecutiveErrors >= 5) {
                        listener.onError("TOO_MANY_SCSI_READ_ERRORS AT LBA=$currentLba")
                        return@withContext
                    }
                    currentLba += 1L
                    continue
                }

                consecutiveErrors = 0
                val validBytes = readResult.transferredBytes
                val alignedBytes = validBytes - (validBytes % blockSize)
                val actualSectorsRead = (alignedBytes / blockSize).coerceAtLeast(1)

                if (readResult.residue > 0) {
                    listener.onLog(
                        "SCSI_WARN :: dCSWDataResidue=${readResult.residue} AT LBA=$currentLba (ALIGNED=$actualSectorsRead)"
                    )
                }

                for (s in 0 until actualSectorsRead) {
                    if (stopRequested.get()) break
                    val sectorLba = currentLba + s
                    val offsetInChunk = s * blockSize
                    val sectorSliceEnd = (offsetInChunk + blockSize).coerceAtMost(validBytes)

                    val carved = processSectorForCarving(
                        sectorLba = sectorLba,
                        blockSize = blockSize,
                        data = chunkBuf,
                        offset = offsetInChunk,
                        length = sectorSliceEnd - offsetInChunk,
                        activeCarveRef = { activeCarve },
                        setActiveCarve = { activeCarve = it },
                        listener = listener
                    )
                    if (carved != null) {
                        totalFound++
                        listener.onFileRecovered(carved)
                    }
                }

                currentLba += actualSectorsRead
                bytesSinceRateSample += validBytes.toLong()

                val nowNs = System.nanoTime()
                val elapsedRateSec = (nowNs - lastRateNs) / 1_000_000_000.0
                if (elapsedRateSec >= 0.35 || currentLba >= totalSectors) {
                    if (elapsedRateSec > 0.0) {
                        currentSpeedMb = (bytesSinceRateSample / (1024.0 * 1024.0)) / elapsedRateSec
                    }
                    bytesSinceRateSample = 0L
                    lastRateNs = nowNs
                    listener.onProgress(currentLba, totalSectors, currentSpeedMb)
                }
            }

            activeCarve?.let { carve ->
                finalizeCarve(carve, listener)?.let {
                    totalFound++
                    listener.onFileRecovered(it)
                }
                activeCarve = null
            }

            if (!stopRequested.get()) {
                listener.onFinished(totalFound)
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e
        } catch (e: Exception) {
            listener.onError("ENGINE_EXCEPTION: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            try {
                claimedInterface?.let { connection?.releaseInterface(it) }
            } catch (_: Exception) {
            }
            try {
                connection?.close()
            } catch (_: Exception) {
            }
            if (activeConnection === connection) {
                activeConnection = null
                activeInterface = null
            }
        }
    }

    private fun queryMaxLun(
        connection: UsbDeviceConnection,
        iface: UsbInterface,
        listener: Listener
    ): Int {
        val buf = ByteArray(1)
        // Class-specific GET_MAX_LUN (bmRequestType=0xA1, bRequest=0xFE)
        val rc = connection.controlTransfer(0xA1, 0xFE, 0, iface.id, buf, buf.size, 1000)
        return if (rc == 1) {
            val maxLun = (buf[0].toInt() and 0xFF).coerceIn(0, 3)
            listener.onLog("USB_BOT :: GET_MAX_LUN=$maxLun")
            maxLun
        } else {
            0
        }
    }

    private fun clearEndpointHalt(
        connection: UsbDeviceConnection,
        epIn: UsbEndpoint,
        epOut: UsbEndpoint,
        listener: Listener,
        reason: String
    ) {
        val reqType = UsbConstants.USB_DIR_OUT or 0x00 or 0x02 // Standard, Endpoint recipient
        val haltFeature = 0x00 // ENDPOINT_HALT
        val rIn = connection.controlTransfer(reqType, 0x01, haltFeature, epIn.address, null, 0, 800)
        val rOut = connection.controlTransfer(reqType, 0x01, haltFeature, epOut.address, null, 0, 800)
        drainBulkIn(connection, epIn)
        listener.onLog("USB_BOT :: CLEAR_HALT ($reason) IN=$rIn OUT=$rOut")
    }

    private fun drainBulkIn(connection: UsbDeviceConnection, epIn: UsbEndpoint) {
        val tmp = ByteArray(epIn.maxPacketSize.coerceIn(64, 512))
        for (i in 0 until 4) {
            val n = connection.bulkTransfer(epIn, tmp, 0, tmp.size, 60)
            if (n <= 0) break
        }
    }

    private fun probeRequestSense(
        connection: UsbDeviceConnection,
        epIn: UsbEndpoint,
        epOut: UsbEndpoint,
        lun: Int,
        listener: Listener
    ) {
        val senseBuf = ByteArray(18)
        val res = executeScsiRead(
            connection = connection,
            epIn = epIn,
            epOut = epOut,
            lun = lun,
            cdb = buildRequestSenseCdb(senseBuf.size),
            expectedBytes = senseBuf.size,
            outBuffer = senseBuf,
            timeoutMs = 1500
        )
        if (res.status == CswStatus.PASSED && res.transferredBytes >= 13) {
            val senseKey = senseBuf[2].toInt() and 0x0F
            val asc = senseBuf[12].toInt() and 0xFF
            val ascq = senseBuf[13].toInt() and 0xFF
            listener.onLog(
                String.format(Locale.US, "SCSI :: SENSE LUN=%d KEY=0x%X ASC=0x%02X ASCQ=0x%02X", lun, senseKey, asc, ascq)
            )
        }
    }

    private data class EndpointPair(
        val iface: UsbInterface,
        val epIn: UsbEndpoint,
        val epOut: UsbEndpoint
    )

    private fun findMassStorageEndpoints(device: UsbDevice): EndpointPair? {
        for (i in 0 until device.interfaceCount) {
            val iface = device.getInterface(i)
            var epIn: UsbEndpoint? = null
            var epOut: UsbEndpoint? = null
            for (e in 0 until iface.endpointCount) {
                val ep = iface.getEndpoint(e)
                if (ep.type == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                    if (ep.direction == UsbConstants.USB_DIR_IN && epIn == null) {
                        epIn = ep
                    } else if (ep.direction == UsbConstants.USB_DIR_OUT && epOut == null) {
                        epOut = ep
                    }
                }
            }
            val isMassStorage = iface.interfaceClass == UsbConstants.USB_CLASS_MASS_STORAGE
            if (epIn != null && epOut != null && (isMassStorage || i == 0)) {
                return EndpointPair(iface, epIn, epOut)
            }
        }
        return null
    }

    private enum class CswStatus {
        PASSED,
        FAILED,
        PHASE_ERROR,
        TRANSPORT_ERROR
    }

    private data class ScsiResult(
        val status: CswStatus,
        val transferredBytes: Int,
        val residue: Int
    )

    private fun executeScsiNoDataWithRecovery(
        connection: UsbDeviceConnection,
        epIn: UsbEndpoint,
        epOut: UsbEndpoint,
        lun: Int,
        cdb: ByteArray,
        timeoutMs: Int,
        listener: Listener,
        label: String
    ): ScsiResult {
        val first = executeScsiNoData(connection, epIn, epOut, lun, cdb, timeoutMs)
        if (first.status != CswStatus.TRANSPORT_ERROR || stopRequested.get()) return first
        clearEndpointHalt(connection, epIn, epOut, listener, "$label/NODATA")
        return executeScsiNoData(connection, epIn, epOut, lun, cdb, timeoutMs)
    }

    private fun executeScsiReadWithRecovery(
        connection: UsbDeviceConnection,
        epIn: UsbEndpoint,
        epOut: UsbEndpoint,
        lun: Int,
        cdb: ByteArray,
        expectedBytes: Int,
        outBuffer: ByteArray,
        timeoutMs: Int,
        listener: Listener,
        label: String
    ): ScsiResult {
        val first = executeScsiRead(connection, epIn, epOut, lun, cdb, expectedBytes, outBuffer, timeoutMs)
        if (first.status != CswStatus.TRANSPORT_ERROR || stopRequested.get()) return first
        clearEndpointHalt(connection, epIn, epOut, listener, "$label/READ")
        return executeScsiRead(connection, epIn, epOut, lun, cdb, expectedBytes, outBuffer, timeoutMs)
    }

    private fun executeScsiNoData(
        connection: UsbDeviceConnection,
        epIn: UsbEndpoint,
        epOut: UsbEndpoint,
        lun: Int,
        cdb: ByteArray,
        timeoutMs: Int
    ): ScsiResult {
        val tag = tagCounter.getAndIncrement()
        val cbw = buildCbw(tag = tag, dataTransferLength = 0, flags = 0x00, lun = lun, cdb = cdb)
        if (!bulkTransferAllOut(connection, epOut, cbw, timeoutMs)) {
            return ScsiResult(CswStatus.TRANSPORT_ERROR, 0, 0)
        }
        return readAndValidateCsw(connection, epIn, expectedTag = tag, expectedDataLength = 0, timeoutMs = timeoutMs)
    }

    private fun executeScsiRead(
        connection: UsbDeviceConnection,
        epIn: UsbEndpoint,
        epOut: UsbEndpoint,
        lun: Int,
        cdb: ByteArray,
        expectedBytes: Int,
        outBuffer: ByteArray,
        timeoutMs: Int
    ): ScsiResult {
        val tag = tagCounter.getAndIncrement()
        val cbw = buildCbw(tag = tag, dataTransferLength = expectedBytes, flags = 0x80, lun = lun, cdb = cdb)
        if (!bulkTransferAllOut(connection, epOut, cbw, timeoutMs)) {
            return ScsiResult(CswStatus.TRANSPORT_ERROR, 0, expectedBytes)
        }

        val rxBytes = bulkTransferAllIn(connection, epIn, outBuffer, expectedBytes, timeoutMs)
        if (rxBytes < 0) {
            return ScsiResult(CswStatus.TRANSPORT_ERROR, 0, expectedBytes)
        }

        val csw = readAndValidateCsw(
            connection = connection,
            epIn = epIn,
            expectedTag = tag,
            expectedDataLength = expectedBytes,
            timeoutMs = timeoutMs
        )
        if (csw.status == CswStatus.TRANSPORT_ERROR) {
            return ScsiResult(CswStatus.TRANSPORT_ERROR, rxBytes, (expectedBytes - rxBytes).coerceAtLeast(0))
        }

        val effectiveResidue = if (csw.residue > 0) csw.residue else (expectedBytes - rxBytes).coerceAtLeast(0)
        return ScsiResult(
            status = csw.status,
            transferredBytes = rxBytes,
            residue = effectiveResidue
        )
    }

    private fun bulkTransferAllOut(
        connection: UsbDeviceConnection,
        epOut: UsbEndpoint,
        data: ByteArray,
        timeoutMs: Int
    ): Boolean {
        var offset = 0
        var retries = 0
        while (offset < data.size && !stopRequested.get()) {
            val len = data.size - offset
            val sent = connection.bulkTransfer(epOut, data, offset, len, timeoutMs)
            if (sent > 0) {
                offset += sent
                retries = 0
            } else {
                retries++
                if (retries >= 3) return false
                Thread.sleep(25L)
            }
        }
        return offset == data.size
    }

    private fun bulkTransferAllIn(
        connection: UsbDeviceConnection,
        epIn: UsbEndpoint,
        buffer: ByteArray,
        maxLength: Int,
        timeoutMs: Int
    ): Int {
        var offset = 0
        var zeroOrShortRetries = 0
        val target = maxLength.coerceAtMost(buffer.size)
        val packetSize = epIn.maxPacketSize.coerceAtLeast(1)
        while (offset < target && !stopRequested.get()) {
            val remaining = target - offset
            val read = connection.bulkTransfer(epIn, buffer, offset, remaining, timeoutMs)
            if (read > 0) {
                offset += read
                zeroOrShortRetries = 0
                if (read < remaining && read % packetSize != 0) {
                    break
                }
            } else if (read == 0) {
                zeroOrShortRetries++
                if (zeroOrShortRetries >= 3) break
                Thread.sleep(20L)
            } else {
                zeroOrShortRetries++
                if (zeroOrShortRetries >= 2) {
                    return if (offset > 0) offset else -1
                }
                Thread.sleep(25L)
            }
        }
        return offset
    }

    private fun readAndValidateCsw(
        connection: UsbDeviceConnection,
        epIn: UsbEndpoint,
        expectedTag: Int,
        expectedDataLength: Int,
        timeoutMs: Int
    ): ScsiResult {
        val cswBuf = ByteArray(13)
        val rx = bulkTransferAllIn(connection, epIn, cswBuf, cswBuf.size, timeoutMs)
        if (rx < 13) {
            return ScsiResult(CswStatus.TRANSPORT_ERROR, 0, expectedDataLength)
        }

        val bb = ByteBuffer.wrap(cswBuf).order(ByteOrder.LITTLE_ENDIAN)
        val signature = bb.int
        val tag = bb.int
        val residue = bb.int
        val statusByte = bb.get().toInt() and 0xFF

        if (signature != 0x53425355 || tag != expectedTag) { // "USBS"
            return ScsiResult(CswStatus.PHASE_ERROR, 0, residue)
        }

        val clampedResidue = residue.coerceIn(0, expectedDataLength.coerceAtLeast(residue))
        val status = when (statusByte) {
            0x00 -> CswStatus.PASSED
            0x01 -> CswStatus.FAILED
            else -> CswStatus.PHASE_ERROR
        }
        return ScsiResult(status, (expectedDataLength - clampedResidue).coerceAtLeast(0), clampedResidue)
    }

    private fun buildCbw(tag: Int, dataTransferLength: Int, flags: Int, lun: Int, cdb: ByteArray): ByteArray {
        val cbw = ByteArray(31)
        val bb = ByteBuffer.wrap(cbw).order(ByteOrder.LITTLE_ENDIAN)
        bb.putInt(0x43425355) // "USBC"
        bb.putInt(tag)
        bb.putInt(dataTransferLength)
        bb.put(flags.toByte())
        bb.put((lun and 0x0F).toByte())
        bb.put(cdb.size.coerceAtMost(16).toByte())
        System.arraycopy(cdb, 0, cbw, 15, cdb.size.coerceAtMost(16))
        return cbw
    }

    private fun buildInquiryCdb(allocLen: Int): ByteArray = byteArrayOf(
        0x12, 0x00, 0x00, 0x00, allocLen.toByte(), 0x00
    )

    private fun buildTestUnitReadyCdb(): ByteArray = byteArrayOf(
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    )

    private fun buildRequestSenseCdb(allocLen: Int): ByteArray = byteArrayOf(
        0x03, 0x00, 0x00, 0x00, allocLen.toByte(), 0x00
    )

    private fun buildReadCapacity10Cdb(): ByteArray = byteArrayOf(
        0x25, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    )

    private fun buildRead10Cdb(lba: Long, transferBlocks: Int): ByteArray = byteArrayOf(
        0x28,
        0x00,
        ((lba ushr 24) and 0xFF).toByte(),
        ((lba ushr 16) and 0xFF).toByte(),
        ((lba ushr 8) and 0xFF).toByte(),
        (lba and 0xFF).toByte(),
        0x00,
        ((transferBlocks ushr 8) and 0xFF).toByte(),
        (transferBlocks and 0xFF).toByte(),
        0x00
    )

    private fun readUInt32Be(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 24) or
            ((buf[offset + 1].toInt() and 0xFF) shl 16) or
            ((buf[offset + 2].toInt() and 0xFF) shl 8) or
            (buf[offset + 3].toInt() and 0xFF)

    private fun sanitizeAscii(buf: ByteArray, offset: Int, len: Int): String {
        val sb = StringBuilder(len)
        for (i in offset until (offset + len).coerceAtMost(buf.size)) {
            val c = buf[i].toInt() and 0xFF
            if (c in 0x20..0x7E) sb.append(c.toChar())
        }
        return sb.toString().trim()
    }

    private data class ActiveCarve(
        val ext: String,
        val startSector: Long,
        val offsetHex: String,
        val file: File,
        val stream: FileOutputStream,
        var writtenBytes: Long = 0L,
        val maxBytes: Long
    )

    private fun processSectorForCarving(
        sectorLba: Long,
        blockSize: Int,
        data: ByteArray,
        offset: Int,
        length: Int,
        activeCarveRef: () -> ActiveCarve?,
        setActiveCarve: (ActiveCarve?) -> Unit,
        listener: Listener
    ): RecoveredFile? {
        if (length < 4) return null

        val sig = detectHeaderSignature(data, offset, length)
        var currentActive = activeCarveRef()
        var completedItem: RecoveredFile? = null

        if (sig != null && currentActive == null) {
            val fileName = String.format(Locale.US, "carved_%010d.%s", sectorLba, sig.ext)
            val destFile = File(outputFolder, fileName)
            val fos = FileOutputStream(destFile)
            val newCarve = ActiveCarve(
                ext = sig.ext,
                startSector = sectorLba,
                offsetHex = String.format(Locale.US, "0x%X", sectorLba * blockSize),
                file = destFile,
                stream = fos,
                maxBytes = sig.maxBytes
            )
            setActiveCarve(newCarve)
            currentActive = newCarve
            listener.onLog("CARVE :: HIT ${sig.ext.uppercase(Locale.US)} @ LBA=$sectorLba (${newCarve.offsetHex})", isMatch = true)
        }

        val carve = currentActive ?: return null
        val allowed = (carve.maxBytes - carve.writtenBytes).coerceAtMost(length.toLong()).toInt()
        if (allowed > 0) {
            carve.stream.write(data, offset, allowed)
            carve.writtenBytes += allowed.toLong()
        }

        val reachedFooter = hasFooterSignature(carve.ext, data, offset, length)
        val reachedCap = carve.writtenBytes >= carve.maxBytes
        if (reachedFooter || reachedCap) {
            completedItem = finalizeCarve(carve, listener)
            setActiveCarve(null)
        }
        return completedItem
    }

    private fun finalizeCarve(carve: ActiveCarve, listener: Listener): RecoveredFile? {
        return try {
            carve.stream.flush()
            carve.stream.close()
            if (carve.writtenBytes <= 0L) {
                carve.file.delete()
                null
            } else {
                listener.onLog("CARVE :: SAVED ${carve.file.name} (${carve.writtenBytes}B)")
                RecoveredFile(
                    name = carve.file.name,
                    ext = carve.ext,
                    sector = carve.startSector,
                    offsetHex = carve.offsetHex,
                    sizeBytes = carve.writtenBytes
                )
            }
        } catch (_: Exception) {
            try {
                carve.stream.close()
            } catch (_: Exception) {
            }
            null
        }
    }

    private data class HeaderSig(val ext: String, val maxBytes: Long)

    private fun detectHeaderSignature(buf: ByteArray, off: Int, len: Int): HeaderSig? {
        if (len >= 3 && buf[off] == 0xFF.toByte() && buf[off + 1] == 0xD8.toByte() && buf[off + 2] == 0xFF.toByte()) {
            return HeaderSig("jpg", 25L * 1024L * 1024L)
        }
        if (len >= 8 &&
            buf[off] == 0x89.toByte() && buf[off + 1] == 0x50.toByte() &&
            buf[off + 2] == 0x4E.toByte() && buf[off + 3] == 0x47.toByte() &&
            buf[off + 4] == 0x0D.toByte() && buf[off + 5] == 0x0A.toByte() &&
            buf[off + 6] == 0x1A.toByte() && buf[off + 7] == 0x0A.toByte()
        ) {
            return HeaderSig("png", 25L * 1024L * 1024L)
        }
        if (len >= 4 &&
            buf[off] == 0x25.toByte() && buf[off + 1] == 0x50.toByte() &&
            buf[off + 2] == 0x44.toByte() && buf[off + 3] == 0x46.toByte()
        ) {
            return HeaderSig("pdf", 64L * 1024L * 1024L)
        }
        if (len >= 4 &&
            buf[off] == 0x50.toByte() && buf[off + 1] == 0x4B.toByte() &&
            buf[off + 2] == 0x03.toByte() && buf[off + 3] == 0x04.toByte()
        ) {
            return HeaderSig("zip", 128L * 1024L * 1024L)
        }
        if (len >= 8 &&
            buf[off + 4] == 'f'.code.toByte() && buf[off + 5] == 't'.code.toByte() &&
            buf[off + 6] == 'y'.code.toByte() && buf[off + 7] == 'p'.code.toByte()
        ) {
            return HeaderSig("mp4", 256L * 1024L * 1024L)
        }
        return null
    }

    private fun hasFooterSignature(ext: String, buf: ByteArray, off: Int, len: Int): Boolean {
        return when (ext) {
            "jpg" -> containsBytes(buf, off, len, byteArrayOf(0xFF.toByte(), 0xD9.toByte()))
            "png" -> containsBytes(buf, off, len, byteArrayOf('I'.code.toByte(), 'E'.code.toByte(), 'N'.code.toByte(), 'D'.code.toByte()))
            "pdf" -> containsBytes(buf, off, len, byteArrayOf('%'.code.toByte(), '%'.code.toByte(), 'E'.code.toByte(), 'O'.code.toByte(), 'F'.code.toByte()))
            else -> false
        }
    }

    private fun containsBytes(buf: ByteArray, off: Int, len: Int, pattern: ByteArray): Boolean {
        if (pattern.isEmpty() || len < pattern.size) return false
        val limit = off + len - pattern.size
        var i = off
        while (i <= limit) {
            var matched = true
            for (j in pattern.indices) {
                if (buf[i + j] != pattern[j]) {
                    matched = false
                    break
                }
            }
            if (matched) return true
            i++
        }
        return false
    }
}
