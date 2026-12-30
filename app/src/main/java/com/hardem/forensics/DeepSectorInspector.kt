package com.hardem.forensics

import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.Locale
import kotlin.math.ln

object DeepSectorInspector {

    enum class BlockKind {
        ZERO_FILLED,
        HIGH_ENTROPY,
        STRUCTURED_OR_TEXT,
        MIXED
    }

    data class BlockReport(
        val entropy: Double,
        val kind: BlockKind,
        val zeroRatio: Double
    )

    data class FileAudit(
        val fileName: String,
        val sizeBytes: Long,
        val sha256: String,
        val status: String,
        val note: String
    )

    fun inspectBuffer(buffer: ByteArray, length: Int = buffer.size): BlockReport {
        val len = length.coerceIn(0, buffer.size)
        if (len == 0) {
            return BlockReport(0.0, BlockKind.ZERO_FILLED, 1.0)
        }

        val freq = IntArray(256)
        var zeroCount = 0
        var ffCount = 0

        for (i in 0 until len) {
            val v = buffer[i].toInt() and 0xFF
            freq[v]++
            if (v == 0x00) zeroCount++
            if (v == 0xFF) ffCount++
        }

        val zeroOrFfRatio = (zeroCount + ffCount).toDouble() / len.toDouble()
        if (zeroOrFfRatio >= 0.98) {
            return BlockReport(0.0, BlockKind.ZERO_FILLED, zeroOrFfRatio)
        }

        var entropy = 0.0
        val invLen = 1.0 / len.toDouble()
        for (count in freq) {
            if (count > 0) {
                val p = count * invLen
                entropy -= p * (ln(p) / ln(2.0))
            }
        }

        val kind = when {
            entropy >= 7.45 -> BlockKind.HIGH_ENTROPY
            entropy < 4.8 -> BlockKind.STRUCTURED_OR_TEXT
            else -> BlockKind.MIXED
        }

        return BlockReport(entropy, kind, zeroOrFfRatio)
    }

    fun auditCarvedFile(file: File): FileAudit {
        if (!file.exists() || !file.isFile || !file.canRead()) {
            return FileAudit(
                fileName = file.name,
                sizeBytes = 0L,
                sha256 = "",
                status = "UNREADABLE",
                note = "File missing or not readable"
            )
        }

        val size = file.length()
        val sha256 = try {
            sha256Hex(file)
        } catch (e: Exception) {
            return FileAudit(
                fileName = file.name,
                sizeBytes = size,
                sha256 = "",
                status = "IO_ERROR",
                note = "Failed SHA-256: ${e.message ?: e.javaClass.simpleName}"
            )
        }

        if (size <= 0L) {
            return FileAudit(file.name, 0L, sha256, "EMPTY", "Zero-byte artifact")
        }

        val headerLen = minOf(size, 64L).toInt()
        val tailWindowSize = minOf(size, 4096L).toInt()
        val header = ByteArray(headerLen)
        val tail = ByteArray(tailWindowSize)

        try {
            FileInputStream(file).use { fis ->
                readFully(fis, header, headerLen)
            }
            FileInputStream(file).use { fis ->
                val skipBytes = size - tailWindowSize
                if (skipBytes > 0L) {
                    skipFully(fis, skipBytes)
                }
                readFully(fis, tail, tailWindowSize)
            }
        } catch (e: Exception) {
            return FileAudit(
                fileName = file.name,
                sizeBytes = size,
                sha256 = sha256,
                status = "IO_ERROR",
                note = "Failed header/tail read: ${e.message ?: e.javaClass.simpleName}"
            )
        }

        val ext = file.extension.lowercase(Locale.US)
        val (status, note) = when (ext) {
            "jpg", "jpeg" -> {
                val hasSoi = headerLen >= 3 &&
                    header[0] == 0xFF.toByte() && header[1] == 0xD8.toByte() && header[2] == 0xFF.toByte()
                val eoi = byteArrayOf(0xFF.toByte(), 0xD9.toByte())
                val eoiPos = lastIndexOfSequence(tail, eoi)
                when {
                    !hasSoi -> "CORRUPTED" to "Missing JPEG SOI header"
                    eoiPos < 0 -> "TRUNCATED" to "Missing JPEG EOI footer in tail window"
                    eoiPos + eoi.size < tailWindowSize -> "OVERLAY" to "Trailing bytes detected after JPEG EOI"
                    else -> "VALID" to "Header and EOI aligned"
                }
            }
            "png" -> {
                val sig = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
                val iend = byteArrayOf(0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(), 0x42, 0x60, 0x82.toByte())
                val hasSig = headerLen >= sig.size && startsWith(header, sig)
                val iendPos = lastIndexOfSequence(tail, iend)
                when {
                    !hasSig -> "CORRUPTED" to "Missing PNG signature"
                    iendPos < 0 -> "TRUNCATED" to "Missing PNG IEND chunk in tail window"
                    iendPos + iend.size < tailWindowSize -> "OVERLAY" to "Data appended after IEND"
                    else -> "VALID" to "PNG header and IEND verified"
                }
            }
            "pdf" -> {
                val hasHeader = headerLen >= 5 && startsWith(header, "%PDF-".toByteArray())
                val hasEof = lastIndexOfSequence(tail, "%%EOF".toByteArray()) >= 0
                when {
                    !hasHeader -> "CORRUPTED" to "Missing %PDF- header"
                    !hasEof -> "TRUNCATED" to "Missing %%EOF marker in tail window"
                    else -> "VALID" to "PDF header and EOF verified"
                }
            }
            "zip" -> {
                val hasLocal = headerLen >= 4 &&
                    header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
                    header[2] == 0x03.toByte() && header[3] == 0x04.toByte()
                if (!hasLocal) "CORRUPTED" to "Missing ZIP local header"
                else "CARVED_STREAM" to "ZIP local header verified (verify EOCD if multi-chunk)"
            }
            "mp4" -> {
                val hasFtyp = indexOfSequence(header, "ftyp".toByteArray()) >= 0
                if (!hasFtyp) "CORRUPTED" to "Missing MP4 ftyp atom in header window"
                else "CARVED_STREAM" to "MP4 ftyp atom present"
            }
            else -> "UNKNOWN" to "No structural rule for .$ext"
        }

        return FileAudit(file.name, size, sha256, status, note)
    }

    fun writeInspectionReport(
        vaultDir: File,
        recoveredDir: File,
        samples: List<String>
    ): File {
        if (!vaultDir.exists() && !vaultDir.mkdirs()) {
            throw IllegalStateException("Failed to create vault directory: ${vaultDir.absolutePath}")
        }
        val reportFile = File(vaultDir, "hardem_deep_inspection.txt")

        val files = if (recoveredDir.exists() && recoveredDir.isDirectory) {
            recoveredDir.listFiles()?.filter { it.isFile }?.sortedBy { it.name }.orEmpty()
        } else {
            emptyList()
        }
        val audits = files.map { auditCarvedFile(it) }

        val sb = StringBuilder()
        sb.appendLine("HARDEM DEEP FORENSIC INSPECTION REPORT")
        sb.appendLine("FILES_AUDITED=${audits.size}")
        sb.appendLine("VALID=${audits.count { it.status == "VALID" }}")
        sb.appendLine("TRUNCATED=${audits.count { it.status == "TRUNCATED" }}")
        sb.appendLine("OVERLAY=${audits.count { it.status == "OVERLAY" }}")
        sb.appendLine("CORRUPTED=${audits.count { it.status == "CORRUPTED" }}")
        sb.appendLine("CARVED_STREAM=${audits.count { it.status == "CARVED_STREAM" }}")
        sb.appendLine("UNREADABLE_OR_IO=${audits.count { it.status == "UNREADABLE" || it.status == "IO_ERROR" }}")
        sb.appendLine("---")
        sb.appendLine("SECTOR_SAMPLES:")
        samples.takeLast(120).forEach { sb.appendLine(it) }
        sb.appendLine("---")
        sb.appendLine("ARTIFACT_AUDIT:")
        audits.forEach { a ->
            sb.appendLine("${a.fileName} | ${a.status} | ${a.sizeBytes}B | ${a.sha256} | ${a.note}")
        }

        reportFile.writeText(sb.toString(), Charsets.UTF_8)
        return reportFile
    }

    private fun readFully(fis: FileInputStream, dest: ByteArray, length: Int) {
        var total = 0
        while (total < length) {
            val read = fis.read(dest, total, length - total)
            if (read <= 0) break
            total += read
        }
    }

    private fun skipFully(fis: FileInputStream, bytesToSkip: Long) {
        var remaining = bytesToSkip
        while (remaining > 0L) {
            val skipped = fis.skip(remaining)
            if (skipped > 0L) {
                remaining -= skipped
            } else {
                if (fis.read() < 0) break
                remaining--
            }
        }
    }

    private fun startsWith(data: ByteArray, prefix: ByteArray): Boolean {
        if (data.size < prefix.size) return false
        for (i in prefix.indices) {
            if (data[i] != prefix[i]) return false
        }
        return true
    }

    private fun indexOfSequence(data: ByteArray, target: ByteArray): Int {
        if (target.isEmpty() || data.size < target.size) return -1
        for (i in 0..data.size - target.size) {
            if (startsWithAt(data, i, target)) return i
        }
        return -1
    }

    private fun lastIndexOfSequence(data: ByteArray, target: ByteArray): Int {
        if (target.isEmpty() || data.size < target.size) return -1
        for (i in data.size - target.size downTo 0) {
            if (startsWithAt(data, i, target)) return i
        }
        return -1
    }

    private fun startsWithAt(data: ByteArray, offset: Int, target: ByteArray): Boolean {
        for (i in target.indices) {
            if (data[offset + i] != target[i]) return false
        }
        return true
    }

    private fun sha256Hex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { fis ->
            val buf = ByteArray(8192)
            var read = fis.read(buf)
            while (read > 0) {
                digest.update(buf, 0, read)
                read = fis.read(buf)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
