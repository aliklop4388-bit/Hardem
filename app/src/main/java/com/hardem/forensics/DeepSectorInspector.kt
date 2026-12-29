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
        val size = file.length()
        val sha256 = sha256Hex(file)
        if (size <= 0L) {
            return FileAudit(file.name, 0L, sha256, "EMPTY", "Zero-byte artifact")
        }

        val header = ByteArray(minOf(size, 64L).toInt())
        val tail = ByteArray(minOf(size, 64L).toInt())

        FileInputStream(file).use { fis ->
            fis.read(header)
        }
        FileInputStream(file).use { fis ->
            if (size > tail.size) {
                fis.skip(size - tail.size)
            }
            fis.read(tail)
        }

        val ext = file.extension.lowercase(Locale.US)
        val (status, note) = when (ext) {
            "jpg", "jpeg" -> {
                val hasSoi = header.size >= 3 &&
                    header[0] == 0xFF.toByte() && header[1] == 0xD8.toByte() && header[2] == 0xFF.toByte()
                val eoiPos = indexOfSequence(tail, byteArrayOf(0xFF.toByte(), 0xD9.toByte()))
                when {
                    !hasSoi -> "CORRUPTED" to "Missing JPEG SOI header"
                    eoiPos < 0 -> "TRUNCATED" to "Missing JPEG EOI footer in tail window"
                    eoiPos + 2 < tail.size -> "OVERLAY" to "Trailing bytes detected after JPEG EOI"
                    else -> "VALID" to "Header and EOI aligned"
                }
            }
            "png" -> {
                val sig = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
                val iend = byteArrayOf(0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(), 0x42, 0x60, 0x82.toByte())
                val hasSig = header.size >= sig.size && startsWith(header, sig)
                val iendPos = indexOfSequence(tail, iend)
                when {
                    !hasSig -> "CORRUPTED" to "Missing PNG signature"
                    iendPos < 0 -> "TRUNCATED" to "Missing PNG IEND chunk"
                    iendPos + iend.size < tail.size -> "OVERLAY" to "Data appended after IEND"
                    else -> "VALID" to "PNG header and IEND verified"
                }
            }
            "pdf" -> {
                val hasHeader = header.size >= 5 && startsWith(header, "%PDF-".toByteArray())
                val hasEof = indexOfSequence(tail, "%%EOF".toByteArray()) >= 0
                when {
                    !hasHeader -> "CORRUPTED" to "Missing %PDF- header"
                    !hasEof -> "TRUNCATED" to "Missing %%EOF marker"
                    else -> "VALID" to "PDF header and EOF verified"
                }
            }
            "zip" -> {
                val hasLocal = header.size >= 4 &&
                    header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
                    header[2] == 0x03.toByte() && header[3] == 0x04.toByte()
                if (!hasLocal) "CORRUPTED" to "Missing ZIP local header"
                else "CARVED_STREAM" to "ZIP local header verified (verify EOCD if multi-chunk)"
            }
            "mp4" -> {
                val hasFtyp = indexOfSequence(header, "ftyp".toByteArray()) >= 0
                if (!hasFtyp) "CORRUPTED" to "Missing MP4 ftyp atom"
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
        if (!vaultDir.exists()) vaultDir.mkdirs()
        val reportFile = File(vaultDir, "hardem_deep_inspection.txt")

        val files = recoveredDir.listFiles()?.filter { it.isFile }?.sortedBy { it.name }.orEmpty()
        val audits = files.map { auditCarvedFile(it) }

        val sb = StringBuilder()
        sb.appendLine("HARDEM DEEP FORENSIC INSPECTION REPORT")
        sb.appendLine("FILES_AUDITED=${audits.size}")
        sb.appendLine("VALID=${audits.count { it.status == "VALID" }}")
        sb.appendLine("TRUNCATED=${audits.count { it.status == "TRUNCATED" }}")
        sb.appendLine("OVERLAY=${audits.count { it.status == "OVERLAY" }}")
        sb.appendLine("CORRUPTED=${audits.count { it.status == "CORRUPTED" }}")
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
