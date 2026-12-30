package com.hardem.forensics

import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.Locale

object VaultAuditor {

    data class AuditItem(
        val fileName: String,
        val sizeBytes: Long,
        val sha256: String,
        val isHealthy: Boolean,
        val note: String
    )

    fun auditFolder(vaultDir: File): List<AuditItem> {
        if (!vaultDir.exists() || !vaultDir.isDirectory) return emptyList()

        val recoveredDir = File(vaultDir, "Recovered_Files")
        val targetDir = if (recoveredDir.exists() && recoveredDir.isDirectory) recoveredDir else vaultDir

        val files = targetDir.walkTopDown()
            .filter { it.isFile && it.name != "audit_report.txt" }
            .sortedBy { it.absolutePath }
            .toList()

        return files.map { file ->
            inspectFile(file)
        }
    }

    private fun inspectFile(file: File): AuditItem {
        val size = file.length()
        if (!file.canRead()) {
            return AuditItem(
                fileName = file.name,
                sizeBytes = size,
                sha256 = "UNREADABLE",
                isHealthy = false,
                note = "Permission denied or unreadable"
            )
        }

        if (size <= 0L) {
            return AuditItem(
                fileName = file.name,
                sizeBytes = 0L,
                sha256 = "EMPTY_FILE",
                isHealthy = false,
                note = "Zero-byte carved file"
            )
        }

        val header = readHeader(file, 32)
        val ext = file.extension.lowercase(Locale.US)
        val (healthy, note) = verifySignature(ext, header, size)
        val sha256 = sha256OfFile(file)

        return AuditItem(
            fileName = file.name,
            sizeBytes = size,
            sha256 = sha256,
            isHealthy = healthy,
            note = note
        )
    }

    private fun verifySignature(ext: String, header: ByteArray, size: Long): Pair<Boolean, String> {
        if (header.isEmpty()) return false to "Empty header"

        return when (ext) {
            "jpg", "jpeg" -> {
                val ok = header.size >= 3 &&
                    header[0] == 0xFF.toByte() &&
                    header[1] == 0xD8.toByte() &&
                    header[2] == 0xFF.toByte()
                ok to if (ok) "JPEG SOI valid" else "JPEG header mismatch"
            }
            "png" -> {
                val ok = header.size >= 8 &&
                    header[0] == 0x89.toByte() &&
                    header[1] == 0x50.toByte() &&
                    header[2] == 0x4E.toByte() &&
                    header[3] == 0x47.toByte()
                ok to if (ok) "PNG signature valid" else "PNG header mismatch"
            }
            "pdf" -> {
                val ok = header.size >= 4 &&
                    header[0] == 0x25.toByte() &&
                    header[1] == 0x50.toByte() &&
                    header[2] == 0x44.toByte() &&
                    header[3] == 0x46.toByte()
                ok to if (ok) "PDF header valid" else "PDF header mismatch"
            }
            "zip" -> {
                val ok = header.size >= 4 &&
                    header[0] == 0x50.toByte() &&
                    header[1] == 0x4B.toByte()
                ok to if (ok) "ZIP/PK header valid" else "ZIP header mismatch"
            }
            "mp4" -> {
                val ok = header.size >= 8 &&
                    header[4] == 0x66.toByte() &&
                    header[5] == 0x74.toByte() &&
                    header[6] == 0x79.toByte() &&
                    header[7] == 0x70.toByte()
                ok to if (ok) "MP4 ftyp valid" else "MP4 ftyp mismatch"
            }
            else -> (size > 0L) to "Raw non-empty (no strict rule)"
        }
    }

    private fun readHeader(file: File, count: Int): ByteArray {
        val buf = ByteArray(count)
        FileInputStream(file).use { input ->
            var total = 0
            while (total < count) {
                val read = input.read(buf, total, count - total)
                if (read <= 0) break
                total += read
            }
            return if (total == count) buf else buf.copyOf(total)
        }
    }

    private fun sha256OfFile(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        FileInputStream(file).use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().toHex()
    }

    private fun ByteArray.toHex(): String {
        val out = StringBuilder(size * 2)
        for (b in this) {
            out.append(Character.forDigit((b.toInt() ushr 4) and 0xF, 16))
            out.append(Character.forDigit(b.toInt() and 0xF, 16))
        }
        return out.toString()
    }
}
