package com.hardem.forensics

import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

object VaultAuditor {

    data class AuditItem(
        val fileName: String,
        val sizeBytes: Long,
        val isHealthy: Boolean,
        val note: String,
        val sha256: String
    )

    fun auditFolder(vaultDir: File): List<AuditItem> {
        if (!vaultDir.exists() || !vaultDir.isDirectory) return emptyList()
        val files = vaultDir.listFiles()?.filter { it.isFile } ?: return emptyList()

        return files.sortedBy { it.name }.map { file ->
            val size = file.length()
            if (size < 16L) {
                AuditItem(file.name, size, false, "حجم صغير جداً / تالف", "")
            } else {
                val (ok, note) = checkHeaderAndFooter(file)
                val hash = if (ok) computeSha256(file) else ""
                AuditItem(file.name, size, ok, note, hash)
            }
        }
    }

    private fun checkHeaderAndFooter(file: File): Pair<Boolean, String> {
        val ext = file.extension.lowercase()
        val head = readBytesAt(file, 0, 12)
        val tail = readBytesAt(file, (file.length() - 12).coerceAtLeast(0), 12)

        return when (ext) {
            "jpg", "jpeg" -> {
                val validHead = head.size >= 3 &&
                    head[0] == 0xFF.toByte() && head[1] == 0xD8.toByte() && head[2] == 0xFF.toByte()
                val validTail = containsSequence(tail, byteArrayOf(0xFF.toByte(), 0xD9.toByte()))
                if (validHead && validTail) true to "JPG سليم" else false to "JPG مبتور"
            }
            "png" -> {
                val pngHead = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
                val iend = byteArrayOf(0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(), 0x42, 0x60, 0x82.toByte())
                val validHead = head.size >= 8 && head.sliceArray(0 until 8).contentEquals(pngHead)
                val validTail = containsSequence(tail, iend)
                if (validHead && validTail) true to "PNG سليم" else false to "PNG مبتور"
            }
            "pdf" -> {
                val pdfHead = byteArrayOf(0x25, 0x50, 0x44, 0x46)
                val eof = byteArrayOf(0x25, 0x25, 0x45, 0x4F, 0x46)
                val validHead = head.size >= 4 && head.sliceArray(0 until 4).contentEquals(pdfHead)
                val validTail = containsSequence(tail, eof)
                if (validHead && validTail) true to "PDF سليم" else false to "PDF مبتور"
            }
            else -> true to "تم الفحص ($ext)"
        }
    }

    private fun readBytesAt(file: File, offset: Long, length: Int): ByteArray {
        return try {
            FileInputStream(file).use { fis ->
                if (offset > 0) fis.skip(offset)
                val buf = ByteArray(length)
                val read = fis.read(buf)
                if (read <= 0) ByteArray(0) else buf.copyOf(read)
            }
        } catch (_: Exception) {
            ByteArray(0)
        }
    }

    private fun containsSequence(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || haystack.size < needle.size) return false
        for (i in 0..(haystack.size - needle.size)) {
            var match = true
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) {
                    match = false
                    break
                }
            }
            if (match) return true
        }
        return false
    }

    private fun computeSha256(file: File): String {
        return try {
            val md = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { fis ->
                val buffer = ByteArray(8192)
                var read: Int
                while (fis.read(buffer).also { read = it } != -1) {
                    md.update(buffer, 0, read)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
        }
    }
}
