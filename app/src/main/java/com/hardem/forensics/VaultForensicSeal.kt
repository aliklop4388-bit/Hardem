package com.hardem.forensics

import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

/**
 * Standalone digital-forensics seal & SHA-256 manifest generator for Hardem.
 * Computes per-file SHA-256 digests and writes a chain-of-custody record
 * alongside Recovered_Files without modifying MainActivity.kt.
 */
object VaultForensicSeal {

    data class FileDigestRecord(
        val relativePath: String,
        val sizeBytes: Long,
        val sha256: String
    )

    data class SealResult(
        val sessionId: String,
        val vaultDir: File,
        val recoveredDir: File,
        val sha256File: File,
        val custodyFile: File,
        val records: List<FileDigestRecord>,
        val totalBytes: Long
    )

    fun generateSeal(
        outputFolder: File,
        deviceName: String?,
        writeLockActive: Boolean = true,
        operatorNote: String = "FIELD_CARVE_SESSION"
    ): SealResult {
        val recoveredDir = if (outputFolder.name == "Recovered_Files") {
            outputFolder
        } else {
            File(outputFolder, "Recovered_Files")
        }
        val vaultDir = recoveredDir.parentFile ?: recoveredDir

        if (!recoveredDir.exists()) {
            recoveredDir.mkdirs()
        }
        if (!vaultDir.exists()) {
            vaultDir.mkdirs()
        }

        val files = recoveredDir.walkTopDown()
            .filter { it.isFile }
            .sortedBy { it.absolutePath }
            .toList()

        val records = files.map { file ->
            val rel = file.relativeTo(recoveredDir).path.replace('\\', '/')
            FileDigestRecord(
                relativePath = rel,
                sizeBytes = file.length(),
                sha256 = sha256OfFile(file)
            )
        }

        val totalBytes = records.sumOf { it.sizeBytes }
        val sessionId = "HRM-" + UUID.randomUUID().toString().take(8).uppercase(Locale.US)
        val timestamp = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ", Locale.US).format(Date())

        val sha256File = File(vaultDir, "hardem_sha256.txt")
        val shaText = buildString {
            appendLine("# HARDEM FORENSIC SHA-256 DIGESTS")
            appendLine("# SESSION_ID: $sessionId")
            appendLine("# GENERATED_AT: $timestamp")
            records.forEach { rec ->
                appendLine("${rec.sha256}  ${rec.relativePath}  (${rec.sizeBytes} bytes)")
            }
        }
        sha256File.writeText(shaText, Charsets.UTF_8)

        val masterDigest = sha256OfBytes(shaText.toByteArray(Charsets.UTF_8))
        val custodyFile = File(vaultDir, "hardem_chain_of_custody.txt")
        val custodyText = buildString {
            appendLine("SYS.HARDEM // CHAIN OF CUSTODY RECORD")
            appendLine("SESSION_ID: $sessionId")
            appendLine("TIMESTAMP: $timestamp")
            appendLine("SOURCE_DEVICE: ${deviceName ?: "NONE_CONNECTED"}")
            appendLine("WRITE_BLOCKER_LOCK: ${if (writeLockActive) "ACTIVE_READ_ONLY" else "UNVERIFIED"}")
            appendLine("NOTE: $operatorNote")
            appendLine("RECOVERED_ROOT: ${recoveredDir.absolutePath}")
            appendLine("VERIFIED_FILES: ${records.size}")
            appendLine("TOTAL_BYTES: $totalBytes")
            appendLine("MANIFEST_SHA256: $masterDigest")
        }
        custodyFile.writeText(custodyText, Charsets.UTF_8)

        return SealResult(
            sessionId = sessionId,
            vaultDir = vaultDir,
            recoveredDir = recoveredDir,
            sha256File = sha256File,
            custodyFile = custodyFile,
            records = records,
            totalBytes = totalBytes
        )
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

    private fun sha256OfBytes(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(bytes)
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
