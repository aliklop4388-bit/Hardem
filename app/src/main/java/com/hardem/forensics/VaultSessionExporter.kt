package com.hardem.forensics

import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Standalone export & audit manifest helper for Hardem.
 * Safe to compile independently without touching MainActivity.kt.
 */
object VaultSessionExporter {

    data class ExportSummary(
        val vaultDir: File,
        val recoveredDir: File,
        val manifestFile: File,
        val fileCount: Int,
        val totalBytes: Long
    )

    fun writeSessionManifest(
        outputFolder: File,
        deviceName: String?,
        jpg: Int,
        png: Int,
        mp4: Int,
        pdf: Int,
        zip: Int
    ): ExportSummary {
        val recoveredDir = if (outputFolder.name == "Recovered_Files") {
            outputFolder
        } else {
            File(outputFolder, "Recovered_Files")
        }
        val vaultDir = recoveredDir.parentFile ?: recoveredDir

        if (!recoveredDir.exists() && !recoveredDir.mkdirs()) {
            throw IllegalStateException("Failed to create recovered directory: ${recoveredDir.absolutePath}")
        }
        if (!vaultDir.exists() && !vaultDir.mkdirs()) {
            throw IllegalStateException("Failed to create vault directory: ${vaultDir.absolutePath}")
        }

        val files = recoveredDir.listFiles()?.filter { it.isFile && it.canRead() }.orEmpty()
        val fileCount = files.size
        val totalBytes = files.sumOf { it.length() }

        val timestamp = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())
        val manifestFile = File(vaultDir, "hardem_audit_manifest.txt")

        val report = buildString {
            appendLine("SYS.HARDEM // FORENSIC EXPORT MANIFEST")
            appendLine("TIMESTAMP: $timestamp")
            appendLine("USB_DEVICE: ${deviceName ?: "NONE_CONNECTED"}")
            appendLine("RECOVERED_DIR: ${recoveredDir.absolutePath}")
            appendLine("COUNTERS: JPG=$jpg, PNG=$png, MP4=$mp4, PDF=$pdf, ZIP=$zip")
            appendLine("ACTUAL_FILES_COUNT: $fileCount")
            appendLine("ACTUAL_TOTAL_BYTES: $totalBytes")
        }

        manifestFile.writeText(report, Charsets.UTF_8)

        return ExportSummary(
            vaultDir = vaultDir,
            recoveredDir = recoveredDir,
            manifestFile = manifestFile,
            fileCount = fileCount,
            totalBytes = totalBytes
        )
    }
}
