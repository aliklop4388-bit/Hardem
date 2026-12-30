package com.hardem.forensics

import java.io.File

object VaultReportExporter {

    fun writeReport(vaultDir: File): File? {
        if (!vaultDir.exists() || !vaultDir.isDirectory || !vaultDir.canWrite()) return null

        val items = VaultAuditor.auditFolder(vaultDir)
        val healthyCount = items.count { it.isHealthy }
        val brokenCount = items.size - healthyCount

        val reportFile = File(vaultDir, "audit_report.txt")
        val content = buildString {
            appendLine("HARDEM VAULT AUDIT REPORT")
            appendLine("Total: ${items.size} | Healthy: $healthyCount | Broken: $brokenCount")
            appendLine("----------------------------------------")
            items.forEach { item ->
                appendLine("${item.fileName} | ${item.sizeBytes}B | ${item.note} | ${item.sha256}")
            }
        }
        reportFile.writeText(content, Charsets.UTF_8)
        return reportFile
    }
}
