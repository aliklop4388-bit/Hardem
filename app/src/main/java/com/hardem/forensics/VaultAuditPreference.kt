package com.hardem.forensics

import android.content.Context
import java.io.File

object VaultAuditPreference {

    private const val PREFS_NAME = "hardem_forensics_prefs"
    private const val KEY_AUTO_AUDIT_ENABLED = "auto_audit_enabled"

    data class ExecutionResult(
        val executed: Boolean,
        val enabled: Boolean,
        val reportFile: File?,
        val summary: String
    )

    fun setAuditState(context: Context, enabled: Boolean) {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(KEY_AUTO_AUDIT_ENABLED, enabled).apply()
    }

    fun isAuditEnabled(context: Context, defaultValue: Boolean = true): Boolean {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getBoolean(KEY_AUTO_AUDIT_ENABLED, defaultValue)
    }

    fun getStateLabel(context: Context): String {
        return if (isAuditEnabled(context)) "تفعيل" else "إيقاف"
    }

    fun runIfEnabled(context: Context, vaultDir: File): ExecutionResult {
        val enabled = isAuditEnabled(context)
        if (!enabled) {
            return ExecutionResult(
                executed = false,
                enabled = false,
                reportFile = null,
                summary = "الحالة: إيقاف — تم تجاوز التدقيق وتصدير التقرير."
            )
        }

        if (!vaultDir.exists() || !vaultDir.isDirectory) {
            return ExecutionResult(
                executed = false,
                enabled = true,
                reportFile = null,
                summary = "الحالة: تفعيل — تعذر التنفيذ لعدم توفر مجلد الخزنة."
            )
        }

        val items = VaultAuditor.auditFolder(vaultDir)
        val healthyCount = items.count { it.isHealthy }
        val brokenCount = items.size - healthyCount
        val report = VaultReportExporter.writeReport(vaultDir)

        val message = if (report != null) {
            "الحالة: تفعيل — اكتمل التدقيق والتصدير: الإجمالي ${items.size} | سليم $healthyCount | تالف $brokenCount | الملف: ${report.name}"
        } else {
            "الحالة: تفعيل — اكتمل التدقيق (${items.size} ملف) وتعذر إنشاء ملف التقرير."
        }

        return ExecutionResult(
            executed = true,
            enabled = true,
            reportFile = report,
            summary = message
        )
    }
}
