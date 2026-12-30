package com.hardem.forensics

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

object VaultAuditBridge {

    private const val PREFS_NAME = "hardem_vault_audit_prefs"
    private const val KEY_AUDIT_ENABLED = "audit_enabled"

    data class AuditExecutionResult(
        val executed: Boolean,
        val reportFile: File?,
        val message: String
    )

    fun isAuditEnabled(context: Context): Boolean {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return prefs.getBoolean(KEY_AUDIT_ENABLED, true)
    }

    fun setAuditState(context: Context, enabled: Boolean) {
        val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putBoolean(KEY_AUDIT_ENABLED, enabled).apply()
    }

    fun currentLabel(context: Context): String {
        return if (isAuditEnabled(context)) "مفعل" else "متوقف"
    }

    fun toggleAuditState(context: Context): String {
        val nextEnabled = !isAuditEnabled(context)
        setAuditState(context, nextEnabled)
        return if (nextEnabled) "تفعيل" else "إيقاف"
    }

    fun runAuditIfEnabledAsync(
        scope: CoroutineScope,
        context: Context,
        outputFolder: File,
        onFinished: (AuditExecutionResult) -> Unit
    ) {
        val appContext = context.applicationContext
        val enabled = isAuditEnabled(appContext)
        if (!enabled) {
            onFinished(
                AuditExecutionResult(
                    executed = false,
                    reportFile = null,
                    message = "Audit skipped: disabled in preferences"
                )
            )
            return
        }

        scope.launch(Dispatchers.IO) {
            val result = try {
                val reportFile = VaultReportExporter.writeReport(outputFolder)
                if (reportFile != null) {
                    AuditExecutionResult(
                        executed = true,
                        reportFile = reportFile,
                        message = "Audit report written: ${reportFile.absolutePath}"
                    )
                } else {
                    AuditExecutionResult(
                        executed = false,
                        reportFile = null,
                        message = "Audit failed: vault directory not writable or missing"
                    )
                }
            } catch (e: Exception) {
                AuditExecutionResult(
                    executed = false,
                    reportFile = null,
                    message = "Audit error: ${e.message ?: "unknown"}"
                )
            }

            withContext(Dispatchers.Main) {
                onFinished(result)
            }
        }
    }
}
