package com.hardem.forensics

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

object VaultAuditBridge {

    fun currentLabel(context: Context): String {
        return VaultAuditPreference.getStateLabel(context)
    }

    fun toggleAuditState(context: Context): String {
        val nextEnabled = !VaultAuditPreference.isAuditEnabled(context)
        VaultAuditPreference.setAuditState(context, nextEnabled)
        return if (nextEnabled) "تفعيل" else "إيقاف"
    }

    fun runAuditIfEnabledAsync(
        scope: CoroutineScope,
        context: Context,
        outputFolder: File,
        onFinished: (VaultAuditPreference.ExecutionResult) -> Unit
    ) {
        scope.launch(Dispatchers.IO) {
            val result = VaultAuditPreference.runIfEnabled(context, outputFolder)
            withContext(Dispatchers.Main) {
                onFinished(result)
            }
        }
    }
}
