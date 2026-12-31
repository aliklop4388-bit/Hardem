package com.hardem.forensics

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.MessageDigest

object LocalFolderScanner {

    private const val BUFFER_SIZE = 64 * 1024

    data class ScannedArtifact(
        val relativePath: String,
        val mimeType: String?,
        val sizeBytes: Long,
        val lastModifiedEpochMs: Long,
        val sha256: String
    )

    data class ScanSummary(
        val treeUri: String,
        val fileCount: Int,
        val skippedCount: Int,
        val totalBytes: Long,
        val artifacts: List<ScannedArtifact>,
        val chainDigestSha256: String,
        val limitations: List<String>
    )

    fun scanTreeAsync(
        scope: CoroutineScope,
        context: Context,
        treeUri: Uri,
        onComplete: (Result<ScanSummary>) -> Unit
    ) {
        val appContext = context.applicationContext
        scope.launch(Dispatchers.IO) {
            val result = runCatching {
                val root = DocumentFile.fromTreeUri(appContext, treeUri)
                    ?: error("تعذر الوصول إلى المجلد المحدد عبر SAF")

                val artifacts = mutableListOf<ScannedArtifact>()
                var skippedCount = 0
                var totalBytes = 0L

                fun traverse(node: DocumentFile, prefix: String) {
                    val children = node.listFiles()
                    for (child in children) {
                        val name = child.name ?: continue
                        val relPath = if (prefix.isEmpty()) name else "$prefix/$name"
                        if (child.isDirectory) {
                            traverse(child, relPath)
                        } else if (child.isFile) {
                            val uri = child.uri
                            val digest = computeSha256(appContext, uri)
                            if (digest != null) {
                                val size = child.length().coerceAtLeast(0L)
                                totalBytes += size
                                artifacts.add(
                                    ScannedArtifact(
                                        relativePath = relPath,
                                        mimeType = child.type,
                                        sizeBytes = size,
                                        lastModifiedEpochMs = child.lastModified(),
                                        sha256 = digest
                                    )
                                )
                            } else {
                                skippedCount++
                            }
                        }
                    }
                }

                traverse(root, "")
                val ordered = artifacts.sortedBy { it.relativePath }
                val chainDigest = computeChainDigest(ordered)

                ScanSummary(
                    treeUri = treeUri.toString(),
                    fileCount = ordered.size,
                    skippedCount = skippedCount,
                    totalBytes = totalBytes,
                    artifacts = ordered,
                    chainDigestSha256 = chainDigest,
                    limitations = listOf(
                        "لا تتوفر سجلات أول استخدام للوسيط أو الحجم التاريخي السابق من المجلد.",
                        "الفحص مقصور على الملفات الظاهرة ضمن صلاحية SAF الممنوحة دون صلاحيات Root."
                    )
                )
            }

            withContext(Dispatchers.Main) {
                onComplete(result)
            }
        }
    }

    private fun computeSha256(context: Context, uri: Uri): String? {
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            context.contentResolver.openInputStream(uri)?.use { input ->
                val buffer = ByteArray(BUFFER_SIZE)
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    digest.update(buffer, 0, read)
                }
            } ?: return null
            digest.digest().toHex()
        } catch (_: Exception) {
            null
        }
    }

    private fun computeChainDigest(artifacts: List<ScannedArtifact>): String {
        var current = "GENESIS"
        for (item in artifacts) {
            val payload = "$current|${item.relativePath}|${item.sizeBytes}|${item.sha256}"
            val digest = MessageDigest.getInstance("SHA-256")
            current = digest.digest(payload.toByteArray(Charsets.UTF_8)).toHex()
        }
        return current
    }

    private fun ByteArray.toHex(): String {
        val sb = StringBuilder(size * 2)
        for (b in this) {
            sb.append(String.format("%02x", b))
        }
        return sb.toString()
    }
}
