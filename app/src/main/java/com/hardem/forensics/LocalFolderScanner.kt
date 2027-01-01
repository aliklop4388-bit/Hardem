package com.hardem.forensics

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.MessageDigest
import java.util.Locale

object LocalFolderScanner {

    data class ArtifactEntry(
        val relativePath: String,
        val sizeBytes: Long,
        val sha256: String,
        val category: String = "OTHER",
        val isZeroByte: Boolean = false,
        val isDuplicate: Boolean = false
    )

    data class CategoryStats(
        val count: Int,
        val bytes: Long
    )

    data class ScanSummary(
        val treeUri: String,
        val fileCount: Int,
        val skippedCount: Int,
        val totalBytes: Long,
        val zeroByteCount: Int,
        val duplicateCount: Int,
        val chainDigestSha256: String,
        val categoryStats: Map<String, CategoryStats>,
        val artifacts: List<ArtifactEntry>,
        val limitations: List<String>
    )

    private const val EMPTY_SHA256 =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    fun scanTreeAsync(
        scope: CoroutineScope,
        context: Context,
        treeUri: Uri,
        onComplete: (Result<ScanSummary>) -> Unit
    ) {
        val appContext = context.applicationContext
        scope.launch {
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    scanTreeSync(appContext, treeUri)
                }
            }
            onComplete(result)
        }
    }

    fun scanTreeSync(context: Context, treeUri: Uri): ScanSummary {
        val root = DocumentFile.fromTreeUri(context, treeUri)
            ?: throw IllegalStateException("INVALID_SAF_TREE_URI")
        if (!root.exists() || !root.isDirectory) {
            throw IllegalStateException("SAF_TREE_NOT_ACCESSIBLE")
        }

        val rawArtifacts = mutableListOf<RawArtifact>()
        var skippedCount = 0
        val chainDigest = MessageDigest.getInstance("SHA-256")

        fun walk(dir: DocumentFile, prefix: String) {
            val children = try {
                dir.listFiles()
            } catch (_: Exception) {
                skippedCount++
                return
            }

            val sorted = children.sortedBy { it.name?.lowercase(Locale.US) ?: "" }
            sorted.forEach { child ->
                val name = child.name
                if (name == null) {
                    skippedCount++
                    return@forEach
                }
                val relPath = if (prefix.isEmpty()) name else "$prefix/$name"
                when {
                    child.isDirectory -> walk(child, relPath)
                    child.isFile -> {
                        val uri = child.uri
                        val digestResult = computeFileDigestAndSize(context, uri, child.length())
                        if (digestResult == null) {
                            skippedCount++
                            return@forEach
                        }
                        val (sizeBytes, sha256) = digestResult
                        val category = classifyArtifact(relPath, sizeBytes, sha256)
                        val isZero = sizeBytes == 0L || sha256 == EMPTY_SHA256

                        chainDigest.update("$relPath|$sizeBytes|$sha256".toByteArray(Charsets.UTF_8))

                        rawArtifacts.add(
                            RawArtifact(
                                relativePath = relPath,
                                sizeBytes = sizeBytes,
                                sha256 = sha256,
                                category = category,
                                isZeroByte = isZero
                            )
                        )
                    }
                    else -> skippedCount++
                }
            }
        }

        walk(root, "")

        val seenHashes = HashSet<String>(rawArtifacts.size)
        val categoryCounts = LinkedHashMap<String, Int>()
        val categoryBytes = LinkedHashMap<String, Long>()
        var totalBytes = 0L
        var zeroByteCount = 0
        var duplicateCount = 0

        val artifacts = rawArtifacts.map { item ->
            totalBytes += item.sizeBytes
            if (item.isZeroByte) zeroByteCount++

            val isDup = if (!item.isZeroByte && seenHashes.contains(item.sha256)) {
                duplicateCount++
                true
            } else {
                if (!item.isZeroByte) seenHashes.add(item.sha256)
                false
            }

            val prevCount = categoryCounts[item.category] ?: 0
            val prevBytes = categoryBytes[item.category] ?: 0L
            categoryCounts[item.category] = prevCount + 1
            categoryBytes[item.category] = prevBytes + item.sizeBytes

            ArtifactEntry(
                relativePath = item.relativePath,
                sizeBytes = item.sizeBytes,
                sha256 = item.sha256,
                category = item.category,
                isZeroByte = item.isZeroByte,
                isDuplicate = isDup
            )
        }

        val statsMap = LinkedHashMap<String, CategoryStats>()
        for ((cat, cnt) in categoryCounts) {
            statsMap[cat] = CategoryStats(
                count = cnt,
                bytes = categoryBytes[cat] ?: 0L
            )
        }

        val chainHex = chainDigest.digest().toHex()
        val limitations = listOf(
            "لا تتوفر سجلات أول استخدام للوسيط أو الحجم التاريخي السابق من المجلد.",
            "الفحص مقصور على الملفات الظاهرة ضمن صلاحية SAF الممنوحة دون صلاحيات Root."
        )

        return ScanSummary(
            treeUri = treeUri.toString(),
            fileCount = artifacts.size,
            skippedCount = skippedCount,
            totalBytes = totalBytes,
            zeroByteCount = zeroByteCount,
            duplicateCount = duplicateCount,
            chainDigestSha256 = chainHex,
            categoryStats = statsMap,
            artifacts = artifacts,
            limitations = limitations
        )
    }

    private fun computeFileDigestAndSize(
        context: Context,
        uri: Uri,
        fallbackLength: Long
    ): Pair<Long, String>? {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        var totalRead = 0L

        return try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    digest.update(buffer, 0, read)
                    totalRead += read
                }
                val size = if (totalRead == 0L && fallbackLength == 0L) 0L else totalRead
                size to digest.digest().toHex()
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun classifyArtifact(relativePath: String, sizeBytes: Long, sha256: String): String {
        val lower = relativePath.lowercase(Locale.US)
        if (sizeBytes == 0L || sha256 == EMPTY_SHA256) return "ZERO_BYTE"
        if (lower.endsWith(".nomedia")) return "NOMEDIA"
        if (lower.endsWith(".crypt14") || lower.contains(".crypt14")) return "CRYPT14"
        if (lower.endsWith(".opus")) return "OPUS"
        if (lower.endsWith(".webp")) return "WEBP"
        if (lower.endsWith(".tmp") || lower.endsWith(".enc.tmp") || lower.endsWith(".chk.tmp")) return "TEMP"
        if (lower.endsWith(".bizprofile") || lower.endsWith(".thumbnail")) return "PROFILE_CACHE"

        return when (lower.substringAfterLast('.', "")) {
            "jpg", "jpeg" -> "JPG"
            "png" -> "PNG"
            "mp4" -> "MP4"
            "pdf" -> "PDF"
            "zip" -> "ZIP"
            else -> "OTHER"
        }
    }

    private fun ByteArray.toHex(): String {
        val sb = StringBuilder(size * 2)
        for (b in this) {
            sb.append(Character.forDigit((b.toInt() ushr 4) and 0x0F, 16))
            sb.append(Character.forDigit(b.toInt() and 0x0F, 16))
        }
        return sb.toString()
    }

    private data class RawArtifact(
        val relativePath: String,
        val sizeBytes: Long,
        val sha256: String,
        val category: String,
        val isZeroByte: Boolean
    )
}
