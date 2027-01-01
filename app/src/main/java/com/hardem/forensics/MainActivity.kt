package com.hardem.forensics

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.LinkedList
import java.util.Locale

class MainActivity : AppCompatActivity() {

    private enum class SafBucket {
        RECOVERABLE_MEDIA,
        CACHE_EXCLUDED,
        TEMP_EXCLUDED,
        ZERO_BYTE_EXCLUDED,
        DB_ENCRYPTED,
        OTHER_VERIFIED
    }

    private data class SafBreakdown(
        var jpg: Int = 0,
        var png: Int = 0,
        var mp4: Int = 0,
        var pdf: Int = 0,
        var zip: Int = 0,
        var cacheExcluded: Int = 0,
        var tempExcluded: Int = 0,
        var zeroByteExcluded: Int = 0,
        var dbEncrypted: Int = 0
    ) {
        val totalExcluded: Int get() = cacheExcluded + tempExcluded + zeroByteExcluded
        val carvedMediaTotal: Int get() = jpg + png
    }

    private lateinit var usbManager: UsbManager
    private var scannerEngine: UsbScannerEngine? = null
    private var scannerJob: Job? = null
    private var telemetryPulseJob: Job? = null
    private var activeDevice: UsbDevice? = null
    private var receiverRegistered = false

    private lateinit var tvStatus: TextView
    private lateinit var tvLiveStage: TextView
    private lateinit var tvMetrics: TextView
    private lateinit var tvClusters: TextView
    private lateinit var tvLogStream: TextView
    private lateinit var tvExportPill: TextView
    private lateinit var logScrollView: ScrollView
    private lateinit var sectorMapView: SectorTopographyView
    private lateinit var btnStartScan: TextView
    private lateinit var btnSafScan: TextView
    private lateinit var btnExport: TextView

    private lateinit var tvSafCount: TextView
    private lateinit var tvSafMeta: TextView
    private lateinit var tvCarvedCount: TextView
    private lateinit var tvCarvedMeta: TextView
    private lateinit var tvCacheCount: TextView
    private lateinit var tvCacheMeta: TextView

    private val logLines = LinkedList<String>()
    private val maxLogLines = 36

    private var jpgCount = 0
    private var pngCount = 0
    private var pdfCount = 0
    private var mp4Count = 0
    private var zipCount = 0
    private var cacheExcludedCount = 0
    private var lastSafBreakdown = SafBreakdown()
    private var isScanning = false
    private var isSafScanning = false
    private var isExporting = false
    private var pulseTick = 0L

    private var lastSessionMode: String = "NONE"
    private var lastSafSummary: LocalFolderScanner.ScanSummary? = null
    private val recoveredOtgFiles = mutableListOf<UsbScannerEngine.RecoveredFile>()

    private val prefs by lazy {
        getSharedPreferences("hardem_saf_prefs", Context.MODE_PRIVATE)
    }

    private val safFolderPicker = registerForActivityResult(
        ActivityResultContracts.OpenDocumentTree()
    ) { treeUri: Uri? ->
        if (treeUri == null) {
            setLiveTranslation("تم إلغاء اختيار المجلد")
            appendLog("SAF :: FOLDER SELECTION CANCELLED")
            return@registerForActivityResult
        }
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        try {
            contentResolver.takePersistableUriPermission(treeUri, flags)
        } catch (_: SecurityException) {
            try {
                contentResolver.takePersistableUriPermission(treeUri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            } catch (_: Exception) {
            }
        }
        prefs.edit().putString("last_tree_uri", treeUri.toString()).apply()
        runSafScan(treeUri)
    }

    private val vaultFolder: File by lazy {
        val base = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: filesDir
        File(base, "Hardem_Vault")
    }

    private val outputFolder: File by lazy {
        File(vaultFolder, "Recovered_Files")
    }

    private val usbPermissionAction = "com.hardem.forensics.USB_PERMISSION"

    private val usbReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                usbPermissionAction -> {
                    val device: UsbDevice? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        intent.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
                    } else {
                        @Suppress("DEPRECATION")
                        intent.getParcelableExtra(UsbManager.EXTRA_DEVICE)
                    }
                    val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
                    if (granted && device != null) {
                        activeDevice = device
                        val label = device.productName ?: device.deviceName
                        tvStatus.text = "USB OTG :: CONNECTED ($label)"
                        setLiveTranslation("تم منح صلاحية USB — جاهز لقراءة القطاعات")
                        appendLog("USB_HOST :: PERMISSION GRANTED -> ${device.deviceName}")
                        beginScanInternal(device)
                    } else {
                        setLiveTranslation("تم رفض صلاحية USB من المستخدم")
                        appendLog("USB_HOST :: PERMISSION DENIED BY USER")
                    }
                }
                UsbManager.ACTION_USB_DEVICE_ATTACHED -> detectUsbDevice()
                UsbManager.ACTION_USB_DEVICE_DETACHED -> {
                    val detached: UsbDevice? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        intent.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
                    } else {
                        @Suppress("DEPRECATION")
                        intent.getParcelableExtra(UsbManager.EXTRA_DEVICE)
                    }
                    if (detached == null || activeDevice == null || detached.deviceId == activeDevice?.deviceId) {
                        activeDevice = null
                        stopScanInternal(
                            "USB_HOST :: TARGET MEDIA REMOVED",
                            "USB OTG :: NO DEVICE ATTACHED (لا يوجد جهاز موصل)",
                            "تم فصل وسيط USB — الفحص متوقف"
                        )
                    }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        usbManager = getSystemService(Context.USB_SERVICE) as UsbManager
        @Suppress("DEPRECATION")
        window.statusBarColor = Color.parseColor("#050608")
        @Suppress("DEPRECATION")
        window.navigationBarColor = Color.parseColor("#050608")

        setContentView(buildForensicLayout())
        registerUsbReceiver()
        detectUsbDevice()
    }

    override fun onDestroy() {
        stopTelemetryPulse()
        stopScanInternal(
            "USB_HOST :: ACTIVITY DESTROYED",
            tvStatus.text.toString(),
            "إغلاق الجلسة"
        )
        if (receiverRegistered) {
            try {
                unregisterReceiver(usbReceiver)
            } catch (_: Exception) {
            }
            receiverRegistered = false
        }
        super.onDestroy()
    }

    private fun buildForensicLayout(): View {
        val bgObsidian = Color.parseColor("#050608")
        val cardBg = Color.parseColor("#0D1218")
        val cardBorder = Color.parseColor("#232B36")
        val textTungsten = Color.parseColor("#D8DEE6")
        val textMuted = Color.parseColor("#7A8594")
        val amberGold = Color.parseColor("#E5A93C")
        val dimAmberBg = Color.parseColor("#1B160C")
        val dimAmberBorder = Color.parseColor("#4D3914")
        val okGreen = Color.parseColor("#22C55E")

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bgObsidian)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setPadding(dp(12), dp(12), dp(12), dp(10))
        }

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(2), 0, dp(10))
        }

        val serialBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }

        val tvSerial = TextView(this).apply {
            text = "SYS.HARDEM // READ-ONLY LOCK\nFORENSIC SECTOR CARVER • v2.1"
            setTextColor(textMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            typeface = Typeface.MONOSPACE
            setLineSpacing(dp(2).toFloat(), 1f)
        }

        val tvSecure = TextView(this).apply {
            text = "• SECURE"
            setTextColor(amberGold)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            typeface = Typeface.MONOSPACE
            setPadding(0, dp(2), 0, 0)
        }

        serialBox.addView(tvSerial)
        serialBox.addView(tvSecure)

        val brandBox = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                marginStart = dp(10)
            }
        }

        val tvFingerprintBackdrop = TextView(this).apply {
            text = "FP"
            setTextColor(amberGold)
            alpha = 0.16f
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 36f)
            gravity = Gravity.CENTER
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER
            )
        }

        val tvBrand = TextView(this).apply {
            text = "هاردم"
            setTextColor(textTungsten)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 26f)
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER
            )
        }

        brandBox.addView(tvFingerprintBackdrop)
        brandBox.addView(tvBrand)

        header.addView(serialBox)
        header.addView(brandBox)
        root.addView(header)

        val cardsRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(8)
            }
        }

        fun makeCard(titleAr: String, titleEn: String, marginEndDp: Int): Triple<LinearLayout, TextView, TextView> {
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                background = roundedBox(cardBg, cardBorder, dp(10))
                setPadding(dp(10), dp(9), dp(10), dp(9))
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(marginEndDp)
                }
            }
            val tvTitleAr = TextView(this).apply {
                text = titleAr
                setTextColor(textTungsten)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f)
                typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            }
            val tvTitleEn = TextView(this).apply {
                text = titleEn
                setTextColor(textMuted)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 8.5f)
                typeface = Typeface.MONOSPACE
            }
            val tvCount = TextView(this).apply {
                text = "0"
                setTextColor(textTungsten)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 22f)
                typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
                setPadding(0, dp(4), 0, dp(2))
            }
            val tvMeta = TextView(this).apply {
                text = "—"
                setTextColor(textMuted)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 9f)
                typeface = Typeface.MONOSPACE
            }
            card.addView(tvTitleAr)
            card.addView(tvTitleEn)
            card.addView(tvCount)
            card.addView(tvMeta)
            return Triple(card, tvCount, tvMeta)
        }

        val (safCard, safCountView, safMetaView) = makeCard("جرد SAF", "SAF INVENTORY", 6)
        tvSafCount = safCountView
        tvSafMeta = safMetaView.apply {
            setTextColor(okGreen)
            text = "SHA-256: READY"
        }

        val (carvedCard, carvedCountView, carvedMetaView) = makeCard("الملفات المستخرجة", "CARVED FILES", 6)
        tvCarvedCount = carvedCountView.apply { setTextColor(amberGold) }
        tvCarvedMeta = carvedMetaView.apply { text = "JPG: 0 | PNG: 0" }

        val (cacheCard, cacheCountView, cacheMetaView) = makeCard("الكاش والمعاينات", "CACHE / EXCLUDED", 0)
        tvCacheCount = cacheCountView.apply { setTextColor(textMuted) }
        tvCacheMeta = cacheMetaView.apply { text = "مستبعد من الاستعادة" }

        cardsRow.addView(safCard)
        cardsRow.addView(carvedCard)
        cardsRow.addView(cacheCard)
        root.addView(cardsRow)

        tvStatus = TextView(this).apply {
            text = "USB OTG :: NO DEVICE ATTACHED (لا يوجد جهاز موصل)"
            setTextColor(Color.parseColor("#C79A43"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            background = roundedBox(dimAmberBg, dimAmberBorder, dp(8))
            setPadding(dp(10), dp(8), dp(10), dp(8))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(8)
            }
        }
        root.addView(tvStatus)

        val matrixPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBox(cardBg, cardBorder, dp(10))
            setPadding(dp(10), dp(9), dp(10), dp(9))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(8)
            }
        }

        tvMetrics = TextView(this).apply {
            text = "[ RATE: 0.0 MB/s ]  [ BLOCK: 512B ]  [ PROGRESS: 0% ]"
            setTextColor(amberGold)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, dp(6))
        }
        matrixPanel.addView(tvMetrics)

        tvLiveStage = TextView(this).apply {
            text = "الترجمة الحية: في وضع الاستعداد — اختر فحص SAF أو المسح الخام"
            setTextColor(Color.parseColor("#D6B672"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            gravity = Gravity.START
            background = roundedBox(dimAmberBg, dimAmberBorder, dp(6))
            setPadding(dp(8), dp(5), dp(8), dp(5))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(8)
            }
        }
        matrixPanel.addView(tvLiveStage)

        sectorMapView = SectorTopographyView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(136)
            )
        }
        matrixPanel.addView(sectorMapView)

        tvClusters = TextView(this).apply {
            text = "[ JPG: 0 ]  [ PNG: 0 ]  [ MP4: 0 ]  [ PDF: 0 ]  [ ZIP: 0 ]"
            setTextColor(amberGold)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, 0)
        }
        matrixPanel.addView(tvClusters)
        root.addView(matrixPanel)

        val logPanel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedBox(cardBg, cardBorder, dp(10))
            setPadding(dp(10), dp(8), dp(10), dp(8))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            ).apply {
                bottomMargin = dp(8)
            }
        }

        val tvLogTitle = TextView(this).apply {
            text = "--- AUDIT & FORENSIC LOG ---"
            setTextColor(textMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9f)
            typeface = Typeface.MONOSPACE
            setPadding(0, 0, 0, dp(4))
        }
        logPanel.addView(tvLogTitle)

        logScrollView = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }

        tvLogStream = TextView(this).apply {
            text = "0x00000000 :: SYS.HARDEM READY // USB OTG & SAF CHAIN ENABLED\n"
            setTextColor(Color.parseColor("#B6C0CC"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
            typeface = Typeface.MONOSPACE
            setLineSpacing(dp(2).toFloat(), 1f)
        }

        logScrollView.addView(tvLogStream)
        logPanel.addView(logScrollView)
        root.addView(logPanel)

        tvExportPill = TextView(this).apply {
            text = "تم التصدير: Download/Hardem_Exports"
            setTextColor(textTungsten)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            background = roundedBox(cardBg, cardBorder, dp(16))
            setPadding(dp(14), dp(5), dp(14), dp(5))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                bottomMargin = dp(8)
            }
        }
        root.addView(tvExportPill)

        val btnBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(48)
            )
        }

        btnExport = TextView(this).apply {
            text = "تصدير السجل"
            setTextColor(textTungsten)
            background = roundedBox(cardBg, cardBorder, dp(8))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f).apply {
                marginEnd = dp(6)
            }
            setOnClickListener { exportSessionSummary() }
        }

        btnSafScan = TextView(this).apply {
            text = "فحص SAF"
            setTextColor(amberGold)
            background = roundedBox(dimAmberBg, dimAmberBorder, dp(8))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f).apply {
                marginEnd = dp(6)
            }
            setOnClickListener { launchSafFolderPicker() }
        }

        btnStartScan = TextView(this).apply {
            text = "⚡ المسح الخام"
            setTextColor(bgObsidian)
            background = roundedBox(amberGold, amberGold, dp(8))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f)
            setOnClickListener { onScanButtonClicked() }
        }

        btnBar.addView(btnExport)
        btnBar.addView(btnSafScan)
        btnBar.addView(btnStartScan)
        root.addView(btnBar)

        return root
    }

    private fun classifySafArtifact(relativePath: String, sizeBytes: Long): Pair<SafBucket, String> {
        val lower = relativePath.lowercase(Locale.US)
        val ext = lower.substringAfterLast('.', "")

        if (sizeBytes == 0L || lower.endsWith("/.nomedia") || lower == ".nomedia") {
            return SafBucket.ZERO_BYTE_EXCLUDED to ext
        }
        if (lower.endsWith(".tmp") || lower.endsWith(".temp") || lower.endsWith(".partial")) {
            return SafBucket.TEMP_EXCLUDED to ext
        }
        if (
            lower.endsWith(".bizprofile") ||
            lower.endsWith(".thumbnail") ||
            lower.contains("/thumbnails/") ||
            lower.contains("/.thumbs/") ||
            lower.contains("/cache/") ||
            lower.contains("/status_")
        ) {
            return SafBucket.CACHE_EXCLUDED to ext
        }
        if (ext == "crypt14" || ext == "crypt15" || ext == "db" || ext == "sqlite" || lower.contains(".crypt14")) {
            return SafBucket.DB_ENCRYPTED to ext
        }
        return when (ext) {
            "jpg", "jpeg", "png", "mp4", "pdf", "zip" -> SafBucket.RECOVERABLE_MEDIA to ext
            else -> SafBucket.OTHER_VERIFIED to ext
        }
    }

    private fun updateSummaryCards() {
        val carvedTotal = jpgCount + pngCount
        tvCarvedCount.text = carvedTotal.toString()
        tvCarvedMeta.text = "JPG: $jpgCount | PNG: $pngCount"
        tvCacheCount.text = cacheExcludedCount.toString()
        tvCacheMeta.text = if (lastSessionMode == "SAF") {
            "كاش ${lastSafBreakdown.cacheExcluded} | مؤقت ${lastSafBreakdown.tempExcluded} | صفري ${lastSafBreakdown.zeroByteExcluded}"
        } else {
            "مستبعد من الاستعادة"
        }
    }

    private fun startTelemetryPulse(mode: String) {
        stopTelemetryPulse()
        pulseTick = 0L
        val amberGold = Color.parseColor("#E5A93C")
        val brightGold = Color.parseColor("#F4C76A")

        telemetryPulseJob = lifecycleScope.launch {
            while (isActive && (isSafScanning || isScanning || isExporting)) {
                pulseTick++
                val totalCells = 16 * 6
                val cursor = ((pulseTick * 2L) % totalCells).toInt()
                val ratio = cursor.toFloat() / totalCells.toFloat()

                when (mode) {
                    "SAF" -> {
                        val phaseMsg = when ((pulseTick / 12L) % 3L) {
                            0L -> "قراءة شجرة الملفات والمدخلات عبر SAF"
                            1L -> "حساب بصمات SHA-256 وبناء سلسلة التحقق"
                            else -> "تدقيق الامتدادات والتحقق من سلامة السلسلة"
                        }
                        tvLiveStage.text = "الترجمة الحية: $phaseMsg"
                        tvMetrics.text = "[ SAF: STREAM ]  [ CURSOR: $cursor/$totalCells ]  [ CHAIN: LIVE ]"
                        sectorMapView.advanceSweep(ratio, cursor, isExportStage = false)
                    }
                    "EXPORT" -> {
                        val exportStep = when ((pulseTick / 8L) % 3L) {
                            0L -> "كتابة session_summary.txt في الخزنة"
                            1L -> "تدقيق السلسلة وإنتاج audit_report.txt"
                            else -> "نقل التقارير إلى Download/Hardem_Exports"
                        }
                        tvLiveStage.text = "الترجمة الحية: $exportStep"
                        tvMetrics.text = "[ EXPORT: PIPE ]  [ STAGE: ${(pulseTick / 8L) % 3L + 1}/3 ]  [ VAULT -> DL ]"
                        sectorMapView.advanceSweep(ratio, cursor, isExportStage = true)
                    }
                    else -> {
                        tvLiveStage.text = "الترجمة الحية: مسح تسلسلي لقطاعات 512B"
                        sectorMapView.advanceSweep(
                            sectorMapView.progressFraction.coerceAtLeast(ratio),
                            cursor,
                            isExportStage = false
                        )
                    }
                }

                tvMetrics.setTextColor(if ((pulseTick % 4L) == 0L) brightGold else amberGold)
                delay(160L)
            }
            tvMetrics.setTextColor(amberGold)
        }
    }

    private fun stopTelemetryPulse() {
        telemetryPulseJob?.cancel()
        telemetryPulseJob = null
        sectorMapView.settle()
    }

    private fun flashClustersOnHit() {
        val highlight = Color.parseColor("#F4C76A")
        val normal = Color.parseColor("#E5A93C")
        tvClusters.setTextColor(highlight)
        tvClusters.postDelayed({
            if (!isFinishing && !isDestroyed) {
                tvClusters.setTextColor(normal)
            }
        }, 220L)
    }

    private fun setLiveTranslation(message: String) {
        tvLiveStage.text = "الترجمة الحية: $message"
    }

    private fun launchSafFolderPicker() {
        if (isSafScanning) {
            setLiveTranslation("فحص SAF قيد التشغيل حالياً")
            appendLog("SAF :: SCAN ALREADY IN PROGRESS")
            return
        }
        val savedUri = prefs.getString("last_tree_uri", null)?.let { Uri.parse(it) }
        setLiveTranslation("بانتظار اختيار المجلد المطلوب فحصه")
        safFolderPicker.launch(savedUri)
    }

    private fun runSafScan(treeUri: Uri) {
        lastSessionMode = "SAF"
        recoveredOtgFiles.clear()
        isSafScanning = true
        btnSafScan.text = "جاري الفحص..."
        jpgCount = 0
        pngCount = 0
        pdfCount = 0
        mp4Count = 0
        zipCount = 0
        cacheExcludedCount = 0
        lastSafBreakdown = SafBreakdown()
        updateClustersText()
        updateSummaryCards()
        sectorMapView.reset()
        startTelemetryPulse("SAF")
        appendLog("SAF :: SCAN STARTED -> $treeUri")

        LocalFolderScanner.scanTreeAsync(
            scope = lifecycleScope,
            context = this,
            treeUri = treeUri
        ) { result ->
            isSafScanning = false
            stopTelemetryPulse()
            btnSafScan.text = "فحص SAF"
            result.onSuccess { summary ->
                lastSafSummary = summary
                val breakdown = SafBreakdown()
                summary.artifacts.forEach { item ->
                    val (bucket, ext) = classifySafArtifact(item.relativePath, item.sizeBytes)
                    when (bucket) {
                        SafBucket.ZERO_BYTE_EXCLUDED -> breakdown.zeroByteExcluded++
                        SafBucket.TEMP_EXCLUDED -> breakdown.tempExcluded++
                        SafBucket.CACHE_EXCLUDED -> breakdown.cacheExcluded++
                        SafBucket.DB_ENCRYPTED -> breakdown.dbEncrypted++
                        SafBucket.RECOVERABLE_MEDIA -> when (ext) {
                            "jpg", "jpeg" -> breakdown.jpg++
                            "png" -> breakdown.png++
                            "mp4" -> breakdown.mp4++
                            "pdf" -> breakdown.pdf++
                            "zip" -> breakdown.zip++
                        }
                        SafBucket.OTHER_VERIFIED -> Unit
                    }
                }
                jpgCount = breakdown.jpg
                pngCount = breakdown.png
                mp4Count = breakdown.mp4
                pdfCount = breakdown.pdf
                zipCount = breakdown.zip
                cacheExcludedCount = breakdown.totalExcluded
                lastSafBreakdown = breakdown

                updateClustersText()
                updateSummaryCards()
                flashClustersOnHit()
                sectorMapView.updateProgress(1f, summary.fileCount > 0)

                val mb = summary.totalBytes / (1024.0 * 1024.0)
                tvSafCount.text = summary.fileCount.toString()
                tvSafMeta.text = String.format(Locale.US, "%.2f MB • SHA-256 OK", mb)

                tvMetrics.text = "[ SAF FILES: ${summary.fileCount} ]  [ SKIP: ${summary.skippedCount} ]  [ CHAIN: OK ]"
                setLiveTranslation("اكتمل فحص ${summary.fileCount} ملفاً — السلسلة موثقة")
                appendLog("SAF :: FILES=${summary.fileCount} EXCLUDED=${breakdown.totalExcluded} (C=${breakdown.cacheExcluded}/T=${breakdown.tempExcluded}/Z=${breakdown.zeroByteExcluded}) DB=${breakdown.dbEncrypted} SKIP=${summary.skippedCount}")
            }.onFailure { err ->
                sectorMapView.reset()
                setLiveTranslation("تعذر إتمام الفحص — راجع السجل")
                appendLog("SAF_ERR :: ${err.message ?: err.javaClass.simpleName}")
            }
        }
    }

    private fun registerUsbReceiver() {
        val filter = IntentFilter().apply {
            addAction(usbPermissionAction)
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(usbReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(usbReceiver, filter)
        }
        receiverRegistered = true
    }

    private fun detectUsbDevice() {
        val device = usbManager.deviceList.values.firstOrNull()
        activeDevice = device
        if (device == null) {
            tvStatus.text = "USB OTG :: NO DEVICE ATTACHED (لا يوجد جهاز موصل)"
            setLiveTranslation("لا يوجد جهاز USB موصول — فحص SAF متاح")
            return
        }
        val label = device.productName ?: device.deviceName
        tvStatus.text = "USB OTG :: DETECTED ($label)"
        setLiveTranslation("تم اكتشاف وسيط USB ($label) بوضع قراءة فقط")
        appendLog("USB_HOST :: DEVICE FOUND -> ${device.deviceName}")
    }

    private fun onScanButtonClicked() {
        if (isScanning) {
            stopScanInternal(
                "SCAN :: ABORTED BY OPERATOR",
                tvStatus.text.toString(),
                "تم إيقاف المسح الخام يدوياً"
            )
            return
        }
        val device = activeDevice ?: usbManager.deviceList.values.firstOrNull()
        if (device == null) {
            setLiveTranslation("لا يوجد جهاز USB موصول للمسح الخام")
            appendLog("USB_HOST :: NO USB DEVICE ATTACHED")
            return
        }
        activeDevice = device
        if (usbManager.hasPermission(device)) {
            beginScanInternal(device)
        } else {
            val intent = Intent(usbPermissionAction).apply {
                setPackage(packageName)
                putExtra(UsbManager.EXTRA_DEVICE, device)
            }
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            val pendingIntent = PendingIntent.getBroadcast(this, 0, intent, flags)
            usbManager.requestPermission(device, pendingIntent)
            setLiveTranslation("طلب صلاحية الوصول إلى جهاز USB")
            appendLog("USB_HOST :: REQUESTING PERMISSION -> ${device.deviceName}")
        }
    }

    private fun beginScanInternal(device: UsbDevice) {
        if (isScanning) return
        lastSessionMode = "OTG"
        lastSafSummary = null
        recoveredOtgFiles.clear()
        jpgCount = 0
        pngCount = 0
        pdfCount = 0
        mp4Count = 0
        zipCount = 0
        cacheExcludedCount = 0
        lastSafBreakdown = SafBreakdown()
        updateClustersText()
        updateSummaryCards()
        sectorMapView.reset()

        val engine = UsbScannerEngine(usbManager, outputFolder)
        scannerEngine = engine
        isScanning = true
        btnStartScan.text = "إيقاف ■"
        startTelemetryPulse("USB")

        scannerJob = lifecycleScope.launch {
            try {
                engine.startRawScan(device, object : UsbScannerEngine.Listener {
                    override fun onLog(line: String, isMatch: Boolean) {
                        runOnUiThread {
                            appendLog(line)
                            if (isMatch) setLiveTranslation("تم رصد توقيع ملف خام")
                        }
                    }

                    override fun onProgress(scannedSectors: Long, totalSectors: Long, speedMbPerSec: Double) {
                        val pct = if (totalSectors > 0L) ((scannedSectors * 100L) / totalSectors).toInt().coerceIn(0, 100) else 0
                        val ratio = if (totalSectors > 0L) scannedSectors.toFloat() / totalSectors.toFloat() else 0f
                        runOnUiThread {
                            tvMetrics.text = String.format(
                                Locale.US,
                                "[ RATE: %.1f MB/s ]  [ BLOCK: 512B ]  [ PROGRESS: %d%% ]",
                                speedMbPerSec,
                                pct
                            )
                            setLiveTranslation("قراءة القطاعات: $pct% بسرعة ${String.format(Locale.US, "%.1f", speedMbPerSec)} MB/s")
                            sectorMapView.updateProgress(ratio, false)
                        }
                    }

                    override fun onFileRecovered(item: UsbScannerEngine.RecoveredFile) {
                        runOnUiThread {
                            recoveredOtgFiles.add(item)
                            when (item.ext.lowercase(Locale.US)) {
                                "jpg", "jpeg" -> jpgCount++
                                "png" -> pngCount++
                                "pdf" -> pdfCount++
                                "mp4" -> mp4Count++
                                "zip" -> zipCount++
                            }
                            updateClustersText()
                            updateSummaryCards()
                            flashClustersOnHit()
                            setLiveTranslation("التقاط ملف ${item.ext.uppercase(Locale.US)} خام")
                            sectorMapView.updateProgress(sectorMapView.progressFraction, true)
                        }
                    }

                    override fun onFinished(totalFound: Int) {
                        runOnUiThread {
                            stopTelemetryPulse()
                            isScanning = false
                            scannerEngine = null
                            btnStartScan.text = "⚡ المسح الخام"
                            setLiveTranslation("اكتمل المسح الخام — الملفات المستخرجة: $totalFound")
                            appendLog("SCAN :: FINISHED (TOTAL=$totalFound)")
                        }
                    }

                    override fun onError(message: String) {
                        runOnUiThread {
                            stopTelemetryPulse()
                            isScanning = false
                            scannerEngine = null
                            btnStartScan.text = "⚡ المسح الخام"
                            setLiveTranslation("خطأ أثناء المسح الخام — راجع السجل")
                            appendLog("ERR :: $message")
                        }
                    }
                })
            } finally {
                if (scannerEngine === engine) {
                    scannerEngine = null
                }
                stopTelemetryPulse()
                isScanning = false
                btnStartScan.text = "⚡ المسح الخام"
            }
        }
    }

    private fun stopScanInternal(logMsg: String, statusText: String, liveMsg: String) {
        stopTelemetryPulse()
        scannerJob?.cancel()
        scannerJob = null
        scannerEngine?.stop()
        scannerEngine = null
        isScanning = false
        btnStartScan.text = "⚡ المسح الخام"
        if (!isFinishing && !isDestroyed) {
            tvStatus.text = statusText
            setLiveTranslation(liveMsg)
            appendLog(logMsg)
        }
    }

    private fun exportSessionSummary() {
        if (isExporting) return
        isExporting = true
        val mode = lastSessionMode
        val snapshotLogs = logLines.toList()
        val snapshotSaf = if (mode == "SAF") lastSafSummary else null
        val snapshotOtg = if (mode == "OTG") recoveredOtgFiles.toList() else emptyList()

        val breakdown = if (mode == "SAF" && snapshotSaf != null) {
            SafBreakdown().apply {
                snapshotSaf.artifacts.forEach { item ->
                    val (bucket, ext) = classifySafArtifact(item.relativePath, item.sizeBytes)
                    when (bucket) {
                        SafBucket.ZERO_BYTE_EXCLUDED -> zeroByteExcluded++
                        SafBucket.TEMP_EXCLUDED -> tempExcluded++
                        SafBucket.CACHE_EXCLUDED -> cacheExcluded++
                        SafBucket.DB_ENCRYPTED -> dbEncrypted++
                        SafBucket.RECOVERABLE_MEDIA -> when (ext) {
                            "jpg", "jpeg" -> jpg++
                            "png" -> png++
                            "mp4" -> mp4++
                            "pdf" -> pdf++
                            "zip" -> zip++
                        }
                        SafBucket.OTHER_VERIFIED -> Unit
                    }
                }
            }
        } else {
            SafBreakdown(jpg = jpgCount, png = pngCount, mp4 = mp4Count, pdf = pdfCount, zip = zipCount)
        }

        val syncedCounts = "JPG=${breakdown.jpg} PNG=${breakdown.png} MP4=${breakdown.mp4} PDF=${breakdown.pdf} ZIP=${breakdown.zip}"
        val excludedTotal = if (mode == "SAF") breakdown.totalExcluded else cacheExcludedCount

        val vaultDir = vaultFolder
        val outPath = outputFolder.absolutePath

        startTelemetryPulse("EXPORT")
        lifecycleScope.launch {
            try {
                val reportPath = withContext(Dispatchers.IO) {
                    if (!vaultDir.exists() && !vaultDir.mkdirs()) {
                        throw IllegalStateException("FAILED_MKDIR")
                    }
                    val report = File(vaultDir, "session_summary.txt")
                    val content = buildString {
                        appendLine("HARDEM FORENSIC SESSION SUMMARY")
                        appendLine("MODE: $mode")
                        appendLine("OUTPUT_DIR: $outPath")
                        appendLine("COUNTS: $syncedCounts")
                        appendLine("EXCLUDED_CACHE_COUNT: $excludedTotal")
                        if (mode == "SAF") {
                            appendLine("SAF_BREAKDOWN: CACHE=${breakdown.cacheExcluded} TEMP=${breakdown.tempExcluded} ZERO_BYTE=${breakdown.zeroByteExcluded} DB_CRYPT=${breakdown.dbEncrypted}")
                        }
                        if (mode == "OTG") {
                            appendLine("OTG_RECOVERED_COUNT: ${snapshotOtg.size}")
                            appendLine("--- OTG CARVED FILES ---")
                            snapshotOtg.forEach { item ->
                                appendLine("${item.name} | ${item.ext} | LBA=${item.sector} | ${item.offsetHex} | ${item.sizeBytes}B")
                            }
                        } else if (mode == "SAF" && snapshotSaf != null) {
                            appendLine("SAF_TREE: ${snapshotSaf.treeUri}")
                            appendLine("SAF_FILES: ${snapshotSaf.fileCount}")
                            appendLine("SAF_SKIPPED: ${snapshotSaf.skippedCount}")
                            appendLine("SAF_TOTAL_BYTES: ${snapshotSaf.totalBytes}")
                            appendLine("SAF_CHAIN_SHA256: ${snapshotSaf.chainDigestSha256}")
                            snapshotSaf.limitations.forEach { appendLine("SAF_LIMITATION: $it") }
                            appendLine("--- SAF ARTIFACTS ---")
                            snapshotSaf.artifacts.forEach { item ->
                                appendLine("${item.relativePath} | ${item.sizeBytes}B | ${item.sha256}")
                            }
                        } else {
                            appendLine("SAF_CHAIN_SHA256: NONE")
                        }
                        appendLine("--- LOGS ---")
                        snapshotLogs.forEach { appendLine(it) }
                    }
                    report.writeText(content, Charsets.UTF_8)
                    report.absolutePath
                }
                appendLog("EXPORT :: SAVED -> $reportPath")

                VaultAuditBridge.runAuditIfEnabledAsync(
                    scope = lifecycleScope,
                    context = this@MainActivity,
                    outputFolder = vaultDir
                ) { auditResult ->
                    appendLog("AUDIT :: ${auditResult.message}")
                    saveReportsToDownloads(vaultDir)
                }
            } catch (e: Exception) {
                stopTelemetryPulse()
                setLiveTranslation("فشل تصدير التقرير — راجع السجل")
                appendLog("EXPORT_ERR :: ${e.message ?: e.javaClass.simpleName}")
                isExporting = false
            }
        }
    }

    private fun saveReportsToDownloads(vaultDir: File) {
        val targets = listOf("session_summary.txt", "audit_report.txt")
        lifecycleScope.launch {
            try {
                val saved = withContext(Dispatchers.IO) {
                    val result = mutableListOf<String>()
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        val resolver = contentResolver
                        for (name in targets) {
                            val src = File(vaultDir, name)
                            if (!src.exists()) continue

                            val relPath = "${Environment.DIRECTORY_DOWNLOADS}/Hardem_Exports"
                            val selection = "${MediaStore.Downloads.DISPLAY_NAME}=? AND ${MediaStore.Downloads.RELATIVE_PATH}=?"
                            val args = arrayOf(name, "$relPath/")
                            resolver.query(
                                MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                                arrayOf(MediaStore.Downloads._ID),
                                selection,
                                args,
                                null
                            )?.use { cursor ->
                                while (cursor.moveToNext()) {
                                    val id = cursor.getLong(0)
                                    val existingUri = Uri.withAppendedPath(MediaStore.Downloads.EXTERNAL_CONTENT_URI, id.toString())
                                    resolver.delete(existingUri, null, null)
                                }
                            }

                            val values = ContentValues().apply {
                                put(MediaStore.Downloads.DISPLAY_NAME, name)
                                put(MediaStore.Downloads.MIME_TYPE, "text/plain")
                                put(MediaStore.Downloads.RELATIVE_PATH, relPath)
                                put(MediaStore.Downloads.IS_PENDING, 1)
                            }
                            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                                ?: throw IllegalStateException("MEDIASTORE_INSERT_FAILED_$name")
                            try {
                                resolver.openOutputStream(uri, "wt")?.use { out ->
                                    src.inputStream().use { it.copyTo(out) }
                                    out.flush()
                                } ?: throw IllegalStateException("OPEN_STREAM_FAILED_$name")

                                val done = ContentValues().apply {
                                    put(MediaStore.Downloads.IS_PENDING, 0)
                                }
                                resolver.update(uri, done, null, null)
                                result.add(name)
                            } catch (e: Exception) {
                                resolver.delete(uri, null, null)
                                throw e
                            }
                        }
                    } else {
                        @Suppress("DEPRECATION")
                        val downloadsDir = File(
                            Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                            "Hardem_Exports"
                        )
                        if (!downloadsDir.exists() && !downloadsDir.mkdirs()) {
                            throw IllegalStateException("FAILED_MKDIR_DOWNLOADS")
                        }
                        for (name in targets) {
                            val src = File(vaultDir, name)
                            if (!src.exists()) continue
                            val dest = File(downloadsDir, name)
                            src.copyTo(dest, overwrite = true)
                            result.add(name)
                        }
                    }
                    result
                }
                if (saved.isEmpty()) {
                    setLiveTranslation("لم يُعثر على ملفات تقارير لنسخها")
                    appendLog("DL_EXPORT :: NO REPORT FILES FOUND")
                } else {
                    tvExportPill.text = "تم التصدير: Download/Hardem_Exports"
                    setLiveTranslation("تم حفظ التقارير في Download/Hardem_Exports")
                    appendLog("DL_EXPORT :: SAVED -> Download/Hardem_Exports/${saved.joinToString(", ")}")
                }
            } catch (e: Exception) {
                setLiveTranslation("خطأ أثناء نسخ التقرير إلى التنزيلات")
                appendLog("DL_EXPORT_ERR :: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                stopTelemetryPulse()
                isExporting = false
            }
        }
    }

    private fun roundedBox(fillColor: Int, strokeColor: Int, radiusPx: Int): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            setColor(fillColor)
            setStroke(dp(1), strokeColor)
            cornerRadius = radiusPx.toFloat()
        }

    private fun updateClustersText() {
        tvClusters.text = "[ JPG: $jpgCount ]  [ PNG: $pngCount ]  [ MP4: $mp4Count ]  [ PDF: $pdfCount ]  [ ZIP: $zipCount ]"
    }

    private fun appendLog(line: String) {
        if (logLines.size >= maxLogLines) logLines.removeFirst()
        logLines.addLast(line)
        tvLogStream.text = logLines.joinToString("\n") + "\n"
        logScrollView.post { logScrollView.fullScroll(View.FOCUS_DOWN) }
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value.toFloat(), resources.displayMetrics).toInt()

    private class SectorTopographyView(context: Context) : View(context) {
        var progressFraction: Float = 0f
            private set
        private var lastHit: Boolean = false
        private var isStreaming: Boolean = false
        private var isExportPipe: Boolean = false
        private var cursorIndex: Int = -1
        private val cellEnergy = FloatArray(16 * 6)

        private val gridPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#232B36")
            strokeWidth = 1.5f
            style = Paint.Style.STROKE
        }
        private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#2EE5A93C")
            style = Paint.Style.FILL
        }
        private val trailPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#66E5A93C")
            style = Paint.Style.FILL
        }
        private val headPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#F4C76A")
            style = Paint.Style.FILL
        }
        private val hitPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#E5A93C")
            style = Paint.Style.FILL
        }

        fun advanceSweep(fraction: Float, cursor: Int, isExportStage: Boolean) {
            progressFraction = fraction.coerceIn(0f, 1f)
            isStreaming = true
            isExportPipe = isExportStage
            cursorIndex = cursor.coerceIn(0, cellEnergy.lastIndex)

            for (i in cellEnergy.indices) {
                cellEnergy[i] = (cellEnergy[i] * 0.72f).let { if (it < 0.04f) 0f else it }
            }
            for (offset in 0..3) {
                val idx = (cursorIndex - offset + cellEnergy.size) % cellEnergy.size
                cellEnergy[idx] = (1f - offset * 0.22f).coerceAtLeast(0.2f)
            }
            invalidate()
        }

        fun updateProgress(fraction: Float, hit: Boolean) {
            progressFraction = fraction.coerceIn(0f, 1f)
            lastHit = hit
            if (hit && cursorIndex >= 0) {
                cellEnergy[cursorIndex] = 1f
            }
            invalidate()
        }

        fun settle() {
            isStreaming = false
            isExportPipe = false
            cursorIndex = -1
            for (i in cellEnergy.indices) cellEnergy[i] = 0f
            invalidate()
        }

        fun reset() {
            progressFraction = 0f
            lastHit = false
            settle()
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val w = width.toFloat()
            val h = height.toFloat()
            if (w <= 0f || h <= 0f) return

            val cols = 16
            val rows = 6
            val cellW = w / cols
            val cellH = h / rows

            val scannedW = w * progressFraction
            canvas.drawRect(0f, 0f, scannedW, h, fillPaint)

            for (r in 0 until rows) {
                for (c in 0 until cols) {
                    val idx = r * cols + c
                    val energy = cellEnergy[idx]
                    if (energy > 0.05f) {
                        val left = c * cellW
                        val top = r * cellH
                        val paint = if (idx == cursorIndex) headPaint else trailPaint
                        paint.alpha = (energy * (if (isExportPipe) 150 else 215)).toInt().coerceIn(20, 235)
                        canvas.drawRect(left + 2f, top + 2f, left + cellW - 2f, top + cellH - 2f, paint)
                    }
                }
            }

            canvas.drawRect(0f, 0f, w, h, gridPaint)
            for (c in 1 until cols) canvas.drawLine(c * cellW, 0f, c * cellW, h, gridPaint)
            for (r in 1 until rows) canvas.drawLine(0f, r * cellH, w, r * cellH, gridPaint)

            if (isStreaming || lastHit) {
                val markerX = if (isStreaming && cursorIndex >= 0) {
                    ((cursorIndex % cols) + 1) * cellW
                } else {
                    scannedW
                }
                if (markerX > 4f) {
                    canvas.drawRect((markerX - 6f).coerceAtLeast(0f), 0f, markerX, h, hitPaint)
                }
            }
        }
    }
}
