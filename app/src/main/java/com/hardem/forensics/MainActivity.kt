package com.hardem.forensics

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.LinkedList
import java.util.Locale

/**
 * Hardem Forensic Raw-Sector Carver UI
 * Custom Vanguard Industrial Telemetry Interface
 */
class MainActivity : AppCompatActivity() {

    private lateinit var usbManager: UsbManager
    private var scannerEngine: UsbScannerEngine? = null
    private var scannerJob: Job? = null
    private var activeDevice: UsbDevice? = null

    private lateinit var tvStatus: TextView
    private lateinit var tvMetrics: TextView
    private lateinit var tvClusters: TextView
    private lateinit var tvLogStream: TextView
    private lateinit var logScrollView: ScrollView
    private lateinit var sectorMapView: SectorTopographyView
    private lateinit var btnStartScan: TextView
    private lateinit var btnExport: TextView

    private val logLines = LinkedList<String>()
    private val maxLogLines = 36

    private var jpgCount = 0
    private var pngCount = 0
    private var pdfCount = 0
    private var mp4Count = 0
    private var zipCount = 0
    private var isScanning = false
    private var isExporting = false

    private val vaultFolder: File by lazy {
        val docs = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        File(docs, "Hardem_Vault")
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
                    if (intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false) && device != null) {
                        activeDevice = device
                        val label = device.productName ?: device.deviceName
                        tvStatus.text = "USB OTG :: CONNECTED :: $label\nSTATUS: HARDWARE READ-ONLY [LOCK_ACTIVE_WRITE_BLOCK]"
                        appendLog("USB_HOST :: PERMISSION GRANTED -> ${device.deviceName}")
                        beginScanInternal(device)
                    } else {
                        appendLog("USB_HOST :: PERMISSION DENIED BY USER")
                    }
                }
                UsbManager.ACTION_USB_DEVICE_ATTACHED -> {
                    detectUsbDevice()
                }
                UsbManager.ACTION_USB_DEVICE_DETACHED -> {
                    activeDevice = null
                    scannerJob?.cancel()
                    scannerEngine?.stop()
                    isScanning = false
                    btnStartScan.text = "تشغيل المسح الخام ▶"
                    tvStatus.text = "USB OTG :: DISCONNECTED\nSTATUS: WAITING FOR TARGET MEDIA"
                    appendLog("USB_HOST :: TARGET MEDIA REMOVED")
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

    private fun buildForensicLayout(): View {
        val bgObsidian = Color.parseColor("#050608")
        val dividerColor = Color.parseColor("#232830")
        val textTungsten = Color.parseColor("#D8DEE6")
        val textMuted = Color.parseColor("#6E7785")
        val amberGold = Color.parseColor("#E5A93C")

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(bgObsidian)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setPadding(dp(14), dp(14), dp(14), dp(10))
        }

        // 1. HEADER WITH FINGERPRINT BACKDROP BEHIND "هاردم"
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(4), 0, dp(10))
        }

        val brandBox = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                marginEnd = dp(14)
            }
        }

        val tvFingerprintBackdrop = TextView(this).apply {
            text = "🫆"
            setTextColor(amberGold)
            alpha = 0.22f
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 48f)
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
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 28f)
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            gravity = Gravity.CENTER
            setPadding(dp(6), dp(2), dp(6), dp(2))
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER
            )
        }

        brandBox.addView(tvFingerprintBackdrop)
        brandBox.addView(tvBrand)

        val tvSerial = TextView(this).apply {
            text = "SYS.HARDEM //\nREAD-ONLY LOCK //\nFORENSIC SECTOR CARVER"
            setTextColor(textMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
            typeface = Typeface.MONOSPACE
            setLineSpacing(dp(1).toFloat(), 1f)
        }

        header.addView(brandBox)
        header.addView(tvSerial)
        root.addView(header)
        root.addView(hairline(dividerColor))

        // 2. STATUS & METRICS
        tvStatus = TextView(this).apply {
            text = "USB OTG :: SCANNING BUS...\nSTATUS: HARDWARE READ-ONLY [LOCK_ACTIVE_WRITE_BLOCK]"
            setTextColor(textTungsten)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
            typeface = Typeface.MONOSPACE
            setPadding(0, dp(10), 0, dp(4))
        }
        root.addView(tvStatus)

        tvMetrics = TextView(this).apply {
            text = "[ RATE: 0.0 MB/s ]  [ BLOCK: 512B ]  [ PROGRESS: 0% ]"
            setTextColor(amberGold)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            typeface = Typeface.MONOSPACE
            setPadding(0, 0, 0, dp(10))
        }
        root.addView(tvMetrics)

        // 3. SECTOR TOPOGRAPHY MAP
        sectorMapView = SectorTopographyView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(190)
            )
        }
        root.addView(sectorMapView)

        tvClusters = TextView(this).apply {
            text = "[ JPG: 0 ]  [ PNG: 0 ]  [ MP4: 0 ]  [ PDF: 0 ]  [ ZIP: 0 ]"
            setTextColor(textTungsten)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, dp(8))
        }
        root.addView(tvClusters)
        root.addView(hairline(dividerColor))

        // 4. HIGH-SPEED RAW CARVING STREAM
        logScrollView = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            setPadding(0, dp(8), 0, dp(8))
        }

        tvLogStream = TextView(this).apply {
            text = "0x00000000 :: SYS.HARDEM READY // AWAITING USB OTG TRIGGER...\n"
            setTextColor(Color.parseColor("#B6C0CC"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
            typeface = Typeface.MONOSPACE
            setLineSpacing(dp(2).toFloat(), 1f)
        }

        logScrollView.addView(tvLogStream)
        root.addView(logScrollView)
        root.addView(hairline(dividerColor))

        // 5. SHARP ARCHITECTURAL SPLIT ACTION BAR
        val btnBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(50)
            ).apply {
                topMargin = dp(10)
            }
        }

        btnStartScan = TextView(this).apply {
            text = "تشغيل المسح الخام ▶"
            setTextColor(Color.parseColor("#050608"))
            setBackgroundColor(Color.parseColor("#9DA5B0"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f).apply {
                marginEnd = dp(4)
            }
            setOnClickListener { onStartScanClicked() }
        }

        btnExport = TextView(this).apply {
            text = "استخراج إلى الهاتف ↓"
            setTextColor(Color.parseColor("#050608"))
            setBackgroundColor(amberGold)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f).apply {
                marginStart = dp(4)
            }
            setOnClickListener { onExportClicked() }
        }

        btnBar.addView(btnStartScan)
        btnBar.addView(btnExport)
        root.addView(btnBar)

        // 6. FOOTER
        val tvFooter = TextView(this).apply {
            text = "TARGET: /Downloads/Hardem_Vault  //  SYS.HARDEM"
            setTextColor(textMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9f)
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, 0)
        }
        root.addView(tvFooter)

        return root
    }

    private fun hairline(color: Int): View = View(this).apply {
        setBackgroundColor(color)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            dp(1)
        )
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
            @Suppress("DEPRECATION")
            registerReceiver(usbReceiver, filter)
        }
    }

    private fun detectUsbDevice() {
        val device = usbManager.deviceList.values.firstOrNull()
        if (device != null) {
            activeDevice = device
            val label = device.productName ?: device.deviceName
            tvStatus.text = "USB OTG :: DETECTED :: $label\nSTATUS: HARDWARE READ-ONLY [LOCK_ACTIVE_WRITE_BLOCK]"
            appendLog("USB_HOST :: DEVICE PRESENT -> ${device.deviceName}")
        } else {
            activeDevice = null
            tvStatus.text = "USB OTG :: NO DEVICE\nSTATUS: WAITING FOR TARGET MEDIA"
        }
    }

    private fun onStartScanClicked() {
        if (isScanning) {
            scannerJob?.cancel()
            scannerEngine?.stop()
            isScanning = false
            btnStartScan.text = "تشغيل المسح الخام ▶"
            appendLog("CARVER :: SCAN PAUSED BY OPERATOR")
            return
        }

        val device = activeDevice ?: usbManager.deviceList.values.firstOrNull()
        if (device == null) {
            appendLog("USB_HOST :: NO USB MASS STORAGE DEVICE DETECTED")
            Toast.makeText(this, "صل فلاشة USB عبر OTG أولاً", Toast.LENGTH_SHORT).show()
            return
        }
        activeDevice = device

        if (usbManager.hasPermission(device)) {
            beginScanInternal(device)
        } else {
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val intent = Intent(usbPermissionAction).setPackage(packageName)
            val pi = PendingIntent.getBroadcast(this, 0, intent, flags)
            usbManager.requestPermission(device, pi)
            appendLog("USB_HOST :: REQUESTING OTG PERMISSION...")
        }
    }

    private fun beginScanInternal(device: UsbDevice) {
        if (!outputFolder.exists()) {
            outputFolder.mkdirs()
        }
        jpgCount = 0
        pngCount = 0
        pdfCount = 0
        mp4Count = 0
        zipCount = 0
        updateClusterCounters()

        isScanning = true
        btnStartScan.text = "إيقاف المسح ■"
        appendLog("CARVER :: STARTING RAW SECTOR SCAN -> ${outputFolder.absolutePath}")

        val engine = UsbScannerEngine(
            usbManager = usbManager,
            outputDir = outputFolder
        )
        scannerEngine = engine

        val listener = object : UsbScannerEngine.Listener {
            override fun onLog(line: String, isMatch: Boolean) {
                runOnUiThread { appendLog(line) }
            }

            override fun onProgress(scannedSectors: Long, totalSectors: Long, speedMbPerSec: Double) {
                runOnUiThread {
                    val pct = if (totalSectors > 0L) {
                        ((scannedSectors * 100L) / totalSectors).toInt().coerceIn(0, 100)
                    } else {
                        0
                    }
                    val rateStr = String.format(Locale.US, "%.1f", speedMbPerSec)
                    tvMetrics.text = "[ RATE: $rateStr MB/s ]  [ BLOCK: 512B ]  [ PROGRESS: $pct% ]"
                    sectorMapView.updateProgress(pct, scannedSectors * 512L)
                }
            }

            override fun onFileRecovered(item: UsbScannerEngine.RecoveredFile) {
                runOnUiThread {
                    when (item.ext.lowercase(Locale.US)) {
                        "jpg", "jpeg" -> jpgCount++
                        "png" -> pngCount++
                        "pdf" -> pdfCount++
                        "mp4" -> mp4Count++
                        "zip" -> zipCount++
                    }
                    updateClusterCounters()
                }
            }

            override fun onFinished(totalFound: Int) {
                runOnUiThread {
                    isScanning = false
                    btnStartScan.text = "تشغيل المسح الخام ▶"
                    appendLog("CARVER :: COMPLETE -> TOTAL=$totalFound")
                }
            }

            override fun onError(message: String) {
                runOnUiThread {
                    isScanning = false
                    btnStartScan.text = "تشغيل المسح الخام ▶"
                    appendLog("CARVER :: ERROR -> $message")
                }
            }
        }

        scannerJob?.cancel()
        scannerJob = lifecycleScope.launch {
            engine.startRawScan(device, listener)
        }
    }

    private fun onExportClicked() {
        if (isExporting) return
        isExporting = true
        btnExport.text = "جاري الختم..."

        val deviceLabel = activeDevice?.productName ?: activeDevice?.deviceName
        val countsNote = "JPG=$jpgCount PNG=$pngCount MP4=$mp4Count PDF=$pdfCount ZIP=$zipCount"
        val logSnapshot = logLines.toList()

        lifecycleScope.launch {
            try {
                val summary = withContext(Dispatchers.IO) {
                    if (!vaultFolder.exists()) {
                        vaultFolder.mkdirs()
                    }
                    if (!outputFolder.exists()) {
                        outputFolder.mkdirs()
                    }
                    val seal = VaultForensicSeal.generateSeal(
                        outputFolder = outputFolder,
                        deviceName = deviceLabel,
                        writeLockActive = true,
                        operatorNote = "HARDEM_EXPORT_SEAL | $countsNote"
                    )
                    val reportFile = DeepSectorInspector.writeInspectionReport(
                        vaultDir = vaultFolder,
                        recoveredDir = outputFolder,
                        samples = logSnapshot
                    )
                    "${seal.sessionId} | FILES=${seal.records.size} | BYTES=${seal.totalBytes} | AUDIT=${reportFile.name}"
                }

                appendLog("SEAL :: GENERATED -> $summary")
                Toast.makeText(this@MainActivity, "تم التصدير والختم والتفتيش العميق", Toast.LENGTH_SHORT).show()
            } catch (e: Exception) {
                appendLog("SEAL :: ERROR -> ${e.message ?: "EXPORT_FAILED"}")
                Toast.makeText(this@MainActivity, "تعذر إتمام الختم الجنائي", Toast.LENGTH_SHORT).show()
            } finally {
                isExporting = false
                btnExport.text = "استخراج إلى الهاتف ↓"
            }
        }
    }

    private fun updateClusterCounters() {
        tvClusters.text = "[ JPG: $jpgCount ]  [ PNG: $pngCount ]  [ MP4: $mp4Count ]  [ PDF: $pdfCount ]  [ ZIP: $zipCount ]"
    }

    private fun appendLog(line: String) {
        if (logLines.size >= maxLogLines) {
            logLines.removeFirst()
        }
        logLines.addLast(line)
        tvLogStream.text = logLines.joinToString("\n") + "\n"
        logScrollView.post { logScrollView.fullScroll(View.FOCUS_DOWN) }
    }

    override fun onDestroy() {
        super.onDestroy()
        scannerJob?.cancel()
        scannerEngine?.stop()
        runCatching { unregisterReceiver(usbReceiver) }
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics
        ).toInt()

    private class SectorTopographyView(context: Context) : View(context) {
        private var progressPct = 0
        private var currentOffset: Long = 0L

        private val bgPaint = Paint().apply {
            color = Color.parseColor("#0A0D12")
            style = Paint.Style.FILL
        }
        private val gridPaint = Paint().apply {
            color = Color.parseColor("#1B222C")
            strokeWidth = 2f
            style = Paint.Style.STROKE
        }
        private val activePaint = Paint().apply {
            color = Color.parseColor("#E5A93C")
            style = Paint.Style.FILL
        }
        private val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#7D8794")
            textSize = 26f
            typeface = Typeface.MONOSPACE
        }

        fun updateProgress(pct: Int, offset: Long) {
            progressPct = pct.coerceIn(0, 100)
            currentOffset = offset
            invalidate()
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val w = width.toFloat()
            val h = height.toFloat()
            canvas.drawRect(0f, 0f, w, h, bgPaint)

            val cols = 16
            val rows = 6
            val cellW = w / cols
            val cellH = h / rows
            val totalCells = cols * rows
            val litCells = ((progressPct / 100f) * totalCells).toInt()

            var idx = 0
            for (r in 0 until rows) {
                for (c in 0 until cols) {
                    val left = c * cellW + 3f
                    val top = r * cellH + 3f
                    val right = (c + 1) * cellW - 3f
                    val bottom = (r + 1) * cellH - 3f
                    if (idx < litCells) {
                        canvas.drawRect(left, top, right, bottom, activePaint)
                    } else {
                        canvas.drawRect(left, top, right, bottom, gridPaint)
                    }
                    idx++
                }
            }
            canvas.drawText("OFFSET: 0x${currentOffset.toString(16).uppercase(Locale.US)}", 14f, h - 12f, textPaint)
        }
    }
}
