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
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import java.io.File
import java.util.LinkedList

/**
 * Hardem Forensic Raw-Sector Carver UI
 * Custom Vanguard Industrial Telemetry Interface
 * Developer: Bilal Shehadeh Abu Ali
 */
class MainActivity : AppCompatActivity() {

    private lateinit var usbManager: UsbManager
    private var scannerEngine: UsbScannerEngine? = null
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

    private val outputFolder: File by lazy {
        val docs = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
        File(docs, "Hardem_Vault/Recovered_Files")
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
                        tvStatus.text = "USB OTG :: CONNECTED :: ${device.productName ?: "MASS_STORAGE"}\nSTATUS: HARDWARE READ-ONLY [LOCK_ACTIVE_WRITE_BLOCK]"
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
        window.statusBarColor = Color.parseColor("#050608")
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

        // 1. HEADER
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(4), 0, dp(10))
        }

        val tvBrand = TextView(this).apply {
            text = "هاردم"
            setTextColor(textTungsten)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 28f)
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            setPadding(0, 0, dp(14), 0)
        }

        val tvSerial = TextView(this).apply {
            text = "SYS.HARDEM //\nREAD-ONLY LOCK //\nFORENSIC SECTOR CARVER"
            setTextColor(textMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9.5f)
            typeface = Typeface.MONOSPACE
            setLineSpacing(dp(1).toFloat(), 1f)
        }

        header.addView(tvBrand)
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

        // 6. FOOTER WITH DEVELOPER ATTRIBUTION
        val tvFooter = TextView(this).apply {
            text = "TARGET: /Downloads/Hardem_Vault  //  DEV: Bilal Shehadeh Abu Ali"
            setTextColor(textMuted)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 9f)
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            setPadding(0, dp(8), 0, 0)
        }
        root.addView(tvFooter)

        return root
    }

    private fun onExportClicked() {
        Toast.makeText(
            this@MainActivity,
            "مسار الحفظ الفعلي:\n${outputFolder.absolutePath}",
            Toast.LENGTH_LONG
        ).show()

        lifecycleScope.launch {
            try {
                VaultAuditBridge.runAuditIfEnabledAsync(
                    context = this@MainActivity,
                    outputDir = outputFolder
                ) { result ->
                    runOnUiThread {
                        appendLog("AUDIT :: ${result.summary}")
                    }
                }
            } catch (e: Exception) {
                runOnUiThread {
                    appendLog("AUDIT_SKIP :: ${e.message ?: "BRIDGE_UNAVAILABLE"}")
                }
            }
        }
    }

    private fun onStartScanClicked() {
        if (isScanning) {
            scannerEngine?.stop()
            isScanning = false
            btnStartScan.text = "تشغيل المسح الخام ▶"
            appendLog("USER_ABORT :: SCAN HALTED")
            return
        }

        detectUsbDevice()
        val device = activeDevice
        if (device == null) {
            appendLog("ERROR :: NO USB MASS STORAGE DETECTED. CONNECT OTG DRIVE.")
            Toast.makeText(this, "يرجى توصيل فلاشة USB عبر OTG أولاً", Toast.LENGTH_SHORT).show()
            return
        }

        if (usbManager.hasPermission(device)) {
            beginScanInternal(device)
        } else {
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_MUTABLE
            } else 0
            val pi = PendingIntent.getBroadcast(this, 0, Intent(usbPermissionAction), flags)
            usbManager.requestPermission(device, pi)
        }
    }

    private fun beginScanInternal(device: UsbDevice) {
        jpgCount = 0; pngCount = 0; pdfCount = 0; mp4Count = 0; zipCount = 0
        updateClusterCounters()
        sectorMapView.reset()
        isScanning = true
        btnStartScan.text = "إيقاف المسح ■"

        val engine = UsbScannerEngine(usbManager, outputFolder)
        scannerEngine = engine

        lifecycleScope.launch {
            engine.startRawScan(device, object : UsbScannerEngine.Listener {
                override fun onLog(line: String, isMatch: Boolean) {
                    runOnUiThread { appendLog(line) }
                }

                override fun onProgress(scannedSectors: Long, totalSectors: Long, speedMbPerSec: Double) {
                    runOnUiThread {
                        val pct = if (totalSectors > 0) ((scannedSectors * 100) / totalSectors).toInt() else 0
                        tvMetrics.text = "[ RATE: %.1f MB/s ]  [ BLOCK: 512B ]  [ PROGRESS: %d%% ]".format(speedMbPerSec, pct)
                        sectorMapView.updateProgress(pct)
                    }
                }

                override fun onFileRecovered(item: UsbScannerEngine.RecoveredFile) {
                    runOnUiThread {
                        when (item.ext) {
                            "jpg" -> jpgCount++
                            "png" -> pngCount++
                            "pdf" -> pdfCount++
                            "mp4" -> mp4Count++
                            "zip" -> zipCount++
                        }
                        updateClusterCounters()
                        sectorMapView.markArtifactHit()
                    }
                }

                override fun onFinished(totalFound: Int) {
                    runOnUiThread {
                        isScanning = false
                        btnStartScan.text = "تشغيل المسح الخام ▶"
                        Toast.makeText(
                            this@MainActivity,
                            "اكتمل الفحص! تم استخراج $totalFound ملف فعلياً إلى Hardem_Vault",
                            Toast.LENGTH_LONG
                        ).show()
                    }
                }

                override fun onError(message: String) {
                    runOnUiThread {
                        isScanning = false
                        btnStartScan.text = "تشغيل المسح الخام ▶"
                        appendLog("ERR :: $message")
                    }
                }
            })
        }
    }

    private fun updateClusterCounters() {
        tvClusters.text = "[ JPG: $jpgCount ]  [ PNG: $pngCount ]  [ MP4: $mp4Count ]  [ PDF: $pdfCount ]  [ ZIP: $zipCount ]"
    }

    private fun appendLog(line: String) {
        logLines.add(line)
        while (logLines.size > maxLogLines) {
            logLines.removeFirst()
        }
        tvLogStream.text = logLines.joinToString("\n")
        logScrollView.post { logScrollView.fullScroll(View.FOCUS_DOWN) }
    }

    private fun detectUsbDevice() {
        val deviceList = usbManager.deviceList
        activeDevice = deviceList.values.firstOrNull()
        activeDevice?.let {
            tvStatus.text = "USB OTG :: CONNECTED :: ${it.productName ?: "STORAGE_MEDIA"}\nSTATUS: HARDWARE READ-ONLY [LOCK_ACTIVE_WRITE_BLOCK]"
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
            registerReceiver(usbReceiver, filter)
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        scannerEngine?.stop()
        try {
            unregisterReceiver(usbReceiver)
        } catch (_: Exception) {}
    }

    private fun hairline(color: Int): View = View(this).apply {
        setBackgroundColor(color)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            dp(1)
        )
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            resources.displayMetrics
        ).toInt()

    /**
     * Custom Sector Memory Topography Map View
     */
    inner class SectorTopographyView(context: Context) : View(context) {
        private val cols = 64
        private val rows = 24
        private val totalCells = cols * rows
        private val hits = BooleanArray(totalCells)
        private var currentProgress = 0

        private val bgPaint = Paint().apply { color = Color.parseColor("#0A0D12") }
        private val borderPaint = Paint().apply {
            color = Color.parseColor("#2A303A")
            style = Paint.Style.STROKE
            strokeWidth = 2f
        }
        private val scannedPaint = Paint().apply { color = Color.parseColor("#2E3845") }
        private val emptyPaint = Paint().apply { color = Color.parseColor("#131820") }
        private val hitPaint = Paint().apply { color = Color.parseColor("#E5A93C") }
        private val headPaint = Paint().apply { color = Color.parseColor("#FFFFFF") }

        fun reset() {
            currentProgress = 0
            for (i in hits.indices) hits[i] = false
            invalidate()
        }

        fun updateProgress(percent: Int) {
            currentProgress = percent.coerceIn(0, 100)
            invalidate()
        }

        fun markArtifactHit() {
            val idx = ((currentProgress / 100f) * totalCells).toInt().coerceIn(0, totalCells - 1)
            hits[idx] = true
            if (idx + 1 < totalCells) hits[idx + 1] = true
            invalidate()
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), bgPaint)

            val pad = 8f
            val cellW = (width - pad * 2) / cols
            val cellH = (height - pad * 2) / rows
            val scannedLimit = ((currentProgress / 100f) * totalCells).toInt()

            for (r in 0 until rows) {
                for (c in 0 until cols) {
                    val idx = r * cols + c
                    val x = pad + c * cellW
                    val y = pad + r * cellH
                    val paint = when {
                        hits[idx] -> hitPaint
                        idx == scannedLimit && currentProgress in 1..99 -> headPaint
                        idx < scannedLimit -> scannedPaint
                        else -> emptyPaint
                    }
                    canvas.drawRect(x + 1f, y + 1f, x + cellW - 1f, y + cellH - 1f, paint)
                }
            }

            canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), borderPaint)
        }
    }
}
