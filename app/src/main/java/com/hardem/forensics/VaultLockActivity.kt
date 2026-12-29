package com.hardem.forensics

import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.text.InputType
import android.view.Gravity
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity

class VaultLockActivity : AppCompatActivity() {

    private lateinit var lockManager: VaultLockManager

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        lockManager = VaultLockManager(this)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setBackgroundColor(Color.parseColor("#0A0D12"))
            setPadding(48, 96, 48, 64)
        }

        val badge = TextView(this).apply {
            text = "SYS.HARDEM // LOCKED"
            setTextColor(Color.parseColor("#F5B942"))
            textSize = 13f
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
        }

        val title = TextView(this).apply {
            text = "هاردم"
            setTextColor(Color.WHITE)
            textSize = 32f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setPadding(0, 16, 0, 8)
        }

        val subtitle = TextView(this).apply {
            text = if (lockManager.hasPin()) {
                "أدخل رمز الأمان أو استخدم البصمة"
            } else {
                "تعيين رمز أمان جديد (4 أرقام على الأقل)"
            }
            setTextColor(Color.parseColor("#9AA5B4"))
            textSize = 14f
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, 36)
        }

        val pinInput = EditText(this).apply {
            hint = "رمز الأمان (PIN)"
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#6B7785"))
            setBackgroundColor(Color.parseColor("#141A23"))
            textSize = 18f
            gravity = Gravity.CENTER
            setPadding(32, 28, 32, 28)
        }

        val statusText = TextView(this).apply {
            text = ""
            setTextColor(Color.parseColor("#FF6B6B"))
            textSize = 13f
            gravity = Gravity.CENTER
            setPadding(0, 16, 0, 16)
        }

        val unlockBtn = Button(this).apply {
            text = if (lockManager.hasPin()) "فتح الخزنة" else "حفظ الرمز والدخول"
            setBackgroundColor(Color.parseColor("#F5B942"))
            setTextColor(Color.parseColor("#0A0D12"))
            typeface = Typeface.DEFAULT_BOLD
            setPadding(0, 28, 0, 28)
        }

        val biometricBtn = Button(this).apply {
            text = "فتح بالبصمة"
            setBackgroundColor(Color.parseColor("#1E293B"))
            setTextColor(Color.WHITE)
            setPadding(0, 24, 0, 24)
        }

        val spacer = LinearLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }

        val creditText = TextView(this).apply {
            text = "This application was built and developed By: A. Bilal Shehadeh"
            setTextColor(Color.parseColor("#7D8A99"))
            textSize = 12f
            typeface = Typeface.MONOSPACE
            gravity = Gravity.CENTER
            setPadding(0, 24, 0, 0)
        }

        unlockBtn.setOnClickListener {
            val pin = pinInput.text.toString().trim()
            if (pin.length < 4) {
                statusText.text = "الرمز يجب أن يكون 4 أرقام على الأقل"
                return@setOnClickListener
            }

            if (!lockManager.hasPin()) {
                lockManager.setPin(pin)
                openMainActivity()
            } else if (lockManager.verifyPin(pin)) {
                openMainActivity()
            } else {
                statusText.text = "رمز الأمان غير صحيح"
            }
        }

        biometricBtn.setOnClickListener {
            if (!lockManager.canUseBiometrics(this)) {
                statusText.text = "البصمة غير متاحة على هذا الجهاز، استخدم الرمز"
                return@setOnClickListener
            }
            lockManager.showBiometricPrompt(
                activity = this,
                onSuccess = { openMainActivity() },
                onFallbackToPin = { reason -> statusText.text = reason }
            )
        }

        root.addView(badge)
        root.addView(title)
        root.addView(subtitle)
        root.addView(pinInput)
        root.addView(statusText)
        root.addView(unlockBtn)

        val gap = LinearLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                20
            )
        }
        root.addView(gap)
        root.addView(biometricBtn)
        root.addView(spacer)
        root.addView(creditText)

        setContentView(root)

        if (lockManager.hasPin() && lockManager.canUseBiometrics(this)) {
            biometricBtn.performClick()
        }
    }

    private fun openMainActivity() {
        startActivity(Intent(this, MainActivity::class.java))
        finish()
    }
}
