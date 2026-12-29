package com.junlin.sftp_cloud_drive

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.FrameLayout.LayoutParams.MATCH_PARENT
import android.widget.FrameLayout.LayoutParams.WRAP_CONTENT
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Offline CameraX + ZXing QR scanner (zero GMS, FLAG_SECURE, paste fallback). */
class QrScannerActivity : ComponentActivity() {
    companion object {
        const val EXTRA_QR_TEXT = "qr_text"
        const val EXTRA_PASTE_FALLBACK = "paste_fallback"
        const val EXTRA_TITLE = "extra_title"
        const val EXTRA_HINT = "extra_hint"
        const val EXTRA_PASTE_BUTTON_TEXT = "extra_paste_button_text"
        const val RESULT_PASTE_FALLBACK = RESULT_FIRST_USER + 1
        private const val DEFAULT_TITLE = "扫码接入网盘"
        private const val DEFAULT_HINT = "请将取景框对准另一台设备上的配对二维码"
        private const val DEFAULT_PASTE_BUTTON_TEXT = "改为粘贴配对链接"
    }

    private val analyzerExecutor = Executors.newSingleThreadExecutor()
    private val handled = AtomicBoolean(false)
    private lateinit var previewView: PreviewView
    private lateinit var statusText: TextView
    private lateinit var torchButton: Button
    private var activeCamera: Camera? = null
    private var torchEnabled = false
    private var pasteActionLabel: String = "粘贴配对链接"
    private val reader = MultiFormatReader().apply {
        setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true))
    }
    private val permissionLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) {
            startCamera()
        } else {
            statusText.text = "未获得相机权限，请在系统设置中授权，或点击下方「$pasteActionLabel」"
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val rawPasteText = intent.getStringExtra(EXTRA_PASTE_BUTTON_TEXT)?.trim()
        val hasCustomPaste = !rawPasteText.isNullOrEmpty()
        pasteActionLabel = if (hasCustomPaste) rawPasteText!!.removePrefix("改为") else "粘贴配对链接"
        setContentView(buildLayout(
            titleText = intent.getStringExtra(EXTRA_TITLE)?.trim().takeUnless { it.isNullOrEmpty() } ?: DEFAULT_TITLE,
            hintText = intent.getStringExtra(EXTRA_HINT)?.trim().takeUnless { it.isNullOrEmpty() } ?: DEFAULT_HINT,
            pasteButtonText = if (hasCustomPaste) rawPasteText!! else DEFAULT_PASTE_BUTTON_TEXT,
        ))
        when {
            !packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY) ->
                statusText.text = "当前设备无可用摄像头，请点击下方「$pasteActionLabel」"
            ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED ->
                startCamera()
            else -> permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    private fun dp(v: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

    private fun buildLayout(
        titleText: String,
        hintText: String,
        pasteButtonText: String,
    ): View {
        val root = FrameLayout(this).apply { setBackgroundColor(Color.BLACK) }
        previewView = PreviewView(this).apply { scaleType = PreviewView.ScaleType.FILL_CENTER }
        root.addView(previewView, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        root.addView(View(this).apply {
            background = GradientDrawable().apply {
                setColor(Color.TRANSPARENT); setStroke(dp(3), Color.parseColor("#E5FFFFFF")); cornerRadius = dp(20).toFloat()
            }
        }, FrameLayout.LayoutParams(dp(248), dp(248), Gravity.CENTER))

        val closeBtn = Button(this).apply {
            text = "关闭"; setTextColor(Color.WHITE); setBackgroundColor(Color.TRANSPARENT)
            setOnClickListener { setResult(RESULT_CANCELED); finish() }
        }
        val title = TextView(this).apply {
            text = titleText; setTextColor(Color.WHITE); gravity = Gravity.CENTER
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
        }
        torchButton = Button(this).apply {
            text = "开灯"; setTextColor(Color.WHITE); setBackgroundColor(Color.TRANSPARENT); visibility = View.INVISIBLE
            setOnClickListener {
                val cam = activeCamera ?: return@setOnClickListener
                if (!cam.cameraInfo.hasFlashUnit()) return@setOnClickListener
                torchEnabled = !torchEnabled
                cam.cameraControl.enableTorch(torchEnabled)
                text = if (torchEnabled) "关灯" else "开灯"
            }
        }
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(28), dp(16), dp(12)); setBackgroundColor(Color.parseColor("#66000000"))
            addView(closeBtn)
            addView(title, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
            addView(torchButton)
        }
        root.addView(topBar, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.TOP))

        statusText = TextView(this).apply {
            text = hintText; setTextColor(Color.WHITE); gravity = Gravity.CENTER
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        }
        val pasteBtn = Button(this).apply {
            text = pasteButtonText; setTextColor(Color.WHITE); setPadding(dp(24), dp(10), dp(24), dp(10))
            background = GradientDrawable().apply { setColor(Color.parseColor("#33FFFFFF")); cornerRadius = dp(12).toFloat() }
            setOnClickListener { setResult(RESULT_PASTE_FALLBACK, Intent().putExtra(EXTRA_PASTE_FALLBACK, true)); finish() }
        }
        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(24), dp(16), dp(24), dp(36)); setBackgroundColor(Color.parseColor("#88000000"))
            addView(statusText)
            addView(pasteBtn, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { topMargin = dp(14) })
        }
        root.addView(bottomBar, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, Gravity.BOTTOM))
        return root
    }

    private fun startCamera() {
        val future = ProcessCameraProvider.getInstance(this)
        future.addListener({
            try {
                val provider = future.get()
                val preview = Preview.Builder().build().also { it.surfaceProvider = previewView.surfaceProvider }
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                    .also { it.setAnalyzer(analyzerExecutor, ::analyzeImage) }
                provider.unbindAll()
                val cam = provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
                activeCamera = cam
                if (cam.cameraInfo.hasFlashUnit()) torchButton.visibility = View.VISIBLE
            } catch (_: Exception) {
                statusText.text = "无法打开摄像头，请点击下方「$pasteActionLabel」"
            }
        }, ContextCompat.getMainExecutor(this))
    }

    private fun analyzeImage(image: ImageProxy) {
        if (handled.get()) return image.close()
        try {
            val plane = image.planes.firstOrNull() ?: return
            val data = ByteArray(plane.rowStride * image.height)
            plane.buffer.get(data, 0, minOf(data.size, plane.buffer.remaining()))
            val src = PlanarYUVLuminanceSource(data, plane.rowStride, image.height, 0, 0, image.width, image.height, false)
            val text = reader.decodeWithState(BinaryBitmap(HybridBinarizer(src)))?.text?.trim()
            if (!text.isNullOrEmpty() && handled.compareAndSet(false, true)) {
                runOnUiThread { setResult(RESULT_OK, Intent().putExtra(EXTRA_QR_TEXT, text)); finish() }
            }
        } catch (_: NotFoundException) {
            // No QR code in frame.
        } catch (_: Exception) {
            // Continue scanning.
        } finally {
            reader.reset(); image.close()
        }
    }

    override fun onDestroy() {
        analyzerExecutor.shutdownNow()
        super.onDestroy()
    }
}
