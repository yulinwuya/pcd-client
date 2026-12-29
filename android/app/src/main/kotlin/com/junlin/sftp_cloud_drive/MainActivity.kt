package com.junlin.sftp_cloud_drive

import android.app.Activity
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.pdf.PdfRenderer
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.PersistableBundle
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.view.WindowManager
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.UnknownHostException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : FlutterActivity() {
    private val shareChannelName = "com.junlin.sftp_cloud_drive/share_intent"
    private val directSocketChannelName = "com.junlin.sftp_cloud_drive/direct_socket"
    private val pdfRendererChannelName = "com.junlin.sftp_cloud_drive/pdf_renderer"
    private val deviceSecurityChannelName = "com.junlin.sftp_cloud_drive/device_security"
    private val downloadStorageChannelName = "com.junlin.sftp_cloud_drive/download_storage"
    private val qrScanRequestCode = 0x51C0
    private val downloadTreeRequestCode = 0x51C1
    private val maxFilesPerBatch = 50
    private val maxBytesPerBatch = 512L * 1024L * 1024L
    private val maxDisplayNameChars = 180
    private val tunnelBufferBytes = 64 * 1024
    private val loopbackAcceptTimeoutMs = 5000

    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val tunnelExecutor = ThreadPoolExecutor(
        16,
        16,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue<Runnable>(32),
    ).apply { allowCoreThreadTimeOut(true) }
    private val pumpExecutor = ThreadPoolExecutor(
        16,
        16,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue<Runnable>(16),
    ).apply { allowCoreThreadTimeOut(true) }
    private val dnsExecutor = ThreadPoolExecutor(
        8,
        8,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue<Runnable>(16),
    ).apply { allowCoreThreadTimeOut(true) }
    private val pdfExecutor = Executors.newSingleThreadExecutor()
    private val secureRandom = SecureRandom()
    private val queueLock = Any()
    private val activeTunnels = ConcurrentHashMap<String, TunnelEntry>()
    private val activePdfDocs = ConcurrentHashMap<String, PdfDocEntry>()
    private val activeExports = ConcurrentHashMap<String, AtomicBoolean>()

    private var shareChannel: MethodChannel? = null
    private var directSocketChannel: MethodChannel? = null
    private var pdfRendererChannel: MethodChannel? = null
    private var deviceSecurityChannel: MethodChannel? = null
    private var downloadStorageChannel: MethodChannel? = null
    private var pendingQrResult: MethodChannel.Result? = null
    private var pendingDownloadTreeResult: MethodChannel.Result? = null
    private var flutterReady: Boolean = false
    private val pendingBatches = mutableListOf<Map<String, Any>>()

    private class PdfDocEntry(
        val renderer: PdfRenderer,
        val pfd: ParcelFileDescriptor,
    ) : Closeable {
        val lock = Any()
        @Volatile
        var closed: Boolean = false

        override fun close() {
            synchronized(lock) {
                if (closed) return
                closed = true
                try {
                    renderer.close()
                } catch (_: Exception) {
                    // Best-effort close.
                }
                try {
                    pfd.close()
                } catch (_: Exception) {
                    // Best-effort close.
                }
            }
        }
    }

    @Volatile
    private var destroyed: Boolean = false

    private class TunnelEntry(
        @Volatile var serverSocket: ServerSocket? = null,
        @Volatile var remoteSocket: Socket? = null,
        @Volatile var localSocket: Socket? = null,
    ) : Closeable {
        private val closedFlag = AtomicBoolean(false)
        private val stateLock = Any()

        val closed: Boolean
            get() = closedFlag.get()

        fun attachRemote(socket: Socket): Boolean {
            synchronized(stateLock) {
                if (closedFlag.get()) {
                    closeQuietly(socket)
                    return false
                }
                remoteSocket = socket
                return true
            }
        }

        fun attachServer(socket: ServerSocket): Boolean {
            synchronized(stateLock) {
                if (closedFlag.get()) {
                    closeQuietly(socket)
                    return false
                }
                serverSocket = socket
                return true
            }
        }

        fun attachLocal(socket: Socket): Boolean {
            synchronized(stateLock) {
                if (closedFlag.get()) {
                    closeQuietly(socket)
                    return false
                }
                localSocket = socket
                return true
            }
        }

        fun closeServerOnly() {
            val srv: ServerSocket?
            synchronized(stateLock) {
                srv = serverSocket
                serverSocket = null
            }
            closeQuietly(srv)
        }

        override fun close() {
            if (!closedFlag.compareAndSet(false, true)) return
            val srv: ServerSocket?
            val loc: Socket?
            val rem: Socket?
            synchronized(stateLock) {
                srv = serverSocket
                loc = localSocket
                rem = remoteSocket
                serverSocket = null
                localSocket = null
                remoteSocket = null
            }
            closeQuietly(srv)
            closeQuietly(loc)
            closeQuietly(rem)
        }

        private fun closeQuietly(closeable: Closeable?) {
            try {
                closeable?.close()
            } catch (_: Exception) {
                // Best-effort cleanup.
            }
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val share = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, shareChannelName)
        shareChannel = share
        share.setMethodCallHandler { call, result ->
            when (call.method) {
                "consumeInitialSharedFiles" -> {
                    val snapshot: List<Map<String, Any>>
                    synchronized(queueLock) {
                        flutterReady = true
                        snapshot = pendingBatches.toList()
                    }
                    result.success(snapshot)
                }
                "ackBatch" -> {
                    val batchId = call.arguments as? String
                    if (batchId != null) {
                        synchronized(queueLock) {
                            pendingBatches.removeAll { it["batchId"] == batchId }
                        }
                    }
                    result.success(null)
                }
                "releaseStagedFiles" -> {
                    val paths = call.arguments as? List<*>
                    if (paths != null) {
                        deleteStagedFilesSafely(paths)
                    }
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }

        val direct = MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            directSocketChannelName,
        )
        directSocketChannel = direct
        direct.setMethodCallHandler { call, result ->
            when (call.method) {
                "openDirectTunnel" -> {
                    val host = call.argument<String>("host")?.trim()
                    val port = call.argument<Int>("port")
                    val isLan = call.argument<Boolean>("isLan")
                    val timeoutMs = (call.argument<Int>("timeoutMs") ?: 3000).coerceIn(150, 30000)
                    if (host.isNullOrEmpty() || port == null || port !in 1..65535) {
                        result.error("INVALID_ARGS", "Invalid host or port for direct tunnel", null)
                        return@setMethodCallHandler
                    }
                    handleOpenDirectTunnel(host, port, isLan ?: isPrivateLanHost(host), timeoutMs, result)
                }
                "closeDirectTunnel" -> {
                    val tunnelId = call.arguments as? String
                    if (tunnelId != null) {
                        activeTunnels.remove(tunnelId)?.close()
                    }
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }

        val pdf = MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            pdfRendererChannelName,
        )
        pdfRendererChannel = pdf
        pdf.setMethodCallHandler { call, result ->
            when (call.method) {
                "openPdf" -> {
                    val path = call.argument<String>("path")?.trim()
                    if (path.isNullOrEmpty()) {
                        result.error("INVALID_ARGS", "Missing PDF file path", null)
                        return@setMethodCallHandler
                    }
                    handleOpenPdf(path, result)
                }
                "renderPage" -> {
                    val docId = call.argument<String>("docId")
                    val pageIndex = call.argument<Int>("pageIndex")
                    val targetWidth = (call.argument<Int>("targetWidthPx") ?: 1280)
                        .coerceIn(360, 2400)
                    if (docId.isNullOrEmpty() || pageIndex == null || pageIndex < 0) {
                        result.error("INVALID_ARGS", "Invalid PDF render args", null)
                        return@setMethodCallHandler
                    }
                    handleRenderPdfPage(docId, pageIndex, targetWidth, result)
                }
                "closePdf" -> {
                    val docId = call.arguments as? String
                    if (docId != null) {
                        pdfExecutor.execute {
                            activePdfDocs.remove(docId)?.close()
                        }
                    }
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }

        val security = MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            deviceSecurityChannelName,
        )
        deviceSecurityChannel = security
        security.setMethodCallHandler { call, result ->
            when (call.method) {
                "setFlagSecure" -> {
                    val enabled = call.arguments as? Boolean ?: false
                    runOnUiThread {
                        if (enabled) {
                            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        } else {
                            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        }
                        result.success(null)
                    }
                }
                "scanQrCode" -> {
                    if (pendingQrResult != null) {
                        result.error("BUSY", "QR scanner is already active", null)
                        return@setMethodCallHandler
                    }
                    pendingQrResult = result
                    try {
                        val scanIntent = Intent(this, QrScannerActivity::class.java).apply {
                            call.argument<String>("title")?.trim()?.takeIf { it.isNotEmpty() }?.let {
                                putExtra(QrScannerActivity.EXTRA_TITLE, it)
                            }
                            call.argument<String>("hint")?.trim()?.takeIf { it.isNotEmpty() }?.let {
                                putExtra(QrScannerActivity.EXTRA_HINT, it)
                            }
                            call.argument<String>("pasteButtonText")?.trim()?.takeIf { it.isNotEmpty() }?.let {
                                putExtra(QrScannerActivity.EXTRA_PASTE_BUTTON_TEXT, it)
                            }
                        }
                        @Suppress("DEPRECATION")
                        startActivityForResult(scanIntent, qrScanRequestCode)
                    } catch (err: Exception) {
                        pendingQrResult = null
                        result.error("SCANNER_UNAVAILABLE", err.message ?: "Cannot launch scanner", null)
                    }
                }
                "copySensitiveText" -> {
                    val text = call.argument<String>("text")
                    val label = call.argument<String>("label") ?: "pairing_link"
                    if (text == null) {
                        result.error("INVALID_ARGS", "Missing text", null)
                        return@setMethodCallHandler
                    }
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    if (cm != null) {
                        val clip = ClipData.newPlainText(label, text)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            clip.description.extras = PersistableBundle().apply {
                                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                            }
                        }
                        cm.setPrimaryClip(clip)
                    }
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }

        val downloadStorage = MethodChannel(
            flutterEngine.dartExecutor.binaryMessenger,
            downloadStorageChannelName,
        )
        downloadStorageChannel = downloadStorage
        downloadStorage.setMethodCallHandler { call, result ->
            when (call.method) {
                "pickDownloadDirectory" -> {
                    handlePickDownloadDirectory(call.argument<String>("initialTreeUri"), result)
                }
                "exportFileToTree" -> {
                    handleExportFileToTree(
                        call.argument<String>("exportId"),
                        call.argument<String>("sourcePath"),
                        call.argument<String>("treeUri"),
                        call.argument<String>("fileName"),
                        call.argument<String>("mimeType"),
                        result,
                    )
                }
                "cancelExport" -> {
                    val exportId = call.arguments as? String
                    if (!exportId.isNullOrEmpty()) {
                        activeExports[exportId]?.set(true)
                    }
                    result.success(null)
                }
                "releaseTreeUri" -> {
                    val treeUriStr = call.arguments as? String
                    if (!treeUriStr.isNullOrBlank()) {
                        try {
                            val parsed = Uri.parse(treeUriStr)
                            if (parsed.scheme == "content") {
                                contentResolver.releasePersistableUriPermission(
                                    parsed,
                                    Intent.FLAG_GRANT_READ_URI_PERMISSION or
                                        Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                                )
                            }
                        } catch (_: Exception) {
                            // Ignore stale or unpersisted URI grants.
                        }
                    }
                    result.success(null)
                }
                else -> result.notImplemented()
            }
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == downloadTreeRequestCode) {
            val cb = pendingDownloadTreeResult ?: return
            pendingDownloadTreeResult = null
            val uri = data?.data
            if (resultCode == Activity.RESULT_OK && uri != null) {
                val flags = (data.flags and
                    (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION))
                    .let { if (it == 0) Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION else it }
                try {
                    contentResolver.takePersistableUriPermission(uri, flags)
                } catch (_: SecurityException) {
                    // Provider may grant session-only permission.
                }
                cb.success(mapOf("treeUri" to uri.toString(), "displayName" to formatTreeDisplayName(uri)))
            } else {
                cb.success(null)
            }
            return
        }
        if (requestCode == qrScanRequestCode) {
            val cb = pendingQrResult ?: return
            pendingQrResult = null
            when (resultCode) {
                Activity.RESULT_OK -> {
                    val value = data?.getStringExtra(QrScannerActivity.EXTRA_QR_TEXT)
                    if (!value.isNullOrEmpty()) {
                        cb.success(mapOf("status" to "ok", "value" to value))
                    } else {
                        cb.success(mapOf("status" to "cancelled"))
                    }
                }
                QrScannerActivity.RESULT_PASTE_FALLBACK -> {
                    cb.success(mapOf("status" to "paste"))
                }
                else -> {
                    cb.success(mapOf("status" to "cancelled"))
                }
            }
        }
    }

    private fun handlePickDownloadDirectory(initialTreeUri: String?, result: MethodChannel.Result) {
        if (pendingDownloadTreeResult != null) {
            result.error("BUSY", "Directory picker is already active", null)
            return
        }
        pendingDownloadTreeResult = result
        try {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                addFlags(
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or
                        Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                        Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION,
                )
                if (!initialTreeUri.isNullOrBlank()) {
                    try {
                        val parsed = Uri.parse(initialTreeUri)
                        if (parsed.scheme == "content") {
                            putExtra(DocumentsContract.EXTRA_INITIAL_URI, parsed)
                        }
                    } catch (_: Exception) {
                        // Ignore malformed or stale initial URI.
                    }
                }
            }
            @Suppress("DEPRECATION")
            startActivityForResult(intent, downloadTreeRequestCode)
        } catch (err: Exception) {
            pendingDownloadTreeResult = null
            result.error("PICKER_UNAVAILABLE", err.message ?: "Cannot open directory picker", null)
        }
    }

    private fun handleExportFileToTree(
        exportId: String?,
        sourcePath: String?,
        treeUriStr: String?,
        fileName: String?,
        mimeType: String?,
        result: MethodChannel.Result,
    ) {
        if (exportId.isNullOrBlank() ||
            sourcePath.isNullOrBlank() ||
            treeUriStr.isNullOrBlank() ||
            fileName.isNullOrBlank()
        ) {
            result.error("INVALID_ARGS", "Missing export arguments", null)
            return
        }
        val cancelFlag = AtomicBoolean(false)
        activeExports[exportId] = cancelFlag
        ioExecutor.execute {
            var createdUri: Uri? = null
            var validatedSrc: File? = null
            var exportSucceeded = false
            try {
                val srcFile = File(sourcePath).canonicalFile
                val allowedStagingRoots = listOfNotNull(
                    getExternalFilesDir(null)?.let { File(it, "Downloads/staging").canonicalFile.path },
                    File(applicationInfo.dataDir, "app_flutter/Downloads/staging").canonicalFile.path,
                )
                if (!srcFile.isFile || allowedStagingRoots.none { srcFile.path.startsWith(it + File.separator) }) {
                    throw SecurityException("Source file must reside in dedicated download staging directory")
                }
                validatedSrc = srcFile
                if (cancelFlag.get() || destroyed || Thread.currentThread().isInterrupted) {
                    throw IOException("Export cancelled")
                }
                val safeName = sanitizeFileName(fileName) ?: throw IllegalArgumentException("Invalid file name")
                val treeUri = Uri.parse(treeUriStr)
                if (treeUri.scheme != "content") throw IllegalArgumentException("Invalid tree URI")
                val parentDocUri = DocumentsContract.buildDocumentUriUsingTree(
                    treeUri,
                    DocumentsContract.getTreeDocumentId(treeUri),
                )
                val resolvedMime = mimeType?.takeIf { it.isNotBlank() } ?: "application/octet-stream"
                val docUri = DocumentsContract.createDocument(contentResolver, parentDocUri, resolvedMime, safeName)
                    ?: throw IOException("Failed to create target document")
                createdUri = docUri
                FileInputStream(srcFile).use { input ->
                    val output = contentResolver.openOutputStream(docUri, "w")
                        ?: throw IOException("Failed to open target output stream")
                    output.use { out ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            if (cancelFlag.get() || destroyed || Thread.currentThread().isInterrupted) {
                                throw IOException("Export cancelled")
                            }
                            val read = input.read(buffer)
                            if (read <= 0) break
                            out.write(buffer, 0, read)
                        }
                        out.flush()
                    }
                }
                exportSucceeded = true
                val actualName = resolveDisplayName(docUri)?.takeIf { it.isNotBlank() } ?: safeName
                val label = "${formatTreeDisplayName(treeUri)}/$actualName"
                runOnUiThread {
                    result.success(
                        mapOf(
                            "exportedUri" to docUri.toString(),
                            "fileName" to actualName,
                            "displayName" to label,
                        ),
                    )
                }
            } catch (err: Throwable) {
                if (!exportSucceeded) {
                    createdUri?.let {
                        try {
                            DocumentsContract.deleteDocument(contentResolver, it)
                        } catch (_: Exception) {
                            // Best-effort cleanup of incomplete target document.
                        }
                    }
                }
                val isCancelled = cancelFlag.get() || destroyed || Thread.currentThread().isInterrupted
                val code = if (isCancelled) "EXPORT_CANCELLED" else "EXPORT_FAILED"
                runOnUiThread {
                    result.error(code, err.message ?: err.javaClass.simpleName, null)
                }
            } finally {
                activeExports.remove(exportId, cancelFlag)
                validatedSrc?.let {
                    try {
                        if (it.exists()) it.delete()
                    } catch (_: Exception) {
                        // Best-effort cleanup of validated private staging file.
                    }
                }
            }
        }
    }

    private fun formatTreeDisplayName(treeUri: Uri): String {
        val docId = try {
            DocumentsContract.getTreeDocumentId(treeUri)
        } catch (_: Exception) {
            null
        }
        if (!docId.isNullOrBlank()) {
            val idx = docId.indexOf(':')
            val sub = if (idx >= 0) docId.substring(idx + 1).trim('/') else docId.trim('/')
            if (sub.isNotEmpty()) return sub
            if (docId.startsWith("primary:")) return "内部存储"
        }
        return treeUri.lastPathSegment?.takeIf { it.isNotBlank() } ?: "已选目录"
    }

    private fun handleOpenPdf(path: String, result: MethodChannel.Result) {
        pdfExecutor.execute {
            try {
                val file = File(path).canonicalFile
                val allowedCache = cacheDir.canonicalFile.path
                val allowedCodeCache = codeCacheDir.canonicalFile.path
                val inPrivateCache = file.path.startsWith(allowedCache + File.separator) ||
                    file.path.startsWith(allowedCodeCache + File.separator)
                if (!inPrivateCache || !file.isFile) {
                    runOnUiThread {
                        result.error("INVALID_PATH", "PDF preview path must reside in app cache", null)
                    }
                    return@execute
                }
                val pfd = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
                val renderer = try {
                    PdfRenderer(pfd)
                } catch (err: Exception) {
                    pfd.close()
                    throw err
                }
                val docId = UUID.randomUUID().toString()
                val pageCount = renderer.pageCount
                val entry = PdfDocEntry(renderer, pfd)
                if (destroyed) {
                    entry.close()
                    runOnUiThread {
                        result.error("DOC_CLOSED", "Activity destroyed", null)
                    }
                    return@execute
                }
                activePdfDocs[docId] = entry
                if (destroyed) {
                    activePdfDocs.remove(docId)?.close()
                    runOnUiThread {
                        result.error("DOC_CLOSED", "Activity destroyed", null)
                    }
                    return@execute
                }
                runOnUiThread {
                    result.success(mapOf("docId" to docId, "pageCount" to pageCount))
                }
            } catch (err: Throwable) {
                runOnUiThread {
                    result.error("PDF_OPEN_FAILED", err.message ?: err.javaClass.simpleName, null)
                }
            }
        }
    }

    private fun handleRenderPdfPage(
        docId: String,
        pageIndex: Int,
        targetWidthPx: Int,
        result: MethodChannel.Result,
    ) {
        pdfExecutor.execute {
            val entry = activePdfDocs[docId]
            if (entry == null || entry.closed) {
                runOnUiThread {
                    result.error("DOC_CLOSED", "PDF document is closed", null)
                }
                return@execute
            }
            try {
                val pngBytes = synchronized(entry.lock) {
                    if (entry.closed) throw IllegalStateException("PDF closed")
                    if (pageIndex >= entry.renderer.pageCount) {
                        throw IndexOutOfBoundsException("Page index out of range")
                    }
                    val page = entry.renderer.openPage(pageIndex)
                    try {
                        var scale = targetWidthPx.toFloat() / page.width.coerceAtLeast(1)
                        if (page.height * scale > 4096f) {
                            scale = 4096f / page.height.coerceAtLeast(1)
                        }
                        val outWidth = (page.width * scale).toInt().coerceIn(1, targetWidthPx)
                        val outHeight = (page.height * scale).toInt().coerceIn(1, 4096)
                        val bitmap = Bitmap.createBitmap(
                            outWidth,
                            outHeight,
                            Bitmap.Config.ARGB_8888,
                        )
                        try {
                            bitmap.eraseColor(Color.WHITE)
                            page.render(
                                bitmap,
                                null,
                                null,
                                PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY,
                            )
                            val compressFormat =
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                    Bitmap.CompressFormat.WEBP_LOSSY
                                } else {
                                    Bitmap.CompressFormat.JPEG
                                }
                            ByteArrayOutputStream().use { bos ->
                                bitmap.compress(compressFormat, 92, bos)
                                bos.toByteArray()
                            }
                        } finally {
                            bitmap.recycle()
                        }
                    } finally {
                        page.close()
                    }
                }
                runOnUiThread {
                    result.success(pngBytes)
                }
            } catch (err: Throwable) {
                runOnUiThread {
                    result.error("PDF_RENDER_FAILED", err.message ?: err.javaClass.simpleName, null)
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        destroyed = false
        handleIncomingShareIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingShareIntent(intent)
    }

    override fun onDestroy() {
        destroyed = true
        shareChannel?.setMethodCallHandler(null)
        shareChannel = null
        directSocketChannel?.setMethodCallHandler(null)
        directSocketChannel = null
        pdfRendererChannel?.setMethodCallHandler(null)
        pdfRendererChannel = null
        deviceSecurityChannel?.setMethodCallHandler(null)
        deviceSecurityChannel = null
        downloadStorageChannel?.setMethodCallHandler(null)
        downloadStorageChannel = null
        pendingQrResult?.success(mapOf("status" to "cancelled"))
        pendingQrResult = null
        pendingDownloadTreeResult?.success(null)
        pendingDownloadTreeResult = null
        for ((id, entry) in activeTunnels) {
            entry.close()
            activeTunnels.remove(id)
        }
        for ((id, doc) in activePdfDocs) {
            doc.close()
            activePdfDocs.remove(id)
        }
        for (flag in activeExports.values) {
            flag.set(true)
        }
        ioExecutor.shutdownNow()
        tunnelExecutor.shutdownNow()
        pumpExecutor.shutdownNow()
        dnsExecutor.shutdownNow()
        pdfExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun handleOpenDirectTunnel(
        host: String,
        port: Int,
        isLan: Boolean,
        timeoutMs: Int,
        result: MethodChannel.Result,
    ) {
        try {
            tunnelExecutor.execute {
                if (destroyed) {
                    runOnUiThread {
                        result.success(mapOf("supported" to false, "reason" to "destroyed"))
                    }
                    return@execute
                }

                val physicalNetwork = findPhysicalNetwork(preferLanOnly = isLan)
                if (physicalNetwork == null) {
                    runOnUiThread {
                        result.success(
                            mapOf(
                                "supported" to false,
                                "reason" to "no_non_vpn_network",
                            ),
                        )
                    }
                    return@execute
                }

                val entry = TunnelEntry()
                val tunnelId = UUID.randomUUID().toString()
                // Register before connect so onDestroy/closeDirectTunnel tears down in-flight dials.
                activeTunnels[tunnelId] = entry
                var answered = false
                val deadlineNs = System.nanoTime() + timeoutMs * 1_000_000L

                fun remainingMs(): Int {
                    val leftMs = (deadlineNs - System.nanoTime()) / 1_000_000L
                    if (leftMs <= 0L) {
                        throw java.net.SocketTimeoutException("Direct tunnel timeout")
                    }
                    return leftMs.toInt()
                }

                try {
                    // Resolve strictly via the physical network with bounded timeout (no system DNS fallback).
                    val resolvedAddress = resolveViaNetwork(physicalNetwork, host, remainingMs())
                    val remoteSocket = Socket(Proxy.NO_PROXY)
                    if (!entry.attachRemote(remoteSocket)) {
                        return@execute
                    }
                    physicalNetwork.bindSocket(remoteSocket)
                    remoteSocket.tcpNoDelay = true
                    remoteSocket.keepAlive = true
                    remoteSocket.connect(InetSocketAddress(resolvedAddress, port), remainingMs())

                    val serverSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
                    serverSocket.soTimeout = loopbackAcceptTimeoutMs
                    if (!entry.attachServer(serverSocket)) {
                        return@execute
                    }

                    val tokenBytes = ByteArray(16)
                    secureRandom.nextBytes(tokenBytes)
                    val authTokenHex = tokenBytes.joinToString("") { b -> "%02x".format(b) }
                    val bridgePort = serverSocket.localPort
                    answered = true
                    runOnUiThread {
                        result.success(
                            mapOf(
                                "supported" to true,
                                "tunnelId" to tunnelId,
                                "bridgePort" to bridgePort,
                                "authToken" to authTokenHex,
                            ),
                        )
                    }

                    // Accept single local Dart connection, close ServerSocket immediately.
                    val localSocket = serverSocket.accept()
                    entry.closeServerOnly()
                    if (!entry.attachLocal(localSocket)) {
                        return@execute
                    }
                    localSocket.tcpNoDelay = true
                    localSocket.soTimeout = loopbackAcceptTimeoutMs

                    // Verify 16-byte one-time handshake token before relaying traffic.
                    val presented = ByteArray(16)
                    var readTotal = 0
                    val localIn = localSocket.getInputStream()
                    while (readTotal < presented.size) {
                        val n = localIn.read(presented, readTotal, presented.size - readTotal)
                        if (n <= 0) {
                            entry.close()
                            return@execute
                        }
                        readTotal += n
                    }
                    if (!MessageDigest.isEqual(tokenBytes, presented)) {
                        entry.close()
                        return@execute
                    }
                    localSocket.soTimeout = 0

                    if (destroyed || entry.closed) {
                        return@execute
                    }

                    val pumpFuture = pumpExecutor.submit {
                        pumpStream(localIn, remoteSocket.getOutputStream(), entry)
                    }
                    pumpStream(remoteSocket.getInputStream(), localSocket.getOutputStream(), entry)
                    entry.close()
                    pumpFuture.cancel(true)
                } catch (err: Exception) {
                    entry.close()
                    activeTunnels.remove(tunnelId)
                    if (!answered) {
                        runOnUiThread {
                            result.error(
                                "DIRECT_CONNECT_FAILED",
                                err.message ?: err.javaClass.simpleName,
                                null,
                            )
                        }
                    }
                } finally {
                    entry.close()
                    activeTunnels.remove(tunnelId)
                }
            }
        } catch (_: RejectedExecutionException) {
            result.error("TOO_MANY_TUNNELS", "Too many concurrent direct tunnel requests", null)
        }
    }

    private fun pumpStream(
        input: java.io.InputStream,
        output: java.io.OutputStream,
        entry: TunnelEntry,
    ) {
        val buffer = ByteArray(tunnelBufferBytes)
        try {
            while (!destroyed && !entry.closed && !Thread.currentThread().isInterrupted) {
                val read = input.read(buffer)
                if (read <= 0) break
                output.write(buffer, 0, read)
                output.flush()
            }
        } catch (_: Exception) {
            // Stream closed or reset.
        } finally {
            entry.close()
        }
    }

    private fun resolveViaNetwork(network: Network, host: String, timeoutMs: Int): InetAddress {
        val literal = parseIpLiteralOrNull(host)
        if (literal != null) return literal
        val future = dnsExecutor.submit<InetAddress> {
            val addresses = network.getAllByName(host)
            addresses.firstOrNull { it is Inet4Address }
                ?: addresses.firstOrNull()
                ?: throw UnknownHostException("Physical network DNS returned no records for $host")
        }
        return try {
            future.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (err: Exception) {
            future.cancel(true)
            throw err
        }
    }

    private fun parseIpLiteralOrNull(host: String): InetAddress? {
        val ipv4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""").matchEntire(host)
        if (ipv4 != null) {
            val bytes = ByteArray(4)
            for (i in 0..3) {
                val v = ipv4.groupValues[i + 1].toIntOrNull() ?: return null
                if (v !in 0..255) return null
                bytes[i] = v.toByte()
            }
            return InetAddress.getByAddress(bytes)
        }
        if (host.contains(':')) {
            return try {
                val addr = InetAddress.getByName(host)
                if (addr is Inet6Address) addr else null
            } catch (_: Exception) {
                null
            }
        }
        return null
    }

    private fun isPrivateLanHost(host: String): Boolean {
        val addr = parseIpLiteralOrNull(host) ?: return false
        if (addr is Inet4Address) {
            val b = addr.address
            val o0 = b[0].toInt() and 0xff
            val o1 = b[1].toInt() and 0xff
            return o0 == 10 ||
                (o0 == 172 && o1 in 16..31) ||
                (o0 == 192 && o1 == 168) ||
                (o0 == 169 && o1 == 254)
        }
        if (addr is Inet6Address) {
            val b = addr.address
            val b0 = b[0].toInt() and 0xff
            val b1 = b[1].toInt() and 0xff
            val isUla = (b0 and 0xfe) == 0xfc
            val isLinkLocal = b0 == 0xfe && (b1 and 0xc0) == 0x80
            return isUla || isLinkLocal
        }
        return false
    }

    @Suppress("DEPRECATION")
    private fun findPhysicalNetwork(preferLanOnly: Boolean): Network? {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return null
        val networks = cm.allNetworks
        var bestEthernet: Network? = null
        var bestWifi: Network? = null
        var bestCellular: Network? = null
        var bestOther: Network? = null

        for (network in networks) {
            val caps = cm.getNetworkCapabilities(network) ?: continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> {
                    bestEthernet = network
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                    bestWifi = network
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                    bestCellular = network
                }
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) -> {
                    bestOther = network
                }
            }
        }

        return if (preferLanOnly) {
            bestEthernet ?: bestWifi ?: bestOther
        } else {
            bestEthernet ?: bestWifi ?: bestCellular ?: bestOther
        }
    }

    private fun handleIncomingShareIntent(intent: Intent?) {
        if (intent == null || destroyed) return
        val action = intent.action ?: return
        val uris = mutableListOf<Uri>()

        when (action) {
            Intent.ACTION_SEND -> {
                val streamUri = getParcelableUri(intent, Intent.EXTRA_STREAM)
                if (streamUri != null && streamUri.scheme == "content") {
                    uris.add(streamUri)
                }
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val streamUris = getParcelableUriList(intent, Intent.EXTRA_STREAM)
                uris.addAll(streamUris.filter { it.scheme == "content" })
            }
            else -> return
        }

        if (uris.isEmpty()) return
        val boundedUris = uris.take(maxFilesPerBatch)

        ioExecutor.execute {
            if (destroyed) return@execute
            val staged = mutableListOf<Map<String, Any?>>()
            val cacheFolder = File(cacheDir, "shared_incoming")
            if (!cacheFolder.exists()) {
                cacheFolder.mkdirs()
            }

            var batchBytes = 0L
            for (uri in boundedUris) {
                if (destroyed || Thread.currentThread().isInterrupted) break
                val remainingQuota = maxBytesPerBatch - batchBytes
                if (remainingQuota <= 0L) break
                val item = stageUriToCache(uri, cacheFolder, remainingQuota)
                if (item != null) {
                    val size = (item["size"] as? Long) ?: 0L
                    batchBytes += size
                    staged.add(item)
                }
            }

            if (staged.isEmpty() || destroyed) return@execute
            val batchId = UUID.randomUUID().toString()
            val payload: Map<String, Any> = mapOf(
                "batchId" to batchId,
                "files" to staged,
            )

            val shouldDispatchNow: Boolean
            synchronized(queueLock) {
                pendingBatches.add(payload)
                shouldDispatchNow = flutterReady && shareChannel != null
            }

            if (shouldDispatchNow) {
                runOnUiThread {
                    if (!destroyed) {
                        shareChannel?.invokeMethod("onSharedFiles", payload)
                    }
                }
            }
        }
    }

    private fun stageUriToCache(
        uri: Uri,
        cacheFolder: File,
        maxBytesAllowed: Long,
    ): Map<String, Any?>? {
        if (uri.scheme != "content") return null
        val rawName = resolveDisplayName(uri) ?: return null
        val displayName = sanitizeFileName(rawName) ?: return null
        val targetFile = File(cacheFolder, "${UUID.randomUUID()}_$displayName")
        var completed = false
        var copiedBytes = 0L

        return try {
            val stream = contentResolver.openInputStream(uri) ?: return null
            stream.use { input ->
                FileOutputStream(targetFile).use { output ->
                    val buffer = ByteArray(64 * 1024)
                    while (!destroyed && !Thread.currentThread().isInterrupted) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        copiedBytes += read
                        if (copiedBytes > maxBytesAllowed) {
                            return null
                        }
                        output.write(buffer, 0, read)
                    }
                    if (destroyed || Thread.currentThread().isInterrupted) {
                        return null
                    }
                    output.fd.sync()
                    completed = true
                }
            }

            val mimeType = contentResolver.getType(uri)
            mapOf(
                "path" to targetFile.absolutePath,
                "name" to displayName,
                "size" to copiedBytes,
                "mimeType" to mimeType,
            )
        } catch (_: Exception) {
            null
        } finally {
            if (!completed && targetFile.exists()) {
                targetFile.delete()
            }
        }
    }

    private fun deleteStagedFilesSafely(paths: List<*>) {
        val baseDir = File(cacheDir, "shared_incoming").canonicalFile
        for (raw in paths) {
            val path = raw as? String ?: continue
            try {
                val candidate = File(path).canonicalFile
                if (candidate.path.startsWith(baseDir.path + File.separator) && candidate.isFile) {
                    candidate.delete()
                }
            } catch (_: Exception) {
                // Best-effort cleanup.
            }
        }
    }

    private fun resolveDisplayName(uri: Uri): String? {
        return try {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0) cursor.getString(idx) else null
                    } else {
                        null
                    }
                } ?: uri.lastPathSegment
        } catch (_: Exception) {
            uri.lastPathSegment
        }
    }

    private fun sanitizeFileName(raw: String): String? {
        val cleaned = raw
            .replace(Regex("[\\\\/:*?\"<>|\\u0000-\\u001F]"), "_")
            .trim()
        if (cleaned.isEmpty() || cleaned == "." || cleaned == "..") {
            return null
        }
        return if (cleaned.length > maxDisplayNameChars) {
            cleaned.substring(0, maxDisplayNameChars)
        } else {
            cleaned
        }
    }

    @Suppress("DEPRECATION")
    private fun getParcelableUri(intent: Intent, key: String): Uri? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(key, Uri::class.java)
        } else {
            intent.getParcelableExtra(key)
        }
    }

    @Suppress("DEPRECATION")
    private fun getParcelableUriList(intent: Intent, key: String): List<Uri> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(key, Uri::class.java) ?: emptyList()
        } else {
            intent.getParcelableArrayListExtra(key) ?: emptyList()
        }
    }
}
