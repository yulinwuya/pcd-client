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
import java.util.concurrent.SynchronousQueue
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
    private val exportExecutor = ThreadPoolExecutor(
        4,
        4,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue<Runnable>(8),
        ThreadPoolExecutor.AbortPolicy(),
    ).apply { allowCoreThreadTimeOut(true) }
    private data class PendingExportCleanup(
        val ownedStaging: File?,
        val docToDelete: Uri?,
    )

    private val pendingExportCleanups = java.util.concurrent.ConcurrentLinkedQueue<PendingExportCleanup>()
    private val exportCleanupExecutor = ThreadPoolExecutor(
        2,
        2,
        15L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue<Runnable>(16),
        { runnable -> Thread(runnable, "pcd-export-cleanup").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy(),
    ).apply { allowCoreThreadTimeOut(true) }
    private val tunnelExecutor = ThreadPoolExecutor(
        32,
        32,
        30L,
        TimeUnit.SECONDS,
        SynchronousQueue<Runnable>(),
        ThreadPoolExecutor.AbortPolicy(),
    ).apply { allowCoreThreadTimeOut(true) }
    private val pumpExecutor = ThreadPoolExecutor(
        32,
        32,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue<Runnable>(32),
        ThreadPoolExecutor.AbortPolicy(),
    ).apply { allowCoreThreadTimeOut(true) }
    private val dnsThreadSeq = java.util.concurrent.atomic.AtomicInteger(1)
    private val dnsExecutor = ThreadPoolExecutor(
        8,
        8,
        30L,
        TimeUnit.SECONDS,
        ArrayBlockingQueue<Runnable>(16),
        { runnable ->
            Thread(runnable, "pcd-direct-dns-${dnsThreadSeq.getAndIncrement()}").apply {
                isDaemon = true
            }
        },
        ThreadPoolExecutor.AbortPolicy(),
    ).apply { allowCoreThreadTimeOut(true) }
    private val pdfExecutor = Executors.newSingleThreadExecutor()
    private val secureRandom = SecureRandom()
    private val queueLock = Any()
    private val activeTunnels = ConcurrentHashMap<String, TunnelEntry>()
    private val activePdfDocs = ConcurrentHashMap<String, PdfDocEntry>()
    private enum class ExportTerminalState { ACTIVE, SUCCEEDED, CANCELLED }

    private class PendingExportEntry(
        val exportId: String,
        val cancelFlag: AtomicBoolean,
        private val result: MethodChannel.Result,
        private val onDelivered: () -> Unit,
    ) {
        private val stateLock = Any()
        private var state = ExportTerminalState.ACTIVE
        private var createdUri: Uri? = null
        private var delivered = false
        private var committedPayload: Map<String, Any>? = null
        private val validatedSrcRef = java.util.concurrent.atomic.AtomicReference<File?>(null)

        fun tryClaimStagingFile(
            srcFile: File,
            attemptFile: File,
            isTeardown: () -> Boolean,
        ): File? = synchronized(stateLock) {
            if (state != ExportTerminalState.ACTIVE || cancelFlag.get() || isTeardown()) {
                return@synchronized null
            }
            if (!srcFile.renameTo(attemptFile)) {
                return@synchronized null
            }
            validatedSrcRef.set(attemptFile)
            attemptFile
        }

        fun takeValidatedSrc(): File? = validatedSrcRef.getAndSet(null)

        fun attachCreatedUri(uri: Uri): Boolean = synchronized(stateLock) {
            if (state != ExportTerminalState.ACTIVE || cancelFlag.get()) {
                return@synchronized false
            }
            createdUri = uri
            true
        }

        fun isCancelled(): Boolean = synchronized(stateLock) {
            state == ExportTerminalState.CANCELLED || cancelFlag.get()
        }

        fun isSucceeded(): Boolean = synchronized(stateLock) {
            state == ExportTerminalState.SUCCEEDED
        }

        fun tryCommitSucceeded(payload: Map<String, Any>): Boolean = synchronized(stateLock) {
            if (state != ExportTerminalState.ACTIVE || cancelFlag.get()) {
                return@synchronized false
            }
            state = ExportTerminalState.SUCCEEDED
            createdUri = null
            committedPayload = payload
            true
        }

        private val mainHandler = android.os.Handler(android.os.Looper.getMainLooper())

        fun tryReplyCommittedSuccess() {
            if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
                val saved = synchronized(stateLock) {
                    if (delivered || state != ExportTerminalState.SUCCEEDED) {
                        return@synchronized null
                    }
                    val payload = committedPayload ?: return@synchronized null
                    delivered = true
                    payload
                } ?: return
                try {
                    result.success(saved)
                } finally {
                    onDelivered()
                }
                return
            }
            val shouldPost = synchronized(stateLock) {
                !delivered && state == ExportTerminalState.SUCCEEDED && committedPayload != null
            }
            if (!shouldPost) return
            mainHandler.post(Runnable {
                val saved = synchronized(stateLock) {
                    if (delivered || state != ExportTerminalState.SUCCEEDED) {
                        return@synchronized null
                    }
                    val payload = committedPayload ?: return@synchronized null
                    delivered = true
                    payload
                } ?: return@Runnable
                try {
                    result.success(saved)
                } finally {
                    onDelivered()
                }
            })
        }

        /**
         * Atomically transitions ACTIVE -> CANCELLED and returns ownership of any
         * created document URI so callers delete it iff cancellation won.
         */
        fun tryMarkCancelled(): Pair<Boolean, Uri?> = synchronized(stateLock) {
            cancelFlag.set(true)
            if (state == ExportTerminalState.ACTIVE) {
                state = ExportTerminalState.CANCELLED
                val uri = createdUri
                createdUri = null
                return@synchronized Pair(true, uri)
            }
            Pair(false, null)
        }

        fun replyError(code: String, message: String) {
            if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
                val shouldDeliver = synchronized(stateLock) {
                    if (delivered || state == ExportTerminalState.SUCCEEDED) {
                        false
                    } else {
                        delivered = true
                        true
                    }
                }
                if (shouldDeliver) {
                    try {
                        result.error(code, message, null)
                    } finally {
                        onDelivered()
                    }
                }
                return
            }
            val shouldPost = synchronized(stateLock) {
                !delivered && state != ExportTerminalState.SUCCEEDED
            }
            if (!shouldPost) return
            mainHandler.post(Runnable {
                val shouldDeliver = synchronized(stateLock) {
                    if (delivered || state == ExportTerminalState.SUCCEEDED) {
                        false
                    } else {
                        delivered = true
                        true
                    }
                }
                if (shouldDeliver) {
                    try {
                        result.error(code, message, null)
                    } finally {
                        onDelivered()
                    }
                }
            })
        }
    }

    private fun deleteValidatedStaging(entry: PendingExportEntry) {
        val src = entry.takeValidatedSrc() ?: return
        try {
            if (src.exists()) src.delete()
        } catch (_: Exception) {
            // Best-effort cleanup of validated private staging file.
        }
    }

    private fun drainPendingExportCleanups() {
        while (true) {
            val item = pendingExportCleanups.poll() ?: break
            if (item.ownedStaging != null) {
                try {
                    if (item.ownedStaging.exists()) item.ownedStaging.delete()
                } catch (_: Exception) {
                    // Best-effort cleanup of attempt-unique staging file.
                }
            }
            deleteCreatedDocumentBestEffort(item.docToDelete)
        }
    }

    private fun scheduleExportCleanup(ownedStaging: File?, docToDelete: Uri?) {
        if (ownedStaging == null && docToDelete == null) return
        pendingExportCleanups.add(PendingExportCleanup(ownedStaging, docToDelete))
        try {
            exportCleanupExecutor.execute { drainPendingExportCleanups() }
        } catch (_: RejectedExecutionException) {
            // Item remains queued in pendingExportCleanups for any active worker
            // to drain; no ownership is silently dropped during saturation.
        }
    }

    private fun deleteCreatedDocumentBestEffort(uri: Uri?) {
        uri ?: return
        try {
            DocumentsContract.deleteDocument(contentResolver, uri)
        } catch (_: Exception) {
            // Best-effort cleanup of incomplete or cancelled target document.
        }
    }

    private val pendingExports = ConcurrentHashMap<String, PendingExportEntry>()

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

        fun replaceConnectingRemote(nextSocket: Socket): Boolean {
            val previous: Socket?
            synchronized(stateLock) {
                if (closedFlag.get()) {
                    closeQuietly(nextSocket)
                    return false
                }
                previous = remoteSocket
                remoteSocket = nextSocket
            }
            if (previous != null && previous !== nextSocket) {
                closeQuietly(previous)
            }
            return true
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
                    val entry = if (!exportId.isNullOrEmpty()) pendingExports[exportId] else null
                    if (entry != null) {
                        val (wonCancel, orphanUri) = entry.tryMarkCancelled()
                        if (entry.isSucceeded()) {
                            entry.tryReplyCommittedSuccess()
                        } else {
                            entry.replyError("EXPORT_CANCELLED", "Export cancelled")
                            val docToDelete = if (wonCancel) orphanUri else null
                            // Only take validatedSrc before attachCreatedUri runs (stream input
                            // is opened strictly afterward); otherwise worker finally deletes it.
                            val staged = if (wonCancel && orphanUri == null) entry.takeValidatedSrc() else null
                            scheduleExportCleanup(staged, docToDelete)
                        }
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
        if (destroyed) {
            result.error("EXPORT_CANCELLED", "Activity destroyed before export", null)
            return
        }
        val cancelFlag = AtomicBoolean(false)
        lateinit var entry: PendingExportEntry
        entry = PendingExportEntry(
            exportId = exportId,
            cancelFlag = cancelFlag,
            result = result,
            onDelivered = { pendingExports.remove(exportId, entry) },
        )
        if (pendingExports.putIfAbsent(exportId, entry) != null) {
            result.error("EXPORT_IN_PROGRESS", "Export already active for this id", null)
            return
        }
        if (destroyed) {
            entry.tryMarkCancelled()
            entry.replyError("EXPORT_CANCELLED", "Activity destroyed before export")
            return
        }
        try {
            exportExecutor.execute {
                var localCreatedUri: Uri? = null
                try {
                    val srcFile = File(sourcePath).canonicalFile
                    val allowedStagingRoots = listOfNotNull(
                        getExternalFilesDir(null)?.let { File(it, "Downloads/staging").canonicalFile.path },
                        File(applicationInfo.dataDir, "app_flutter/Downloads/staging").canonicalFile.path,
                    )
                    if (!srcFile.isFile || allowedStagingRoots.none { srcFile.path.startsWith(it + File.separator) }) {
                        throw SecurityException("Source file must reside in dedicated download staging directory")
                    }
                    if (entry.isCancelled() || destroyed || Thread.currentThread().isInterrupted) {
                        throw IOException("Export cancelled")
                    }
                    // Atomically claim an attempt-unique staging file under stateLock
                    // BEFORE any reply can release Dart's path barrier so a cancelled
                    // worker can never rename or delete a replacement attempt's file.
                    val attemptFile = File(
                        srcFile.parentFile,
                        "${srcFile.name}.${UUID.randomUUID()}.exporting",
                    )
                    val ownedSource = entry.tryClaimStagingFile(
                        srcFile,
                        attemptFile,
                        isTeardown = { destroyed || Thread.currentThread().isInterrupted },
                    ) ?: throw IOException(
                        if (entry.isCancelled() || destroyed || Thread.currentThread().isInterrupted) {
                            "Export cancelled"
                        } else {
                            "Failed to claim export staging file"
                        },
                    )
                    if (entry.isCancelled() || destroyed || Thread.currentThread().isInterrupted) {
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
                    localCreatedUri = docUri
                    val attached = entry.attachCreatedUri(docUri)
                    if (attached) {
                        // Ownership transferred to entry.stateLock; never retain a local deletion copy.
                        localCreatedUri = null
                    }
                    if (!attached || destroyed || Thread.currentThread().isInterrupted) {
                        throw IOException("Export cancelled")
                    }
                    FileInputStream(ownedSource).use { input ->
                        val output = contentResolver.openOutputStream(docUri, "w")
                            ?: throw IOException("Failed to open target output stream")
                        output.use { out ->
                            val buffer = ByteArray(64 * 1024)
                            while (true) {
                                if (entry.isCancelled() || destroyed || Thread.currentThread().isInterrupted) {
                                    throw IOException("Export cancelled")
                                }
                                val read = input.read(buffer)
                                if (read <= 0) break
                                out.write(buffer, 0, read)
                            }
                            if (entry.isCancelled() || destroyed || Thread.currentThread().isInterrupted) {
                                throw IOException("Export cancelled")
                            }
                            out.flush()
                        }
                    }
                    // Resolve display name BEFORE committing SUCCEEDED so Activity
                    // destruction during a slow provider query can still cancel cleanly.
                    val actualName = if (!destroyed) {
                        try {
                            resolveDisplayName(docUri)?.takeIf { it.isNotBlank() } ?: safeName
                        } catch (_: Exception) {
                            safeName
                        }
                    } else {
                        safeName
                    }
                    val label = "${formatTreeDisplayName(treeUri)}/$actualName"
                    val payload = mapOf<String, Any>(
                        "exportedUri" to docUri.toString(),
                        "fileName" to actualName,
                        "displayName" to label,
                    )
                    if (!entry.tryCommitSucceeded(payload)) {
                        throw IOException("Export cancelled")
                    }
                    // Deliver committed success IMMEDIATELY; entry stays in pendingExports
                    // until the UI callback actually delivers the reply.
                    entry.tryReplyCommittedSuccess()
                    deleteValidatedStaging(entry)
                } catch (err: Throwable) {
                    if (!entry.isSucceeded()) {
                        // Preserve original cancellation classification BEFORE mutating cancelFlag.
                        val wasCancelled = entry.isCancelled() || destroyed || Thread.currentThread().isInterrupted
                        val (wonCancel, orphanUri) = entry.tryMarkCancelled()
                        val code = if (wasCancelled) "EXPORT_CANCELLED" else "EXPORT_FAILED"
                        // Reply BEFORE potentially blocking provider cleanup so waiting slots never stall.
                        entry.replyError(code, err.message ?: err.javaClass.simpleName)
                        deleteValidatedStaging(entry)
                        // After attachCreatedUri transfers ownership, localCreatedUri is null.
                        val docToDelete = if (wonCancel) orphanUri ?: localCreatedUri else localCreatedUri
                        deleteCreatedDocumentBestEffort(docToDelete)
                    } else {
                        deleteValidatedStaging(entry)
                        entry.tryReplyCommittedSuccess()
                    }
                } finally {
                    deleteValidatedStaging(entry)
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            val (_, orphanUri) = entry.tryMarkCancelled()
            if (destroyed || exportExecutor.isShutdown) {
                entry.replyError("EXPORT_CANCELLED", "Export executor shut down")
            } else {
                entry.replyError("EXPORT_BUSY", "Too many concurrent or stalled SAF exports")
            }
            deleteValidatedStaging(entry)
            deleteCreatedDocumentBestEffort(orphanUri)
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
        for (entry in pendingExports.values) {
            entry.cancelFlag.set(true)
        }
        ioExecutor.shutdownNow()
        exportExecutor.shutdownNow()
        for (entry in pendingExports.values) {
            val (wonCancel, orphanUri) = entry.tryMarkCancelled()
            if (entry.isSucceeded()) {
                entry.tryReplyCommittedSuccess()
            } else {
                // Deliver cancellation reply BEFORE any filesystem cleanup so slow
                // external storage never delays teardown replies.
                entry.replyError("EXPORT_CANCELLED", "Activity destroyed during export")
                val ownedStaging = entry.takeValidatedSrc()
                val docToDelete = if (wonCancel) orphanUri else null
                scheduleExportCleanup(ownedStaging, docToDelete)
            }
        }
        // Graceful daemon-thread drain preserves ownership of queued cleanup tasks
        // without blocking Activity teardown on slow document providers.
        exportCleanupExecutor.shutdown()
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
                val resultReplied = AtomicBoolean(false)
                fun replySuccess(payload: Map<String, Any>) {
                    if (resultReplied.compareAndSet(false, true)) {
                        runOnUiThread {
                            result.success(payload)
                        }
                    }
                }
                fun replyError(code: String, message: String) {
                    if (resultReplied.compareAndSet(false, true)) {
                        runOnUiThread {
                            result.error(code, message, null)
                        }
                    }
                }

                var entry: TunnelEntry? = null
                var tunnelId: String? = null
                try {
                    if (destroyed) {
                        replySuccess(mapOf("supported" to false, "reason" to "destroyed"))
                        return@execute
                    }

                    val candidates = collectPhysicalNetworkCandidates(preferLanOnly = isLan)
                    if (candidates.isEmpty()) {
                        replySuccess(
                            mapOf(
                                "supported" to false,
                                "reason" to "no_non_vpn_network",
                            ),
                        )
                        return@execute
                    }

                    val createdEntry = TunnelEntry()
                    val createdId = UUID.randomUUID().toString()
                    entry = createdEntry
                    tunnelId = createdId
                    // Register before connect so onDestroy/closeDirectTunnel tears down in-flight dials.
                    activeTunnels[createdId] = createdEntry
                    val deadlineNs = System.nanoTime() + timeoutMs * 1_000_000L

                    fun remainingMs(): Int =
                        ((deadlineNs - System.nanoTime()) / 1_000_000L).toInt()

                    val isIpLiteral = parseIpLiteralOrNull(host) != null
                    var connectedRemote: Socket? = null
                    var primaryFailure: Exception? = null
                    var triedNetworks = 0

                    outer@ for ((cardIdx, candidate) in candidates.withIndex()) {
                        if (destroyed || createdEntry.closed) {
                            replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel closed before DNS")
                            return@execute
                        }
                        val remTotal = remainingMs()
                        if (remTotal <= 0) {
                            if (primaryFailure == null) {
                                primaryFailure = java.net.SocketTimeoutException("Direct tunnel timeout")
                            }
                            break
                        }
                        val cardsLeft = candidates.size - cardIdx
                        val cardBudgetMs = computeCardBudgetMs(remTotal, cardsLeft)
                        val cardDeadlineNs = System.nanoTime() + cardBudgetMs * 1_000_000L
                        val dnsBudgetMs = computeDnsBudgetMs(cardBudgetMs, cardsLeft, isIpLiteral)
                        triedNetworks++

                        val addresses = try {
                            resolveAddressesViaNetwork(
                                network = candidate.network,
                                host = host,
                                timeoutMs = dnsBudgetMs,
                                preferIpv6First = candidate.isIpv6OnlyGlobal,
                            )
                        } catch (_: RejectedExecutionException) {
                            if (destroyed || createdEntry.closed) {
                                replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel aborted during DNS")
                                return@execute
                            }
                            if (primaryFailure == null) {
                                replyError("DIRECT_DNS_BUSY", "Direct tunnel DNS resolver busy")
                                return@execute
                            }
                            break
                        } catch (err: Exception) {
                            if (destroyed || createdEntry.closed) {
                                replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel aborted during DNS")
                                return@execute
                            }
                            if (primaryFailure == null) primaryFailure = err
                            continue
                        }

                        for ((addrIdx, resolvedAddress) in addresses.withIndex()) {
                            if (destroyed || createdEntry.closed) {
                                replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel closed before bind")
                                return@execute
                            }
                            val remBeforeConnect = remainingMs()
                            if (remBeforeConnect <= 0) {
                                if (primaryFailure == null) {
                                    primaryFailure = java.net.SocketTimeoutException("Direct tunnel timeout")
                                }
                                break@outer
                            }
                            val addrsLeft = addresses.size - addrIdx
                            val cardRemMs = ((cardDeadlineNs - System.nanoTime()) / 1_000_000L).toInt()
                            if (cardsLeft > 1 && cardRemMs <= 0) {
                                break
                            }
                            val addrBudgetMs = computeConnectBudgetMs(
                                remainingTotalMs = remBeforeConnect,
                                remainingCardMs = cardRemMs,
                                cardsLeft = cardsLeft,
                                addrsLeft = addrsLeft,
                            )
                            if (addrBudgetMs <= 0) {
                                if (cardsLeft > 1) break else break@outer
                            }
                            val candidateSocket = Socket(Proxy.NO_PROXY)
                            if (!createdEntry.replaceConnectingRemote(candidateSocket)) {
                                replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel closed before remote attach")
                                return@execute
                            }
                            try {
                                if (destroyed || createdEntry.closed) {
                                    replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel closed before bind")
                                    return@execute
                                }
                                candidate.network.bindSocket(candidateSocket)
                                candidateSocket.tcpNoDelay = true
                                candidateSocket.keepAlive = true
                                if (destroyed || createdEntry.closed) {
                                    replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel closed before connect")
                                    return@execute
                                }
                                candidateSocket.connect(InetSocketAddress(resolvedAddress, port), addrBudgetMs)
                                if (destroyed || createdEntry.closed) {
                                    replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel closed after connect")
                                    return@execute
                                }
                                connectedRemote = candidateSocket
                                break@outer
                            } catch (err: Exception) {
                                if (destroyed || createdEntry.closed) {
                                    replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel aborted during connect")
                                    return@execute
                                }
                                try {
                                    candidateSocket.close()
                                } catch (_: Exception) {
                                    // Best-effort cleanup of failed attempt socket.
                                }
                                if (primaryFailure == null) primaryFailure = err
                            }
                        }
                    }

                    val remoteSocket = connectedRemote
                    if (remoteSocket == null) {
                        val failure = primaryFailure ?: java.net.SocketTimeoutException("Direct tunnel timeout")
                        val baseMessage = failure.message ?: failure.javaClass.simpleName
                        val message = if (triedNetworks > 1) {
                            "$baseMessage [tried $triedNetworks physical networks]"
                        } else {
                            baseMessage
                        }
                        replyError("DIRECT_CONNECT_FAILED", message)
                        return@execute
                    }

                    val serverSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
                    serverSocket.soTimeout = loopbackAcceptTimeoutMs
                    if (!createdEntry.attachServer(serverSocket)) {
                        replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel closed before server attach")
                        return@execute
                    }

                    val tokenBytes = ByteArray(16)
                    secureRandom.nextBytes(tokenBytes)
                    val authTokenHex = tokenBytes.joinToString("") { b -> "%02x".format(b) }
                    val bridgePort = serverSocket.localPort
                    replySuccess(
                        mapOf(
                            "supported" to true,
                            "tunnelId" to createdId,
                            "bridgePort" to bridgePort,
                            "authToken" to authTokenHex,
                        ),
                    )

                    // Accept single local Dart connection, close ServerSocket immediately.
                    val localSocket = serverSocket.accept()
                    createdEntry.closeServerOnly()
                    if (!createdEntry.attachLocal(localSocket)) {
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
                            createdEntry.close()
                            return@execute
                        }
                        readTotal += n
                    }
                    if (!MessageDigest.isEqual(tokenBytes, presented)) {
                        createdEntry.close()
                        return@execute
                    }
                    localSocket.soTimeout = 0

                    if (destroyed || createdEntry.closed) {
                        return@execute
                    }

                    val pumpFuture = pumpExecutor.submit {
                        pumpStream(localIn, remoteSocket.getOutputStream(), createdEntry)
                    }
                    pumpStream(remoteSocket.getInputStream(), localSocket.getOutputStream(), createdEntry)
                    createdEntry.close()
                    pumpFuture.cancel(true)
                } catch (err: Exception) {
                    entry?.close()
                    if (tunnelId != null) {
                        activeTunnels.remove(tunnelId)
                    }
                    replyError(
                        "DIRECT_CONNECT_FAILED",
                        err.message ?: err.javaClass.simpleName,
                    )
                } finally {
                    entry?.close()
                    if (tunnelId != null) {
                        activeTunnels.remove(tunnelId)
                    }
                    if (!resultReplied.get()) {
                        replyError("DIRECT_TUNNEL_ABORTED", "Direct tunnel exited before reply")
                    }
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

    private fun resolveAddressesViaNetwork(
        network: Network,
        host: String,
        timeoutMs: Int,
        preferIpv6First: Boolean,
    ): List<InetAddress> {
        val literal = parseIpLiteralOrNull(host)
        if (literal != null) return listOf(literal)
        if (timeoutMs <= 0) {
            throw java.net.SocketTimeoutException("Direct tunnel DNS timeout")
        }
        val future = dnsExecutor.submit<List<InetAddress>> {
            val raw = network.getAllByName(host)?.toList().orEmpty()
            val ordered = orderResolvedAddresses(
                addresses = raw,
                preferIpv6First = preferIpv6First,
                maxAddresses = 4,
            )
            if (ordered.isEmpty()) {
                throw UnknownHostException("Physical network DNS returned no records for $host")
            }
            ordered
        }
        return try {
            future.get(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        } catch (err: java.util.concurrent.ExecutionException) {
            future.cancel(true)
            val cause = err.cause
            if (cause is Exception) throw cause else throw err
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
    private fun collectPhysicalNetworkCandidates(
        preferLanOnly: Boolean,
    ): List<PhysicalNetworkCandidate<Network>> {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return emptyList()
        val activeNetwork = try {
            cm.activeNetwork
        } catch (_: Exception) {
            null
        }
        val networks = try {
            cm.allNetworks
        } catch (_: Exception) {
            emptyArray()
        }
        val rawCandidates = mutableListOf<PhysicalNetworkCandidate<Network>>()
        for (network in networks) {
            val caps = try {
                cm.getNetworkCapabilities(network)
            } catch (_: Exception) {
                null
            } ?: continue
            val linkProps = try {
                cm.getLinkProperties(network)
            } catch (_: Exception) {
                null
            }
            val usableAddrs = linkProps?.linkAddresses
                ?.mapNotNull { it.address }
                ?.filter { !it.isLoopbackAddress && !it.isLinkLocalAddress }
                .orEmpty()
            val hasGlobalV6 = usableAddrs.any { it is Inet6Address && !it.isMulticastAddress }
            val hasGlobalV4 = usableAddrs.any { it is Inet4Address }
            val hasDefaultRoute = linkProps?.routes?.any { it.isDefaultRoute } == true
            val hasDnsServers = linkProps?.dnsServers?.isNotEmpty() == true
            rawCandidates.add(
                PhysicalNetworkCandidate(
                    network = network,
                    isNotVpn = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN),
                    hasVpnTransport = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                    hasInternet = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                    isNotRestricted = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED),
                    isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    hasIms = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_IMS),
                    hasMms = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_MMS),
                    hasEims = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_EIMS),
                    hasEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                    hasWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                    hasCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
                    isActiveDefault = (activeNetwork != null && network == activeNetwork),
                    hasDefaultRoute = hasDefaultRoute,
                    hasDnsServers = hasDnsServers,
                    hasUsableLinkAddresses = usableAddrs.isNotEmpty(),
                    isIpv6OnlyGlobal = hasGlobalV6 && !hasGlobalV4,
                ),
            )
        }
        return selectCandidatePhysicalNetworks(
            candidates = rawCandidates,
            preferLanOnly = preferLanOnly,
            maxCandidates = 2,
        )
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
