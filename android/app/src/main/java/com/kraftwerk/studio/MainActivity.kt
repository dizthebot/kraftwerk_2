package com.kraftwerk.studio

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.RemoteException
import android.os.SystemClock
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.webkit.CookieManager
import android.webkit.RenderProcessGoneDetail
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.TextView
import android.widget.Toast
import android.window.OnBackInvokedDispatcher
import org.json.JSONArray
import java.io.IOException
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL

/** The Studio web UI in a WebView, served by [EngineService]. */
class MainActivity : Activity() {
    private lateinit var web: WebView
    private lateinit var note: TextView
    private var origin = "" // http://127.0.0.1:PORT of the running engine
    private var token = ""
    private var pending: Upload? = null // to open once the engine is ready
    private var uploading = false
    private var saveFrom: String? = null // for the "Save to" that is open
    // The engine's background work, since when it runs without a break.
    private var job = ""
    private var percent = -1
    private var jobSince = 0L
    private val main = Handler(Looper.getMainLooper())
    private var chosen: ValueCallback<Array<Uri>>? = null
    private val crashes = ArrayDeque<Long>()

    private val fromEngine = Messenger(Handler(Looper.getMainLooper()) { m ->
        when (m.what) {
            EngineService.MSG_READY -> open(m.arg1, m.data.getString("token")!!)
            EngineService.MSG_ACTIVITY -> onJob(m.data.getString("what").orEmpty(), m.arg1)
        }
        true
    })

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            val hello = Message.obtain(null, EngineService.MSG_HELLO)
            hello.replyTo = fromEngine
            try {
                Messenger(binder).send(hello)
            } catch (_: RemoteException) {
                // onServiceDisconnected follows.
            }
        }

        // The engine's process died.
        override fun onServiceDisconnected(name: ComponentName) {
            origin = ""
            onJob("", -1)
            val now = SystemClock.elapsedRealtime()
            crashes += now
            while (now - crashes.first() > 60_000) crashes.removeFirst()
            // The system would start it again by itself, but after a second
            // crash only half an hour later. A new binding starts it now.
            disconnect()
            if (crashes.size > 3) show(R.string.failed) else connect(R.string.restarting)
        }

        override fun onBindingDied(name: ComponentName) = onServiceDisconnected(name)
    }
    private var bound = false

    private fun connect(text: Int) {
        show(text)
        bound = true // to be unbound also when bindService returns false
        if (!bindService(Intent(this, EngineService::class.java), connection, BIND_AUTO_CREATE)) {
            disconnect()
            show(R.string.failed)
        }
    }

    private fun disconnect() {
        if (bound) unbindService(connection)
        bound = false
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG)
        web = WebView(this).apply {
            setBackgroundColor(getColor(R.color.background))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowContentAccess = false
            webViewClient = Client()
            webChromeClient = Chrome()
        }
        note = TextView(this).apply {
            setTextColor(getColor(R.color.text))
            gravity = Gravity.CENTER
            setPadding(64, 64, 64, 64)
        }
        val frame = FrameLayout(this)
        frame.addView(web)
        frame.addView(note)
        // Targets of Android 15 and later draw behind the system bars.
        frame.setOnApplyWindowInsetsListener { v, insets ->
            val i = insets.getInsets(
                WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or
                    WindowInsets.Type.ime()
            )
            v.setPadding(i.left, i.top, i.right, i.bottom)
            WindowInsets.CONSUMED
        }
        setContentView(frame)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                OnBackInvokedDispatcher.PRIORITY_DEFAULT) { back() }
        if (savedInstanceState == null) receive(intent)
    }

    /** Back closes a dialog or goes back in Studio (web/src/phone.tsx); with
     *  nothing left it leaves the app, which stays as it is. */
    private fun back() {
        if (web.visibility != View.VISIBLE) {
            moveTaskToBack(true)
            return
        }
        web.evaluateJavascript("window.kraftwerkBack ? window.kraftwerkBack() : false") {
            if (it != "true") moveTaskToBack(true)
        }
    }

    @Deprecated("Before Android 13")
    override fun onBackPressed() = back()

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        receive(intent)
    }

    /** A file from another app (Share, Open with). */
    private fun receive(intent: Intent) {
        if (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0) return
        @Suppress("DEPRECATION") // the typed one needs Android 13
        val uri = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> intent.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri
            else -> return
        }
        val upload = uri?.let { Upload.of(it, contentResolver) }
        if (upload == null) toast(getString(R.string.no_file)) else open(upload)
    }

    private fun open(file: Upload) {
        if (origin.isEmpty() || uploading) { // when the engine is ready, or after the one before
            pending = file
            return
        }
        pending = null
        uploading = true
        show(getString(R.string.opening, file.name))
        val (o, t) = origin to token
        Thread {
            val error = try {
                file.send(o, t)
                null
            } catch (e: Exception) { // the other app's content may throw anything
                e.message ?: e.toString()
            }
            main.post {
                uploading = false
                // If the engine died, connect() is starting the next one.
                if (error != null && !isFinishing)
                    AlertDialog.Builder(this).setMessage(getString(R.string.not_opened, file.name, error))
                        .setPositiveButton(android.R.string.ok, null).show()
                if (origin == o && !isDestroyed) pending?.let(::open) ?: web.loadUrl("$origin/")
            }
        }.start()
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()

    /** A job that takes longer goes on when the app leaves the screen. */
    private fun onJob(what: String, percent: Int) {
        if (what.isEmpty() || job.isEmpty()) jobSince = SystemClock.elapsedRealtime()
        job = what
        this.percent = percent
        main.removeCallbacks(keepRunning)
        if (what.isNotEmpty() && visible)
            main.postDelayed(keepRunning, (jobSince + LONG_JOB_MS - SystemClock.elapsedRealtime()).coerceAtLeast(0))
    }

    private val keepRunning = Runnable {
        if (job.isEmpty()) return@Runnable
        // Without the permission it runs as well, only unseen. Asked once.
        val prefs = getPreferences(MODE_PRIVATE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && visible && !prefs.getBoolean("asked", false) &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            prefs.edit().putBoolean("asked", true).apply()
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), ASK_NOTIFICATIONS)
        }
        JobsService.start(this, job, percent)
    }

    override fun onStop() {
        super.onStop()
        main.removeCallbacks(keepRunning)
        if (job.isNotEmpty()) JobsService.start(this, job, percent)
        visible = false
    }

    /** Starts the engine, also again after it kept crashing. */
    override fun onStart() {
        super.onStart()
        visible = true
        JobsService.clearDone(this)
        if (bound) return
        connect(if (crashes.isEmpty()) R.string.starting else R.string.restarting)
        crashes.clear()
    }

    override fun onDestroy() {
        main.removeCallbacksAndMessages(null)
        disconnect()
        web.destroy()
        super.onDestroy()
    }

    private fun open(port: Int, token: String) {
        origin = "http://127.0.0.1:$port"
        this.token = token
        // For the page after the first one, which is without the token.
        CookieManager.getInstance().setCookie(origin, "kraftwerk_token_$port=$token; Path=/; HttpOnly; SameSite=Strict")
        // A file to open goes first, or the page would open the last one.
        pending?.let(::open) ?: web.loadUrl("$origin/")
    }

    private fun show(text: Int) = show(getString(text))

    private fun show(text: String) {
        note.text = getString(R.string.copyright) + "\n\n" + text
        note.visibility = View.VISIBLE
        web.visibility = View.INVISIBLE
    }

    private inner class Client : WebViewClient() {
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val u = request.url
            if ("${u.scheme}://${u.authority}" == origin) return false
            if (u.scheme == "kraftwerk-app") {
                when (u.host) {
                    "installed" -> // web/src/components/Dialogs.tsx
                        AppsDialog(this@MainActivity) { open(Upload.of(it, this@MainActivity)) }.show()
                    "save" -> // web/src/save.ts
                        askWhere(u.getQueryParameter("name").orEmpty(), u.getQueryParameter("from"))
                }
                return true
            }
            // Everything else belongs in the browser, never next to the API.
            if (u.scheme == "https" || u.scheme == "http") {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, u))
                } catch (_: ActivityNotFoundException) {
                    Toast.makeText(this@MainActivity, R.string.no_app, Toast.LENGTH_SHORT).show()
                }
            }
            return true
        }

        override fun onPageFinished(view: WebView, url: String) {
            if (origin.isEmpty() || !url.startsWith("$origin/") || uploading) return
            note.visibility = View.GONE
            web.visibility = View.VISIBLE
        }

        override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
            recreate()
            return true
        }
    }

    private inner class Chrome : WebChromeClient() {
        override fun onShowFileChooser(
            view: WebView, callback: ValueCallback<Array<Uri>>, params: FileChooserParams
        ): Boolean {
            chosen?.onReceiveValue(null)
            chosen = callback
            // Binaries have no useful MIME types: offer every file.
            val pick = Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("*/*")
            return try {
                @Suppress("DEPRECATION") // its successor is in AndroidX
                startActivityForResult(pick, PICK_FILE)
                true
            } catch (_: ActivityNotFoundException) {
                chosen = null
                false
            }
        }
    }

    /** Asks where to save a result: the engine's answer to [from], or the
     *  text the page holds. */
    private fun askWhere(name: String, from: String?) {
        if (from != null && !from.startsWith("/api/")) return
        saveFrom = from
        val pick = Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/octet-stream")
            .putExtra(Intent.EXTRA_TITLE, name)
        try {
            @Suppress("DEPRECATION")
            startActivityForResult(pick, SAVE_FILE)
        } catch (_: ActivityNotFoundException) {
            toast(getString(R.string.no_app))
        }
    }

    private fun save(to: Uri) {
        val from = saveFrom
        if (from == null) {
            // A JSON string.
            web.evaluateJavascript("window.kraftwerkSave ? window.kraftwerkSave() : null") { json ->
                val text = JSONArray("[$json]").opt(0) as? String
                write(to) { it.write((text ?: throw IOException("nothing to save")).toByteArray()) }
            }
            return
        }
        val c = URL(origin + from).openConnection() as HttpURLConnection
        c.setRequestProperty("Authorization", "Bearer $token")
        write(to) { out ->
            try {
                if (c.responseCode != 200) throw IOException("error ${c.responseCode}")
                c.inputStream.use { it.copyTo(out, 1 shl 16) }
            } finally {
                c.disconnect()
            }
        }
    }

    private fun write(to: Uri, content: (OutputStream) -> Unit) {
        Thread {
            val error = try {
                (contentResolver.openOutputStream(to, "wt") ?: throw IOException("no file")).use(content)
                null
            } catch (e: Exception) { // from the app that keeps the file
                e.message ?: e.toString()
            }
            main.post { toast(error?.let { getString(R.string.not_saved, it) } ?: getString(R.string.saved)) }
        }.start()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == SAVE_FILE && resultCode == RESULT_OK) data?.data?.let(::save)
        if (requestCode != PICK_FILE) return
        val uri = data?.data.takeIf { resultCode == RESULT_OK }
        chosen?.onReceiveValue(uri?.let { arrayOf(it) })
        chosen = null
    }

    companion object {
        private const val PICK_FILE = 1
        private const val ASK_NOTIFICATIONS = 2
        private const val SAVE_FILE = 3
        private const val LONG_JOB_MS = 3000L

        /** Whether the activity is on the screen. */
        var visible = false
            private set
    }
}
