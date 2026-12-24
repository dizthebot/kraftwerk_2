package com.kraftwerk.studio

import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.os.RemoteException
import android.util.Log
import java.io.File
import java.security.SecureRandom

/**
 * Runs the engine in the process ":engine". A client sends [MSG_HELLO] with
 * a replyTo and gets [MSG_READY] with the port and the API token as soon as
 * the server listens, and [MSG_ACTIVITY] whenever its background work
 * changes. When the engine ends or crashes, its process ends; clients bind
 * again to start a new one.
 */
class EngineService : Service() {
    override fun onBind(intent: Intent): IBinder {
        Host.start(applicationContext)
        return Host.messenger.binder
    }

    /**
     * The engine of this process: started once, and kept when the service is
     * destroyed and created again (the activity was recreated).
     */
    private object Host {
        // 256 random bits per start. Any app may connect to 127.0.0.1;
        // without the token the server answers nothing.
        private val token = ByteArray(32).also { SecureRandom().nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
        private var started = false
        private var port = 0 // 0 until the server listens
        private var activity = ""
        private val clients = mutableListOf<Messenger>()

        // Everything here runs on this thread, except the engine itself.
        private val thread = HandlerThread("clients").apply { start() }
        private val handler = Handler(thread.looper) { m ->
            if (m.what == MSG_HELLO && m.replyTo != null) {
                clients += m.replyTo
                if (port != 0) {
                    send(m.replyTo, ready())
                    send(m.replyTo, activityMessage())
                }
            }
            true
        }
        val messenger = Messenger(handler)

        private lateinit var engine: Engine

        fun start(context: Context) {
            if (started) return
            started = true
            Thread(null, { run(context) }, "engine", 64L shl 20).start()
        }

        private fun run(context: Context) {
            val share = installShare(context)
            val prefs = context.getSharedPreferences("engine", MODE_PRIVATE)
            engine = Engine { p ->
                // The web UI's layout and settings belong to its origin, and
                // so to the port: ask for the same one next time.
                prefs.edit().putInt("port", p).apply()
                handler.post {
                    port = p
                    clients.toList().forEach { send(it, ready()) }
                    poll()
                }
            }
            val home = File(context.filesDir, "home").apply { mkdirs() }
            val cache = context.cacheDir.path
            val rc = engine.run(
                arrayOf(
                    "--port=${prefs.getInt("port", DEFAULT_PORT)}",
                    "--port-fallback",
                    "--web=$share/web",
                ),
                arrayOf(
                    "KRAFTWERK_TOKEN", token,
                    "KRAFTWERK_SHARE_DIR", share.path,
                    "HOME", home.path,
                    "XDG_DATA_HOME", File(context.filesDir, "data").path,
                    "XDG_CACHE_HOME", cache,
                    "TMPDIR", cache,
                ),
            )
            Log.e("kraftwerk", "the engine ended with code $rc")
            Process.killProcess(Process.myPid())
        }

        private fun poll() {
            val now = engine.activity()
            if (now != activity) {
                activity = now
                clients.toList().forEach { send(it, activityMessage()) }
            }
            handler.postDelayed(::poll, 1000)
        }

        private fun ready() = Message.obtain(null, MSG_READY, port, 0).apply {
            data = Bundle().apply { putString("token", token) }
        }

        private fun activityMessage(): Message {
            val percent = activity.substringBefore(' ').toIntOrNull() ?: -1
            return Message.obtain(null, MSG_ACTIVITY, percent, 0).apply {
                data = Bundle().apply { putString("what", activity.substringAfter(' ', "")) }
            }
        }

        private fun send(to: Messenger, m: Message) {
            try {
                to.send(m)
            } catch (_: RemoteException) {
                clients -= to // gone
            }
        }

        /** Unpacks assets/share (web UI, proof cache) once per install. */
        private fun installShare(context: Context): File {
            val share = File(context.filesDir, "share")
            val stamp = File(context.filesDir, "share.version")
            val version = context.packageManager.getPackageInfo(context.packageName, 0)
                .let { "${it.longVersionCode} ${it.lastUpdateTime}" }
            if (stamp.exists() && stamp.readText() == version) return share
            stamp.delete()
            share.deleteRecursively()
            copyAsset(context, "share", share)
            stamp.writeText(version)
            return share
        }

        private fun copyAsset(context: Context, path: String, to: File) {
            val children = context.assets.list(path).orEmpty()
            if (children.isEmpty()) {
                context.assets.open(path).use { from ->
                    to.outputStream().use { from.copyTo(it) }
                }
                return
            }
            to.mkdirs()
            for (c in children) copyAsset(context, "$path/$c", File(to, c))
        }
    }

    companion object {
        const val MSG_HELLO = 1
        /** arg1: the port; data "token". */
        const val MSG_READY = 2
        /** arg1: percent or -1; data "what", empty when idle. */
        const val MSG_ACTIVITY = 3
        private const val DEFAULT_PORT = 8765
    }
}
