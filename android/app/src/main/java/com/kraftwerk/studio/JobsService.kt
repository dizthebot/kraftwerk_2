package com.kraftwerk.studio

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.PowerManager
import android.os.RemoteException
import android.util.Log

/**
 * Keeps the app and its engine running while a long job works and the app is
 * not on the screen (the system freezes apps in the background, and the lift
 * with them): a foreground service with a notification that shows how far it
 * is. Ends with the job.
 */
class JobsService : Service() {
    private var what = ""
    private var bound = false
    private lateinit var wake: PowerManager.WakeLock

    private val fromEngine = Messenger(Handler(Looper.getMainLooper()) { m ->
        if (m.what == EngineService.MSG_ACTIVITY) {
            val now = m.data.getString("what").orEmpty()
            if (now.isEmpty()) {
                finish(getString(R.string.job_done, what))
            } else {
                what = now
                notifications().notify(RUNNING, notification(now, m.arg1))
            }
        }
        true
    })

    private val engine = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            val hello = Message.obtain(null, EngineService.MSG_HELLO)
            hello.replyTo = fromEngine
            try {
                Messenger(binder).send(hello)
            } catch (_: RemoteException) {
                // onServiceDisconnected follows.
            }
        }

        override fun onServiceDisconnected(name: ComponentName) =
            finish(getString(R.string.job_stopped, what))
    }

    override fun onCreate() {
        super.onCreate()
        notifications().createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.jobs), NotificationManager.IMPORTANCE_LOW)
        )
        wake = getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "kraftwerk:job")
    }

    override fun onBind(intent: Intent): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        what = intent?.getStringExtra("what").orEmpty()
        val n = notification(what, intent?.getIntExtra("percent", -1) ?: -1)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
            startForeground(RUNNING, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else
            startForeground(RUNNING, n)
        if (!wake.isHeld) wake.acquire(MAX_HOURS * 3600_000L)
        if (!bound) bound = bindService(Intent(this, EngineService::class.java), engine, BIND_AUTO_CREATE)
        return START_NOT_STICKY
    }

    private fun finish(text: String) {
        if (!running) return
        running = false
        if (bound) unbindService(engine)
        bound = false
        if (wake.isHeld) wake.release()
        stopForeground(STOP_FOREGROUND_REMOVE)
        if (!MainActivity.visible)
            notifications().notify(DONE, builder(text).setAutoCancel(true).build())
        stopSelf()
    }

    override fun onDestroy() {
        running = false
        if (bound) unbindService(engine)
        bound = false
        if (wake.isHeld) wake.release()
        super.onDestroy()
    }

    private fun notifications() = getSystemService(NotificationManager::class.java)

    private fun builder(text: String): Notification.Builder {
        val open = Intent(this, MainActivity::class.java)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setColor(getColor(R.color.icon))
            .setContentTitle(text)
            .setContentIntent(PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE))
    }

    private fun notification(text: String, percent: Int) = builder(text)
        .setOngoing(true)
        .setOnlyAlertOnce(true)
        .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        .setProgress(100, percent.coerceAtLeast(0), percent < 0)
        .build()

    companion object {
        private const val CHANNEL = "jobs"
        private const val RUNNING = 1
        private const val DONE = 2
        private const val MAX_HOURS = 12L
        private var running = false

        /** Starts it, if it does not run; only while the app is visible. */
        fun start(context: Context, what: String, percent: Int) {
            if (running) return
            try {
                context.startForegroundService(
                    Intent(context, JobsService::class.java).putExtra("what", what).putExtra("percent", percent)
                )
                running = true
            } catch (e: IllegalStateException) {
                // Too late: the app is in the background. The job goes on
                // when the app is opened again.
                Log.w("kraftwerk", "no background service: ${e.message}")
            }
        }

        fun clearDone(context: Context) =
            context.getSystemService(NotificationManager::class.java).cancel(DONE)
    }
}
