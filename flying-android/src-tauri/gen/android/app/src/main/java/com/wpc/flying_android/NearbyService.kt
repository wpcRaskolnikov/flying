package com.wpc.flying_android

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Channel
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

@InvokeArg
class NearbyActions {
    lateinit var handler: Channel
}

@TauriPlugin(
    permissions = [
        Permission(alias = "notifications", strings = [Manifest.permission.POST_NOTIFICATIONS])
    ]
)
class NearbyServicePlugin(private val activity: Activity) : Plugin(activity) {
    private val visibilityObserver = LifecycleEventObserver { _, event ->
        val visible = when (event) {
            Lifecycle.Event.ON_START -> true
            Lifecycle.Event.ON_STOP -> false
            else -> return@LifecycleEventObserver
        }
        NearbyService.actions?.send(JSObject().put("action", "visibility").put("visible", visible))
    }

    @Command
    fun configure(invoke: Invoke) {
        val actions = invoke.parseArgs(NearbyActions::class.java)
        activity.runOnUiThread {
            if (!activity.isDestroyed) {
                NearbyService.actions = actions.handler
                (activity as AppCompatActivity).lifecycle.addObserver(visibilityObserver)
            }
            invoke.resolve()
        }
    }

    @Command
    fun update(invoke: Invoke) {
        val args = invoke.getArgs()
        activity.runOnUiThread {
            if (!activity.isDestroyed) NearbyService.update(activity as AppCompatActivity, args)
            invoke.resolve()
        }
    }

    @Command
    fun backgroundStatus(invoke: Invoke) {
        val status = JSObject().put("manufacturer", Build.MANUFACTURER)
        // Some vendor builds may only expose one of the two Android checks.
        try {
            activity.getSystemService(PowerManager::class.java)?.let {
                status.put("ignoringBatteryOptimizations", it.isIgnoringBatteryOptimizations(activity.packageName))
            }
        } catch (e: RuntimeException) {
            Log.w("NearbyService", "Cannot read battery optimization status", e)
        }
        try {
            activity.getSystemService(ActivityManager::class.java)?.let {
                status.put("backgroundRestricted", it.isBackgroundRestricted)
            }
        } catch (e: RuntimeException) {
            Log.w("NearbyService", "Cannot read background restrictions", e)
        }
        invoke.resolve(status)
    }

    @Command
    fun openBackgroundSettings(invoke: Invoke) {
        activity.runOnUiThread {
            if (activity.isFinishing || activity.isDestroyed) {
                invoke.reject("Flying is no longer active.")
                return@runOnUiThread
            }
            try {
                val uri = Uri.fromParts("package", activity.packageName, null)
                activity.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, uri))
                invoke.resolve()
            } catch (e: RuntimeException) {
                Log.w("NearbyService", "Cannot open app settings", e)
                invoke.reject("Open Settings → Apps → Flying manually.")
            }
        }
    }

    override fun onResume(activity: AppCompatActivity) {
        if (activity === this.activity) NearbyService.ensureRunning(activity)
    }

    override fun onDestroy(activity: AppCompatActivity) {
        if (activity === this.activity) {
            NearbyService.actions = null
            NearbyService.update(activity, JSObject())
        }
    }
}

// All state changes, service callbacks and notification actions run on the main thread.
// Rust owns the actual BLE and Wi-Fi sessions; a service restart alone cannot restore them.
class NearbyService : Service() {
    companion object {
        private const val TAG = "NearbyService"
        private const val CHANNEL = "nearby_sharing"
        private const val NOTIFICATION = 7301
        private const val STOP = "stop"
        private const val CANCEL = "cancel"
        private const val WAKE_TIMEOUT_MS = 10 * 60_000L
        private const val UPDATE_INTERVAL_MS = 500L

        internal var actions: Channel? = null
        private var instance: NearbyService? = null
        private var starting = false
        private var listening = false
        private var transfer: Transfer? = null

        internal fun update(activity: AppCompatActivity, args: JSObject) {
            listening = args.optBoolean("listening")
            transfer = args.optJSONObject("transfer")?.let {
                Transfer(
                    it.getString("requestId"), it.getBoolean("receiving"), it.getBoolean("waiting"),
                    it.optInt("progress", -1).takeIf { value -> value >= 0 }
                )
            }
            val service = instance
            when {
                !listening && transfer == null -> service?.shutdown()
                service != null -> service.refresh()
                activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) -> ensureRunning(activity)
                // Cold start can finish BLE setup before the Activity is visible. Retry onResume.
            }
        }

        internal fun ensureRunning(activity: AppCompatActivity) {
            if ((!listening && transfer == null) || instance != null || starting || actions == null) return
            try {
                activity.startForegroundService(Intent(activity, NearbyService::class.java))
                starting = true
            } catch (e: RuntimeException) {
                // Android may reject a start racing with the Activity going into the background.
                Log.w(TAG, "Cannot start Nearby service; retrying on next resume", e)
            }
        }
    }

    private data class Transfer(val id: String, val receiving: Boolean, val waiting: Boolean, val progress: Int?)

    private val notifications by lazy { checkNotNull(getSystemService(NotificationManager::class.java)) }
    private val wakeLock by lazy {
        checkNotNull(getSystemService(PowerManager::class.java))
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Flying:NearbyTransfer")
            .apply { setReferenceCounted(false) }
    }
    private var wakeSince = 0L
    private var lastUpdate = 0L
    private var displayed: Transfer? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        notifications.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.nearby_channel), NotificationManager.IMPORTANCE_LOW)
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        starting = false
        if (instance !== this) {
            try {
                startForeground(NOTIFICATION, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
            } catch (e: RuntimeException) {
                Log.e(TAG, "Could not promote Nearby service", e)
                stopSelf()
                return START_NOT_STICKY
            }
            instance = this
            displayed = transfer
            lastUpdate = SystemClock.elapsedRealtime()
            Log.i(TAG, "Foreground service started")
        }
        if (actions == null || (!listening && transfer == null)) {
            shutdown()
            return START_NOT_STICKY
        }
        refresh()
        val active = transfer
        when (intent?.action) {
            STOP -> if (active == null) actions?.send(JSObject().put("action", STOP))
            CANCEL -> if (active?.progress != null && intent.identifier == active.id) {
                actions?.send(JSObject().put("action", CANCEL).put("requestId", active.id))
            }
        }
        return START_NOT_STICKY
    }

    private fun refresh() {
        val now = SystemClock.elapsedRealtime()
        val active = transfer
        if (active == null || (active.receiving && active.waiting)) {
            // An unsolicited offer must not be able to hold the CPU awake.
            releaseWakeLock()
        } else if (!wakeLock.isHeld || now - wakeSince >= WAKE_TIMEOUT_MS / 2) {
            // Renew only on activity. A stalled transfer cannot hold the CPU awake indefinitely.
            wakeLock.acquire(WAKE_TIMEOUT_MS)
            wakeSince = now
        }
        val previous = displayed
        if (active == previous) return
        if (active?.progress != null && previous != null && active.id == previous.id &&
            (previous.progress ?: 0) > 0 && now - lastUpdate < UPDATE_INTERVAL_MS
        ) return
        if (active?.waiting == true) Log.i(TAG, "Waiting for confirmation")
        notifications.notify(NOTIFICATION, notification())
        lastUpdate = now
        displayed = active
    }

    private fun notification(): Notification {
        val open = Intent(this, MainActivity::class.java)
        val active = transfer
        val text = when {
            active == null -> getString(R.string.nearby_listening)
            active.waiting && active.receiving -> getString(R.string.nearby_incoming)
            active.waiting -> getString(R.string.nearby_waiting)
            active.progress == null -> getString(R.string.nearby_connecting)
            active.progress == 0 -> getString(R.string.nearby_starting)
            active.receiving -> getString(R.string.nearby_receiving, active.progress)
            else -> getString(R.string.nearby_sending, active.progress)
        }
        val builder = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_nearby)
            .setContentTitle(getString(R.string.nearby_title))
            .setContentText(text)
            .setContentIntent(PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
        if (active != null && !active.waiting) {
            val progress = active.progress ?: 0
            builder.setProgress(100, progress, progress == 0)
        }
        if (active == null || active.progress != null) {
            val command = Intent(this, NearbyService::class.java).apply {
                action = if (active == null) STOP else CANCEL
                identifier = active?.id
            }
            val action = PendingIntent.getService(this, 0, command, PendingIntent.FLAG_IMMUTABLE)
            val label = getString(if (active == null) R.string.nearby_stop else R.string.nearby_cancel)
            builder.addAction(Notification.Action.Builder(null, label, action).build())
        }
        return builder.build()
    }

    private fun releaseWakeLock() {
        if (wakeLock.isHeld) wakeLock.release()
    }

    private fun shutdown() {
        instance = null
        releaseWakeLock()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        if (instance === this) instance = null
        releaseWakeLock()
        Log.i(TAG, "Foreground service stopped")
        super.onDestroy()
    }
}
