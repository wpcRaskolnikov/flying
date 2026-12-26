package com.wpc.flying_android

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ProcessLifecycleOwner
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

@InvokeArg
class UpdateArgs {
    var spec: ServiceSpec? = null
}

@InvokeArg
data class ServiceSpec(
    var text: String = "",
    var progress: Int? = null,
    var actionLabel: String? = null,
    var actionToken: String? = null,
    var wakeLock: Boolean = false
)

@TauriPlugin(
    permissions = [
        Permission(alias = "notifications", strings = [Manifest.permission.POST_NOTIFICATIONS])
    ]
)
class NearbyServicePlugin(activity: Activity) : Plugin(activity) {
    private val appContext = activity.applicationContext

    init {
        NearbyService.onAction = { token ->
            trigger("nearby-action", JSObject().put("token", token))
        }
    }

    @Command
    fun update(invoke: Invoke) {
        val spec = invoke.parseArgs(UpdateArgs::class.java).spec
        appContext.mainExecutor.execute {
            NearbyService.applySpec(appContext, spec)
            invoke.resolve()
        }
    }

    @Command
    fun backgroundStatus(invoke: Invoke) {
        val status = JSObject()
        // Some vendor builds may only expose one of the two Android checks.
        runCatching {
            appContext.getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(appContext.packageName)
        }.onSuccess { if (it != null) status.put("ignoringBatteryOptimizations", it) }
            .onFailure { Log.w(NearbyService.TAG, "Cannot read battery optimization status", it) }

        runCatching {
            appContext.getSystemService(ActivityManager::class.java)?.isBackgroundRestricted
        }.onSuccess { if (it != null) status.put("backgroundRestricted", it) }
            .onFailure { Log.w(NearbyService.TAG, "Cannot read background restrictions", it) }

        invoke.resolve(status)
    }

    @Command
    fun openBackgroundSettings(invoke: Invoke) {
        try {
            val uri = Uri.fromParts("package", appContext.packageName, null)
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, uri)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            appContext.startActivity(intent)
            invoke.resolve()
        } catch (e: RuntimeException) {
            Log.w(NearbyService.TAG, "Cannot open app settings", e)
            invoke.reject("Open Settings → Apps → Flying manually.")
        }
    }

    override fun onResume(activity: AppCompatActivity) {
        NearbyService.ensureRunning(appContext)
    }
}

// All state changes, service callbacks and notification actions run on the main thread.
// Rust owns the actual BLE and Wi-Fi sessions and drives the declarative notification spec.
class NearbyService : Service() {
    companion object {
        internal const val TAG = "NearbyService"
        private const val CHANNEL = "nearby_sharing"
        private const val NOTIFICATION = 7301
        private const val ACTION_COMMAND = "com.wpc.flying_android.NEARBY_ACTION"
        private const val WAKE_TIMEOUT_MS = 10 * 60_000L

        internal var onAction: ((String) -> Unit)? = null
        private var instance: NearbyService? = null
        private var starting = false
        private var spec: ServiceSpec? = null

        internal fun applySpec(context: Context, next: ServiceSpec?) {
            spec = next
            val service = instance
            when {
                next == null -> service?.shutdown()
                service != null -> service.refresh(next)
                ProcessLifecycleOwner.get().lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) -> {
                    ensureRunning(context)
                }
                // Cold start can finish BLE setup before the app reaches STARTED. Retry onResume.
            }
        }

        internal fun ensureRunning(context: Context) {
            if (spec == null || instance != null || starting || onAction == null) return
            try {
                context.startForegroundService(Intent(context, NearbyService::class.java))
                starting = true
            } catch (e: RuntimeException) {
                // Android may reject a start racing with the app going into the background.
                Log.w(TAG, "Cannot start Nearby service; retrying on next resume", e)
            }
        }
    }

    private val notifications by lazy { checkNotNull(getSystemService(NotificationManager::class.java)) }
    private val wakeLock by lazy {
        checkNotNull(getSystemService(PowerManager::class.java))
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Flying:NearbyTransfer")
            .apply { setReferenceCounted(false) }
    }
    private var wakeSince = 0L
    private var displayed: ServiceSpec? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        notifications.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.nearby_channel), NotificationManager.IMPORTANCE_LOW)
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val mustPromote = starting
        starting = false
        val current = spec

        if (instance !== this && (mustPromote || current != null)) {
            try {
                startForeground(
                    NOTIFICATION,
                    notification(current ?: ServiceSpec()),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
                )
            } catch (e: RuntimeException) {
                Log.e(TAG, "Could not promote Nearby service", e)
                stopSelf()
                return START_NOT_STICKY
            }
            instance = this
            displayed = current
            Log.i(TAG, "Foreground service started")
        }

        if (current == null || onAction == null) {
            shutdown()
            return START_NOT_STICKY
        }

        refresh(current)
        if (intent?.action == ACTION_COMMAND) {
            val token = intent.identifier
            if (token != null && token == current.actionToken) {
                onAction?.invoke(token)
            }
        }
        return START_NOT_STICKY
    }

    private fun refresh(current: ServiceSpec) {
        val now = SystemClock.elapsedRealtime()
        if (!current.wakeLock) {
            releaseWakeLock()
        } else if (!wakeLock.isHeld || now - wakeSince >= WAKE_TIMEOUT_MS / 2) {
            // Renew only on activity. A stalled transfer cannot hold the CPU awake indefinitely.
            wakeLock.acquire(WAKE_TIMEOUT_MS)
            wakeSince = now
        }

        if (current != displayed) {
            notifications.notify(NOTIFICATION, notification(current))
            displayed = current
        }
    }

    private fun notification(current: ServiceSpec): Notification {
        val open = Intent(this, MainActivity::class.java).apply {
            action = Intent.ACTION_MAIN
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val builder = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_nearby)
            .setContentTitle(getString(R.string.nearby_title))
            .setContentText(current.text)
            .setContentIntent(PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)

        current.progress?.let { progress ->
            val indeterminate = progress < 0
            builder.setProgress(100, if (indeterminate) 0 else progress, indeterminate)
        }

        val label = current.actionLabel
        val token = current.actionToken
        if (label != null && token != null) {
            val command = Intent(this, NearbyService::class.java).apply {
                action = ACTION_COMMAND
                identifier = token
            }
            val pending = PendingIntent.getService(this, 0, command, PendingIntent.FLAG_IMMUTABLE)
            builder.addAction(Notification.Action.Builder(null, label, pending).build())
        }
        return builder.build()
    }

    private fun releaseWakeLock() {
        if (wakeLock.isHeld) wakeLock.release()
    }

    private fun shutdown() {
        val wasForeground = instance === this
        if (wasForeground) instance = null
        displayed = null
        releaseWakeLock()
        if (wasForeground) stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        if (instance === this) instance = null
        releaseWakeLock()
        Log.i(TAG, "Foreground service stopped")
        super.onDestroy()
    }
}
