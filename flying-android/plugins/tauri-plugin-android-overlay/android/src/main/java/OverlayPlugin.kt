package com.plugin.android_overlay

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.provider.Settings
import android.view.WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
import androidx.activity.result.ActivityResult
import androidx.appcompat.app.AppCompatActivity
import app.tauri.PermissionState
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.Plugin

@InvokeArg
class ConfirmArgs {
    lateinit var message: String
    var title: String? = null
    var okLabel: String? = null
    var cancelLabel: String? = null
}

@TauriPlugin
class OverlayPlugin(private val activity: Activity) : Plugin(activity) {
    private var permissionRequest: Invoke? = null
    private var activeDialog: AlertDialog? = null

    @Command
    override fun checkPermissions(invoke: Invoke) {
        val state = if (Settings.canDrawOverlays(activity)) {
            PermissionState.GRANTED
        } else {
            PermissionState.DENIED
        }
        invoke.resolveObject(state.toString())
    }

    @Command
    override fun requestPermissions(invoke: Invoke) {
        activity.runOnUiThread {
            if (Settings.canDrawOverlays(activity)) {
                invoke.resolveObject(PermissionState.GRANTED.toString())
                return@runOnUiThread
            }
            if (permissionRequest != null) {
                invoke.reject("Overlay permission request already in progress")
                return@runOnUiThread
            }
            if (activity.isFinishing || activity.isDestroyed) {
                invoke.reject("Activity is unavailable")
                return@runOnUiThread
            }

            val intent = Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION)
            permissionRequest = invoke
            try {
                startActivityForResult(invoke, intent, ::onOverlaySettingsResult.name)
            } catch (e: RuntimeException) {
                permissionRequest = null
                invoke.reject("Could not open overlay settings", e)
            }
        }
    }

    @ActivityCallback
    private fun onOverlaySettingsResult(invoke: Invoke, result: ActivityResult) {
        if (permissionRequest !== invoke) return
        permissionRequest = null
        checkPermissions(invoke)
    }

    @Command
    fun confirm(invoke: Invoke) {
        val args = invoke.parseArgs(ConfirmArgs::class.java)
        activity.runOnUiThread {
            if (!Settings.canDrawOverlays(activity)) {
                invoke.reject("Permission to display over other apps is required", "PERMISSION_DENIED")
                return@runOnUiThread
            }
            if (activity.isFinishing || activity.isDestroyed) {
                invoke.reject("Activity is unavailable")
                return@runOnUiThread
            }
            if (activeDialog != null) {
                invoke.reject("An overlay confirmation is already visible")
                return@runOnUiThread
            }

            try {
                val context = activity.createWindowContext(TYPE_APPLICATION_OVERLAY, null)

                var confirmed = false
                val dialog = AlertDialog.Builder(context)
                    .setTitle(args.title ?: activity.applicationInfo.loadLabel(activity.packageManager))
                    .setMessage(args.message)
                    .setPositiveButton(args.okLabel ?: context.getString(android.R.string.ok)) { _, _ ->
                        confirmed = true
                    }
                    .setNegativeButton(args.cancelLabel ?: context.getString(android.R.string.cancel), null)
                    .setOnDismissListener { dismissed ->
                        if (activeDialog === dismissed) {
                            activeDialog = null
                        }
                            invoke.resolveObject(confirmed)
                    }
                    .create()
                checkNotNull(dialog.window).setType(TYPE_APPLICATION_OVERLAY)
                dialog.show()
                activeDialog = dialog
            } catch (e: RuntimeException) {
                invoke.reject("Could not show overlay confirmation", e)
            }
        }
    }

    override fun onDestroy(activity: AppCompatActivity) {
        if (activity !== this.activity) return
        activeDialog?.dismiss()
        permissionRequest?.reject("Activity destroyed while waiting for overlay permission")
        permissionRequest = null
    }
}
