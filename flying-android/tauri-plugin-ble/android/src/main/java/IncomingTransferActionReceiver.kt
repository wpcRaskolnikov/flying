package com.flying.plugin.ble

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import androidx.core.app.NotificationManagerCompat

/**
 * Handles background notification actions (Decline button / swipe dismiss) for incoming
 * Nearby transfers without bringing the application activity to the foreground.
 */
class IncomingTransferActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        val requestId = intent.getStringExtra(BlePlugin.EXTRA_REQUEST_ID).orEmpty()
        val notificationId = intent.getIntExtra(BlePlugin.EXTRA_NOTIFICATION_ID, -1)

        if (notificationId >= 0) {
            try {
                NotificationManagerCompat.from(context).cancel(notificationId)
            } catch (e: Exception) {
                Log.w(TAG, "Failed to cancel incoming transfer notification: ${e.message}")
            }
        }

        if (requestId.isEmpty()) return

        when (action) {
            BlePlugin.ACTION_DECLINE_INCOMING -> {
                Log.i(TAG, "Incoming transfer declined from notification: requestId=$requestId")
                BlePlugin.handleExternalDecision(requestId, false)
            }
            BlePlugin.ACTION_ACCEPT_INCOMING -> {
                Log.i(TAG, "Incoming transfer accepted from broadcast: requestId=$requestId")
                BlePlugin.handleExternalDecision(requestId, true)
            }
        }
    }

    companion object {
        private const val TAG = "IncomingTransferRcv"
    }
}
