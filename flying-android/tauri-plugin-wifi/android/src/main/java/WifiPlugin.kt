package com.plugin.wifi

import android.Manifest

import android.app.Activity
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSpecifier
import android.os.Handler
import android.os.Looper
import androidx.appcompat.app.AppCompatActivity
import app.tauri.PermissionState
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.net.Inet4Address

@InvokeArg
open class SessionArgs {
    lateinit var id: String
    fun sessionId(): ULong = id.toULong()
}

@InvokeArg
class ConnectArgs : SessionArgs() {
    lateinit var ssid: String
    lateinit var password: String
}

private const val WIFI_PERMISSION = "nearby"
private const val START_TIMEOUT_MS = 60_000L


@TauriPlugin(
    permissions = [
        Permission(alias = WIFI_PERMISSION, strings = [Manifest.permission.NEARBY_WIFI_DEVICES])
    ]
)
class WifiPlugin(private val activity: Activity) : Plugin(activity) {
    private val main = Handler(Looper.getMainLooper())
    private val wifi = activity.applicationContext.getSystemService(WifiManager::class.java)
    private val connectivity = activity.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val hasAdapter = activity.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI)

    private sealed class Session(val id: ULong, var startInvoke: Invoke?) {
        var endInvoke: Invoke? = null
    }

    private class Connection(id: ULong, invoke: Invoke) : Session(id, invoke) {
        var network: Network? = null
        var linkProperties: LinkProperties? = null
        var callback: ConnectivityManager.NetworkCallback? = null
    }

    private class Hotspot(id: ULong, invoke: Invoke) : Session(id, invoke) {
        var reservation: WifiManager.LocalOnlyHotspotReservation? = null
    }

    private var connection: Connection? = null
    private var hotspot: Hotspot? = null

    private fun findSession(id: ULong): Session? = when (id) {
        connection?.id -> connection
        hotspot?.id -> hotspot
        else -> null
    }

    @Command
    fun capabilities(invoke: Invoke) {
        invoke.resolve(JSObject().apply {
            put("hasAdapter", hasAdapter)
            put("connect", hasAdapter && connectivity != null)
            if (!hasAdapter || wifi == null) {
                put("hotspot", false)
            }
        })
    }

    private fun checkPrerequisites(invoke: Invoke): Boolean {
        when {
            activity.isFinishing || activity.isDestroyed -> invoke.reject("Wi-Fi session cancelled", "CANCELLED")

            !hasAdapter -> invoke.reject("No Wi-Fi adapter", "NO_ADAPTER")

            getPermissionState(WIFI_PERMISSION) != PermissionState.GRANTED -> invoke.reject(
                "Wi-Fi permission required",
                "PERMISSION_DENIED"
            )

            else -> return true
        }
        return false
    }

    private fun ready(session: Session, data: JSObject) {
        val invoke = session.startInvoke ?: return
        session.startInvoke = null
        main.removeCallbacksAndMessages(session)
        invoke.resolve(data)
    }

    private fun finish(
        session: Session,
        code: String = "LOST",
        message: String = "Wi-Fi session lost"
    ): Boolean {
        val released = try {
            when (session) {
                is Connection -> {
                    if (connection !== session) return true
                    connection = null
                    session.network = null
                    session.linkProperties = null
                    val callback = session.callback
                    session.callback = null
                    if (callback != null) connectivity?.unregisterNetworkCallback(callback)
                }

                is Hotspot -> {
                    if (hotspot !== session) return true
                    hotspot = null
                    val reservation = session.reservation
                    session.reservation = null
                    reservation?.close()
                }
            }
            true
        } catch (_: RuntimeException) {
            false
        }
        main.removeCallbacksAndMessages(session)
        session.startInvoke?.reject(message, code)
        session.startInvoke = null
        session.endInvoke?.resolve()
        session.endInvoke = null
        return released
    }

    @Command
    fun waitForEnd(invoke: Invoke) {
        val id = invoke.parseArgs(SessionArgs::class.java).sessionId()
        activity.runOnUiThread {
            val session = findSession(id)
            when {
                // The session may have ended before this invoke was registered.
                session == null -> invoke.resolve()
                session.startInvoke != null || session.endInvoke != null -> invoke.reject(
                    "Invalid waitForEnd call",
                    "PLATFORM"
                )

                else -> session.endInvoke = invoke
            }
        }
    }

    @Command
    fun closeSession(invoke: Invoke) {
        val id = invoke.parseArgs(SessionArgs::class.java).sessionId()
        activity.runOnUiThread {
            val session = findSession(id)
            if (session == null || finish(session, "CANCELLED", "Wi-Fi session closed")) {
                invoke.resolve()
            } else {
                invoke.reject("Could not release Wi-Fi session", "PLATFORM")
            }
        }
    }

    @Command
    fun connect(invoke: Invoke) {
        val args = invoke.parseArgs(ConnectArgs::class.java)
        val id = args.sessionId()
        val ssid = args.ssid
        val password = args.password

        activity.runOnUiThread {
            if (!checkPrerequisites(invoke)) return@runOnUiThread
            if (connection != null) return@runOnUiThread invoke.reject(
                "Wi-Fi connection already active or pending",
                "BUSY"
            )
            val manager = connectivity ?: return@runOnUiThread invoke.reject("No connectivity service", "UNSUPPORTED")

            val current = Connection(id, invoke)
            connection = current
            try {
                val specifier = WifiNetworkSpecifier.Builder()
                    .setSsid(ssid)
                    .setWpa2Passphrase(password)
                    .build()
                val request = NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .setNetworkSpecifier(specifier)
                    .build()
                val callback = ConnectionCallback(current)
                manager.requestNetwork(request, callback, main)
                current.callback = callback
                // Android's onUnavailable doesn't distinguish a timeout from a declined request.
                main.postDelayed(
                    { finish(current, "TIMEOUT", "Wi-Fi connection timed out") },
                    current,
                    START_TIMEOUT_MS
                )
            } catch (error: RuntimeException) {
                finish(current, "PLATFORM", error.message ?: error.toString())
            }
        }
    }

    @Command
    fun gatewayIp(invoke: Invoke) {
        val id = invoke.parseArgs(SessionArgs::class.java).sessionId()
        activity.runOnUiThread {
            val current = connection
            if (current == null || current.id != id) {
                return@runOnUiThread invoke.reject("Wi-Fi session lost", "LOST")
            }
            val gateway = current.linkProperties?.routes?.firstNotNullOfOrNull { route ->
                (route.gateway as? Inet4Address)?.takeIf { route.isDefaultRoute && !it.isAnyLocalAddress }
            }
            gateway?.hostAddress?.let(invoke::resolveObject) ?: invoke.resolve()
        }
    }

    private inner class ConnectionCallback(private val current: Connection) : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (connection !== current || current.network == network) return
            // A replacement Network cannot serve sockets bound to the original handle.
            if (current.network != null) {
                finish(current)
                return
            }
            current.network = network
            ready(current, JSObject().apply {
                put("networkHandle", network.networkHandle)
            })
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            if (connection !== current) return
            current.linkProperties = linkProperties
        }

        override fun onUnavailable() {
            if (connection !== current) return
            // onUnavailable() automatically releases the network request.
            current.callback = null
            finish(current, "PLATFORM", "Wi-Fi network unavailable or request declined")
        }

        override fun onLost(network: Network) {
            finish(current)
        }
    }

    @Command
    fun hotspot(invoke: Invoke) {
        val id = invoke.parseArgs(SessionArgs::class.java).sessionId()
        activity.runOnUiThread {
            if (!checkPrerequisites(invoke)) return@runOnUiThread
            if (hotspot != null) return@runOnUiThread invoke.reject("Hotspot already active", "BUSY")
            val manager = wifi ?: return@runOnUiThread invoke.reject("No Wi-Fi adapter", "NO_ADAPTER")

            val current = Hotspot(id, invoke)
            hotspot = current
            try {
                manager.startLocalOnlyHotspot(HotspotCallback(current), main)
                main.postDelayed({ finish(current, "TIMEOUT", "Hotspot start timed out") }, current, START_TIMEOUT_MS)
            } catch (error: RuntimeException) {
                finish(current, "PLATFORM", error.message ?: error.toString())
            }
        }
    }

    private inner class HotspotCallback(private val current: Hotspot) : WifiManager.LocalOnlyHotspotCallback() {
        override fun onStarted(reservation: WifiManager.LocalOnlyHotspotReservation) {
            if (hotspot !== current) {
                reservation.close()
                return
            }

            current.reservation = reservation
            val config = reservation.softApConfiguration
            val ssid = config.wifiSsid?.bytes?.decodeToString()
            val password = config.passphrase
            if (ssid.isNullOrEmpty() || password.isNullOrEmpty()) {
                finish(current, "UNSUPPORTED", "System hotspot did not provide secured credentials")
                return
            }
            ready(current, JSObject().put("ssid", ssid).put("password", password))
        }

        override fun onStopped() {
            finish(current)
        }

        override fun onFailed(reason: Int) {
            finish(current, "PLATFORM", "Local-only hotspot failed ($reason)")
        }
    }

    override fun onDestroy(activity: AppCompatActivity) {
        if (activity !== this.activity) return

        connection?.let { finish(it, "CANCELLED", "Activity destroyed") }
        hotspot?.let { finish(it, "CANCELLED", "Activity destroyed") }
    }
}
