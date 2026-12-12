package com.flying.plugin.ble

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSpecifier
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.provider.Settings
import android.text.TextUtils
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.PermissionCallback
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import org.simpleble.android.Adapter
import org.simpleble.android.BluetoothUUID
import org.simpleble.android.LocalCharacteristic
import org.simpleble.android.LocalCharacteristicCapability
import org.simpleble.android.LocalPeripheral
import java.net.Inet4Address
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

@InvokeArg
class StartBleArgs {
    var deviceId: String = ""
    var name: String = ""
    var deviceKind: String = "mobile"
}

@InvokeArg
class SendSignalArgs {
    var bleAddress: String = ""
    var payload: String = ""
    var timeoutMs: Long? = null
    var keepAlive: Boolean? = null
    var waitForResponse: Boolean? = null
}

@InvokeArg
class DisconnectPeerArgs {
    var bleAddress: String = ""
}

@InvokeArg
class ReplySignalArgs {
    var payload: String = ""
}

@InvokeArg
class JoinHotspotArgs {
    var ssid: String = ""
    var password: String = ""
    var timeoutMs: Long? = null
}

@InvokeArg
class ShowIncomingPromptArgs {
    var requestId: String = ""
    var senderName: String = ""
    var senderOs: String = ""
    var fileName: String = ""
    var totalSize: Long = 0L
    var isFolder: Boolean = false
    var timeoutMs: Long = 60_000L
}

@InvokeArg
class DismissIncomingPromptArgs {
    var requestId: String = ""
}

private data class PendingIncomingPrompt(
    val requestId: String,
    val senderName: String,
    val senderOs: String,
    val fileName: String,
    val totalSize: Long,
    val isFolder: Boolean,
    val timeoutMs: Long,
    val notificationId: Int
)

private data class PeerRecord(
    val deviceId: String,
    val name: String,
    val deviceKind: String,
    val bleAddress: String,
    val rssi: Int,
    val device: BluetoothDevice
) {
    fun toJsObject(): JSObject = JSObject().apply {
        put("deviceId", deviceId)
        put("name", name)
        put("deviceKind", deviceKind)
        put("bleAddress", bleAddress)
        put("rssi", rssi)
    }
}

/**
 * Lightweight, strictly serialized native Android GATT Central client for WriteRequest + Read.
 * Avoids SimpleDroidBLE's low-power scanner and ensures TRANSPORT_LE + MTU 517 negotiation.
 */
@SuppressLint("MissingPermission")
private class AndroidGattClient(
    private val context: Context,
    private val device: BluetoothDevice
) {
    private val opMutex = Mutex()
    private var gatt: BluetoothGatt? = null
    @Volatile
    var isConnected: Boolean = false
        private set
    @Volatile
    var mtu: Int = 23
        private set

    private val connectDeferred = CompletableDeferred<Unit>()
    @Volatile
    private var pendingWrite: CompletableDeferred<Unit>? = null
    @Volatile
    private var pendingRead: CompletableDeferred<ByteArray>? = null

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS && newState == BluetoothProfile.STATE_CONNECTED) {
                isConnected = true
                if (!g.requestMtu(517)) {
                    g.discoverServices()
                }
            } else {
                isConnected = false
                val err = IllegalStateException("BLE GATT disconnected (status=$status, state=$newState)")
                if (!connectDeferred.isCompleted) {
                    connectDeferred.completeExceptionally(err)
                }
                pendingWrite?.completeExceptionally(err)
                pendingRead?.completeExceptionally(err)
                try {
                    g.close()
                } catch (_: Exception) {
                }
            }
        }

        override fun onMtuChanged(g: BluetoothGatt, newMtu: Int, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS && newMtu >= 23) {
                mtu = newMtu
            }
            if (!connectDeferred.isCompleted) {
                g.discoverServices()
            }
        }

        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                connectDeferred.complete(Unit)
            } else {
                connectDeferred.completeExceptionally(
                    IllegalStateException("GATT service discovery failed (status=$status)")
                )
            }
        }

        override fun onCharacteristicWrite(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int
        ) {
            val deferred = pendingWrite
            pendingWrite = null
            if (status == BluetoothGatt.GATT_SUCCESS) {
                deferred?.complete(Unit)
            } else {
                deferred?.completeExceptionally(
                    IllegalStateException("GATT write failed (status=$status)")
                )
            }
        }

        override fun onCharacteristicRead(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
            status: Int
        ) {
            val deferred = pendingRead
            pendingRead = null
            if (status == BluetoothGatt.GATT_SUCCESS) {
                deferred?.complete(value.copyOf())
            } else {
                deferred?.completeExceptionally(
                    IllegalStateException("GATT read failed (status=$status)")
                )
            }
        }

        @Deprecated("Deprecated in Android 13; kept for Android 12 (API 31-32)")
        @Suppress("DEPRECATION")
        override fun onCharacteristicRead(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int
        ) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) return
            val deferred = pendingRead
            pendingRead = null
            if (status == BluetoothGatt.GATT_SUCCESS) {
                deferred?.complete(characteristic.value?.copyOf() ?: ByteArray(0))
            } else {
                deferred?.completeExceptionally(
                    IllegalStateException("GATT read failed (status=$status)")
                )
            }
        }
    }

    suspend fun connect(timeoutMs: Long = 12_000L) {
        gatt = device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE)
            ?: throw IllegalStateException("connectGatt returned null")
        withTimeout(timeoutMs) {
            connectDeferred.await()
        }
    }

    suspend fun writeRequest(serviceUuid: UUID, charUuid: UUID, data: ByteArray) {
        opMutex.withLock {
            val g = gatt ?: throw IllegalStateException("GATT not connected")
            if (!isConnected) throw IllegalStateException("GATT not connected")
            val ch = g.getService(serviceUuid)?.getCharacteristic(charUuid)
                ?: throw IllegalStateException("GATT characteristic not found: $charUuid")

            val deferred = CompletableDeferred<Unit>()
            pendingWrite = deferred

            val initiated = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                g.writeCharacteristic(
                    ch,
                    data,
                    BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                ) == BluetoothStatusCodes.SUCCESS
            } else {
                @Suppress("DEPRECATION")
                ch.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                @Suppress("DEPRECATION")
                ch.value = data
                @Suppress("DEPRECATION")
                g.writeCharacteristic(ch)
            }

            if (!initiated) {
                pendingWrite = null
                throw IllegalStateException("Failed to initiate GATT write on $charUuid")
            }

            try {
                withTimeout(5_000L) {
                    deferred.await()
                }
            } finally {
                if (pendingWrite === deferred) {
                    pendingWrite = null
                }
            }
        }
    }

    suspend fun read(serviceUuid: UUID, charUuid: UUID): ByteArray {
        return opMutex.withLock {
            val g = gatt ?: throw IllegalStateException("GATT not connected")
            if (!isConnected) throw IllegalStateException("GATT not connected")
            val ch = g.getService(serviceUuid)?.getCharacteristic(charUuid)
                ?: throw IllegalStateException("GATT characteristic not found: $charUuid")

            val deferred = CompletableDeferred<ByteArray>()
            pendingRead = deferred

            if (!g.readCharacteristic(ch)) {
                pendingRead = null
                throw IllegalStateException("Failed to initiate GATT read on $charUuid")
            }

            try {
                withTimeout(5_000L) {
                    deferred.await()
                }
            } finally {
                if (pendingRead === deferred) {
                    pendingRead = null
                }
            }
        }
    }

    fun close() {
        isConnected = false
        val g = gatt
        gatt = null
        try {
            g?.disconnect()
        } catch (_: Exception) {
        }
        try {
            g?.close()
        } catch (_: Exception) {
        }
    }
}

private class ActiveCentralSession(
    val client: AndroidGattClient,
    val chunkSize: Int
) {
    fun close() {
        client.close()
    }
}

@TauriPlugin(
    permissions = [
        Permission(
            strings = [
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE
            ],
            alias = "ble"
        ),
        Permission(
            strings = [
                Manifest.permission.NEARBY_WIFI_DEVICES
            ],
            alias = "wifi_nearby"
        ),
        Permission(
            strings = [
                Manifest.permission.ACCESS_FINE_LOCATION
            ],
            alias = "wifi_location"
        ),
        Permission(
            strings = [
                Manifest.permission.POST_NOTIFICATIONS
            ],
            alias = "notifications"
        )
    ]
)
class BlePlugin(private val activity: Activity) : Plugin(activity) {
    companion object {
        private const val TAG = "BlePlugin"
        private const val DEFAULT_SIGNAL_TIMEOUT_MS = 65_000L
        private const val RESPONSE_POLL_INTERVAL_MS = 200L
        private const val INCOMING_CHANNEL_ID = "flying_nearby_incoming"
        const val ACTION_ACCEPT_INCOMING = "com.flying.plugin.ble.ACTION_ACCEPT_INCOMING"
        const val ACTION_DECLINE_INCOMING = "com.flying.plugin.ble.ACTION_DECLINE_INCOMING"
        const val ACTION_OPEN_INCOMING = "com.flying.plugin.ble.ACTION_OPEN_INCOMING"
        const val EXTRA_REQUEST_ID = "extra_request_id"
        const val EXTRA_NOTIFICATION_ID = "extra_notification_id"
        private val SERVICE_JAVA_UUID = UUID.fromString(BleProtocol.FLYING_SERVICE_UUID)
        private val WRITE_CHAR_JAVA_UUID = UUID.fromString(BleProtocol.FLYING_SIGNAL_CHAR_UUID)
        private val READ_CHAR_JAVA_UUID = UUID.fromString(BleProtocol.FLYING_RESPONSE_CHAR_UUID)
        private val REQUIRED_BLE_PERMISSIONS = arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE
        )

        @Volatile
        private var activeInstance: BlePlugin? = null

        fun handleExternalDecision(requestId: String, accepted: Boolean) {
            activeInstance?.resolveIncomingPrompt(requestId, accepted)
        }
    }

    init {
        activeInstance = this
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()
    private val sessionsMutex = Mutex()

    private var localPeripheral: LocalPeripheral? = null
    private var signalChar: LocalCharacteristic? = null
    private var responseChar: LocalCharacteristic? = null
    private var serverJobs: MutableList<Job> = mutableListOf()
    private var localDeviceId: String = ""

    // Native Android low-latency hardware-filtered BLE scanner
    private var nativeScanner: BluetoothLeScanner? = null
    @Volatile
    private var scanningActive: Boolean = false

    private val discoveredPeers = ConcurrentHashMap<String, PeerRecord>()
    private val activeSessions = mutableMapOf<String, ActiveCentralSession>()
    private val inboundAssembler = FrameAssembler()
    @Volatile
    private var responsePayload: ByteArray = ByteArray(0)

    // SoftAP Host & Join state
    private val hotspotLock = Any()
    private var hotspotReservation: WifiManager.LocalOnlyHotspotReservation? = null
    private var activeNetworkCallback: ConnectivityManager.NetworkCallback? = null

    // Native incoming transfer confirmation state (foreground AlertDialog + background System Overlay / Heads-up Notification)
    @Volatile
    private var isForeground: Boolean = true
    private val mainHandler = Handler(Looper.getMainLooper())
    private val promptLock = Any()
    private var pendingPrompt: PendingIncomingPrompt? = null
    private var activeDialog: AlertDialog? = null
    private var activeOverlayView: View? = null

    private val nativeScanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult?) {
            if (result != null) {
                handleNativeScanResult(result)
            }
        }

        override fun onBatchScanResults(results: MutableList<ScanResult>?) {
            results?.forEach { handleNativeScanResult(it) }
        }

        override fun onScanFailed(errorCode: Int) {
            Log.e(TAG, "Android native BLE scan failed with errorCode=$errorCode")
            scanningActive = false
        }
    }

    private fun hasAllBlePermissions(): Boolean {
        return REQUIRED_BLE_PERMISSIONS.all { perm ->
            ContextCompat.checkSelfPermission(activity, perm) == PackageManager.PERMISSION_GRANTED
        }
    }

    private fun hasHotspotHostPermission(): Boolean {
        val perm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            Manifest.permission.NEARBY_WIFI_DEVICES
        } else {
            Manifest.permission.ACCESS_FINE_LOCATION
        }
        return ContextCompat.checkSelfPermission(activity, perm) == PackageManager.PERMISSION_GRANTED
    }

    private fun hasNotificationPermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return true
        }
        return ContextCompat.checkSelfPermission(
            activity,
            Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
    }

    private fun hasOverlayPermission(): Boolean {
        return try {
            Settings.canDrawOverlays(activity.applicationContext)
        } catch (_: Exception) {
            false
        }
    }

    private fun isBluetoothAdapterEnabled(): Boolean {
        return try {
            val manager = activity.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
            manager?.adapter?.isEnabled == true
        } catch (e: Exception) {
            Log.w(TAG, "Failed to query Bluetooth enabled state: ${e.message}")
            false
        }
    }

    private fun buildPermissionStatus(): JSObject {
        val granted = hasAllBlePermissions()
        val btEnabled = isBluetoothAdapterEnabled()
        val notificationsGranted = hasNotificationPermission() &&
            NotificationManagerCompat.from(activity).areNotificationsEnabled()
        val overlayGranted = hasOverlayPermission()
        return JSObject().apply {
            put("granted", granted)
            put("bluetoothEnabled", btEnabled)
            put("notificationsGranted", notificationsGranted)
            put("overlayGranted", overlayGranted)
        }
    }

    @SuppressLint("MissingPermission")
    private fun startNativeScan() {
        val btManager = activity.applicationContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val scanner = btManager?.adapter?.bluetoothLeScanner
            ?: throw IllegalStateException("BluetoothLeScanner is unavailable")

        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(SERVICE_JAVA_UUID))
            .build()

        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .setCallbackType(ScanSettings.CALLBACK_TYPE_ALL_MATCHES)
            .setMatchMode(ScanSettings.MATCH_MODE_AGGRESSIVE)
            .setNumOfMatches(ScanSettings.MATCH_NUM_MAX_ADVERTISEMENT)
            .build()

        scanner.startScan(listOf(filter), settings, nativeScanCallback)
        nativeScanner = scanner
        scanningActive = true
        Log.i(TAG, "Started native Android BLE scan (SCAN_MODE_LOW_LATENCY + ServiceUUID filter)")
    }

    @SuppressLint("MissingPermission")
    private fun stopNativeScan() {
        val scanner = nativeScanner
        if (scanner != null && scanningActive) {
            try {
                if (isBluetoothAdapterEnabled()) {
                    scanner.stopScan(nativeScanCallback)
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to stop native BLE scan: ${e.message}")
            }
        }
        scanningActive = false
    }

    @Command
    fun checkBlePermissions(invoke: Invoke) {
        invoke.resolve(buildPermissionStatus())
    }

    @Command
    fun requestBlePermissions(invoke: Invoke) {
        val needBle = !hasAllBlePermissions()
        val needNearbyWifi = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasHotspotHostPermission()
        val needNotifications = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasNotificationPermission()
        if (!needBle && !needNearbyWifi && !needNotifications) {
            invoke.resolve(buildPermissionStatus())
            return
        }
        val aliases = mutableListOf<String>()
        if (needBle) {
            if (!isPermissionDeclared("ble")) {
                invoke.reject("BLE permissions are not declared in AndroidManifest.xml")
                return
            }
            aliases.add("ble")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (needNearbyWifi && isPermissionDeclared("wifi_nearby")) {
                aliases.add("wifi_nearby")
            }
            if (needNotifications && isPermissionDeclared("notifications")) {
                aliases.add("notifications")
            }
        }
        if (aliases.isEmpty()) {
            invoke.resolve(buildPermissionStatus())
            return
        }
        requestPermissionForAliases(aliases.toTypedArray(), invoke, "blePermissionsCallback")
    }

    @Command
    fun openNotificationSettings(invoke: Invoke) {
        ensureIncomingNotificationChannel()
        try {
            val intent = Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS).apply {
                putExtra(Settings.EXTRA_APP_PACKAGE, activity.packageName)
                putExtra(Settings.EXTRA_CHANNEL_ID, INCOMING_CHANNEL_ID)
            }
            activity.startActivity(intent)
            invoke.resolve(JSObject())
        } catch (_: Exception) {
            try {
                val fallback = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                    putExtra(Settings.EXTRA_APP_PACKAGE, activity.packageName)
                }
                activity.startActivity(fallback)
                invoke.resolve(JSObject())
            } catch (e: Exception) {
                invoke.reject("Failed to open notification settings: ${e.message}")
            }
        }
    }

    @Command
    fun openOverlaySettings(invoke: Invoke) {
        try {
            val intent = Intent(
                Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                Uri.parse("package:${activity.packageName}")
            )
            activity.startActivity(intent)
            invoke.resolve(JSObject())
        } catch (_: Exception) {
            try {
                activity.startActivity(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION))
                invoke.resolve(JSObject())
            } catch (e: Exception) {
                invoke.reject("Failed to open overlay settings: ${e.message}")
            }
        }
    }

    @PermissionCallback
    fun blePermissionsCallback(invoke: Invoke) {
        invoke.resolve(buildPermissionStatus())
    }

    @Command
    fun startHotspot(invoke: Invoke) {
        if (!hasHotspotHostPermission()) {
            val alias = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                "wifi_nearby"
            } else {
                "wifi_location"
            }
            if (!isPermissionDeclared(alias)) {
                invoke.reject("Hotspot permission ($alias) is not declared in AndroidManifest.xml")
                return
            }
            requestPermissionForAlias(alias, invoke, "hotspotPermissionCallback")
            return
        }
        startHotspotInternal(invoke)
    }

    @PermissionCallback
    fun hotspotPermissionCallback(invoke: Invoke) {
        if (!hasHotspotHostPermission()) {
            invoke.reject("Wi-Fi hotspot permission was not granted")
            return
        }
        startHotspotInternal(invoke)
    }

    @SuppressLint("MissingPermission")
    private fun startHotspotInternal(invoke: Invoke) {
        stopHotspotInternal()
        val wifiManager = activity.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        if (wifiManager == null) {
            invoke.reject("WifiManager is unavailable on this device")
            return
        }

        val settled = AtomicBoolean(false)
        try {
            wifiManager.startLocalOnlyHotspot(
                object : WifiManager.LocalOnlyHotspotCallback() {
                    @Suppress("DEPRECATION")
                    override fun onStarted(reservation: WifiManager.LocalOnlyHotspotReservation?) {
                        super.onStarted(reservation)
                        if (reservation == null) {
                            if (settled.compareAndSet(false, true)) {
                                invoke.reject("LocalOnlyHotspot started without a reservation")
                            }
                            return
                        }
                        synchronized(hotspotLock) {
                            hotspotReservation = reservation
                        }
                        val config = reservation.softApConfiguration
                        val rawSsid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            config.wifiSsid?.toString()
                        } else {
                            config.ssid
                        } ?: ""
                        val ssid = rawSsid.trim().removeSurrounding("\"")
                        val password = config.passphrase ?: ""
                        Log.i(TAG, "LocalOnlyHotspot started: ssid=$ssid")

                        if (settled.compareAndSet(false, true)) {
                            if (ssid.isEmpty() || password.isEmpty()) {
                                stopHotspotInternal()
                                invoke.reject("LocalOnlyHotspot returned empty SSID or passphrase")
                            } else {
                                val ret = JSObject().apply {
                                    put("ssid", ssid)
                                    put("password", password)
                                }
                                invoke.resolve(ret)
                            }
                        }
                    }

                    override fun onStopped() {
                        super.onStopped()
                        Log.i(TAG, "LocalOnlyHotspot stopped")
                        synchronized(hotspotLock) {
                            hotspotReservation = null
                        }
                    }

                    override fun onFailed(reason: Int) {
                        super.onFailed(reason)
                        val desc = when (reason) {
                            ERROR_NO_CHANNEL -> "no Wi-Fi channel available"
                            ERROR_GENERIC -> "generic failure"
                            ERROR_INCOMPATIBLE_MODE -> "incompatible Wi-Fi mode (turn off system hotspot if active)"
                            ERROR_TETHERING_DISALLOWED -> "tethering disallowed by policy"
                            else -> "error code $reason"
                        }
                        Log.e(TAG, "LocalOnlyHotspot failed: $desc")
                        if (settled.compareAndSet(false, true)) {
                            invoke.reject("Failed to start Android hotspot: $desc")
                        }
                    }
                },
                Handler(Looper.getMainLooper())
            )
        } catch (e: Throwable) {
            Log.e(TAG, "Exception starting LocalOnlyHotspot", e)
            if (settled.compareAndSet(false, true)) {
                invoke.reject("Failed to start Android hotspot: ${e.message}")
            }
        }
    }

    @Command
    fun joinHotspot(invoke: Invoke) {
        val args = invoke.parseArgs(JoinHotspotArgs::class.java)
        val timeoutMs = args.timeoutMs ?: 40_000L

        stopHotspotInternal()

        val connectivityManager =
            activity.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (connectivityManager == null) {
            invoke.reject("ConnectivityManager is unavailable")
            return
        }

        val specifier = WifiNetworkSpecifier.Builder()
            .setSsid(args.ssid)
            .setWpa2Passphrase(args.password)
            .build()

        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .setNetworkSpecifier(specifier)
            .build()

        val settled = AtomicBoolean(false)
        val timeoutJob = scope.launch {
            delay(timeoutMs)
            if (settled.compareAndSet(false, true)) {
                stopHotspotInternal()
                invoke.reject("Timed out joining hotspot ${args.ssid}")
            }
        }

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                super.onAvailable(network)
                val bound = connectivityManager.bindProcessToNetwork(network)
                Log.i(TAG, "Joined hotspot ${args.ssid}, bindProcessToNetwork=$bound")
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                super.onLinkPropertiesChanged(network, linkProperties)
                val gatewayIp = linkProperties.dhcpServerAddress?.hostAddress
                    ?: linkProperties.routes
                        .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
                        ?.gateway?.hostAddress
                    ?: linkProperties.routes
                        .firstOrNull { it.gateway is Inet4Address && !(it.gateway as Inet4Address).isAnyLocalAddress }
                        ?.gateway?.hostAddress

                if (!gatewayIp.isNullOrBlank() && settled.compareAndSet(false, true)) {
                    timeoutJob.cancel()
                    Log.i(TAG, "Hotspot ${args.ssid} gateway IP: $gatewayIp")
                    val ret = JSObject().apply {
                        put("gatewayIp", gatewayIp)
                    }
                    invoke.resolve(ret)
                }
            }

            override fun onUnavailable() {
                super.onUnavailable()
                if (settled.compareAndSet(false, true)) {
                    timeoutJob.cancel()
                    stopHotspotInternal()
                    invoke.reject("Failed or cancelled joining hotspot ${args.ssid}")
                }
            }

            override fun onLost(network: Network) {
                super.onLost(network)
                Log.i(TAG, "Lost hotspot network ${args.ssid}")
                connectivityManager.bindProcessToNetwork(null)
            }
        }

        synchronized(hotspotLock) {
            activeNetworkCallback = callback
        }

        try {
            Log.i(TAG, "Requesting WifiNetworkSpecifier for ssid=${args.ssid}")
            connectivityManager.requestNetwork(request, callback)
        } catch (e: Throwable) {
            if (settled.compareAndSet(false, true)) {
                timeoutJob.cancel()
                stopHotspotInternal()
                invoke.reject("Failed to request hotspot network: ${e.message}")
            }
        }
    }

    @Command
    fun stopHotspot(invoke: Invoke) {
        stopHotspotInternal()
        invoke.resolve(JSObject())
    }

    private fun stopHotspotInternal() {
        val reservationToClose: WifiManager.LocalOnlyHotspotReservation?
        val callbackToUnregister: ConnectivityManager.NetworkCallback?
        synchronized(hotspotLock) {
            reservationToClose = hotspotReservation
            hotspotReservation = null
            callbackToUnregister = activeNetworkCallback
            activeNetworkCallback = null
        }

        try {
            reservationToClose?.close()
        } catch (e: Exception) {
            Log.w(TAG, "Error closing LocalOnlyHotspotReservation: ${e.message}")
        }

        val connectivityManager =
            activity.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (connectivityManager != null) {
            try {
                connectivityManager.bindProcessToNetwork(null)
            } catch (e: Exception) {
                Log.w(TAG, "Error unbinding process from hotspot network: ${e.message}")
            }
            if (callbackToUnregister != null) {
                try {
                    connectivityManager.unregisterNetworkCallback(callbackToUnregister)
                } catch (e: Exception) {
                    Log.w(TAG, "Error unregistering hotspot NetworkCallback: ${e.message}")
                }
            }
        }
    }

    @Command
    fun start(invoke: Invoke) {
        val args = invoke.parseArgs(StartBleArgs::class.java)
        scope.launch {
            try {
                if (!hasAllBlePermissions()) {
                    invoke.reject("Missing Android BLE permissions (BLUETOOTH_SCAN / CONNECT / ADVERTISE)")
                    return@launch
                }

                ensureIncomingNotificationChannel()
                stopInternal()

                lifecycleMutex.withLock {
                    val adapters = Adapter.getAdapters()
                    val btAdapter = adapters.firstOrNull()
                        ?: throw IllegalStateException("No Bluetooth adapter available on this device")

                    localDeviceId = args.deviceId.lowercase()
                    val serviceUuid = BluetoothUUID(BleProtocol.FLYING_SERVICE_UUID)
                    val writeCharUuid = BluetoothUUID(BleProtocol.FLYING_SIGNAL_CHAR_UUID)
                    val readCharUuid = BluetoothUUID(BleProtocol.FLYING_RESPONSE_CHAR_UUID)

                    val lp = btAdapter.createLocalPeripheral(activity.applicationContext)
                    lp.addAdvertisedService(serviceUuid)
                    lp.setAdvertisedManufacturerData(
                        BleProtocol.FLYING_COMPANY_ID,
                        BleProtocol.encodeManufacturerData(args.deviceId, args.deviceKind)
                    )

                    val service = lp.addService(serviceUuid)
                    val writeChar = service.addCharacteristic(
                        writeCharUuid,
                        LocalCharacteristicCapability.WriteRequest
                    )
                    val readChar = service.addCharacteristic(
                        readCharUuid,
                        LocalCharacteristicCapability.Read
                    )

                    inboundAssembler.reset()
                    responsePayload = ByteArray(0)

                    readChar.setReadHandler { responsePayload }

                    writeChar.setWriteHandler { bytes ->
                        try {
                            val completed = inboundAssembler.push(bytes)
                            if (completed != null) {
                                // Clear any stale response from an earlier transfer before emitting
                                responsePayload = ByteArray(0)
                                Log.i(TAG, "Completed inbound BLE frame: ${completed.length} chars")
                                val evt = JSObject().apply {
                                    put("payload", completed)
                                }
                                trigger("signal-received", evt)
                            }
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed to reassemble inbound BLE write: ${e.message}")
                        }
                    }

                    val clientConnectJob = scope.launch {
                        lp.onClientConnected.collect {
                            responsePayload = ByteArray(0)
                        }
                    }
                    val clientDisconnectJob = scope.launch {
                        lp.onClientDisconnected.collect {
                            inboundAssembler.reset()
                            responsePayload = ByteArray(0)
                        }
                    }

                    lp.start()
                    startNativeScan()

                    localPeripheral = lp
                    signalChar = writeChar
                    responseChar = readChar
                    serverJobs = mutableListOf(clientConnectJob, clientDisconnectJob)
                }

                invoke.resolve(JSObject())
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to start BLE service", e)
                invoke.reject("Failed to start BLE service: ${e.javaClass.simpleName}: ${e.message}")
            }
        }
    }

    @Command
    fun stop(invoke: Invoke) {
        scope.launch {
            try {
                stopInternal()
                invoke.resolve(JSObject())
            } catch (e: Exception) {
                invoke.reject("Failed to stop BLE service: ${e.message}")
            }
        }
    }

    @Command
    fun getDiscoveredPeers(invoke: Invoke) {
        val arr = JSArray()
        for (record in discoveredPeers.values) {
            arr.put(record.toJsObject())
        }
        val ret = JSObject().apply {
            put("peers", arr)
        }
        invoke.resolve(ret)
    }

    @Command
    fun replySignal(invoke: Invoke) {
        val args = invoke.parseArgs(ReplySignalArgs::class.java)
        scope.launch {
            try {
                if (responseChar == null) {
                    throw IllegalStateException("BLE service is not running")
                }

                val framed = BleProtocol.encodeFrame(args.payload)
                if (framed.size > BleProtocol.MAX_GATT_READ_RESPONSE_LEN) {
                    throw IllegalArgumentException(
                        "Response frame too large for GATT Read: ${framed.size}B (max ${BleProtocol.MAX_GATT_READ_RESPONSE_LEN}B)"
                    )
                }
                Log.i(TAG, "replySignal ready on Read characteristic (${framed.size}B)")
                responsePayload = framed
                invoke.resolve(JSObject())
            } catch (e: Exception) {
                Log.e(TAG, "Failed to stage BLE reply", e)
                invoke.reject("Failed to reply over BLE: ${e.message}")
            }
        }
    }

    @Command
    fun disconnectPeer(invoke: Invoke) {
        val args = invoke.parseArgs(DisconnectPeerArgs::class.java)
        scope.launch {
            try {
                val key = normalizeAddress(args.bleAddress)
                val session = sessionsMutex.withLock { activeSessions.remove(key) }
                session?.close()
                invoke.resolve(JSObject())
            } catch (e: Exception) {
                invoke.reject("Failed to disconnect BLE peer: ${e.message}")
            }
        }
    }

    @Command
    fun sendSignal(invoke: Invoke) {
        val args = invoke.parseArgs(SendSignalArgs::class.java)
        scope.launch {
            val key = normalizeAddress(args.bleAddress)
            val timeoutMs = args.timeoutMs ?: DEFAULT_SIGNAL_TIMEOUT_MS
            val keepAlive = args.keepAlive ?: false
            val waitForResponse = args.waitForResponse ?: true

            var session: ActiveCentralSession? = null
            try {
                val existing = sessionsMutex.withLock { activeSessions.remove(key) }
                if (existing != null && existing.client.isConnected) {
                    session = existing
                } else {
                    existing?.close()
                    val record = discoveredPeers[key]
                        ?: throw IllegalArgumentException("BLE peer not found: ${args.bleAddress}")
                    session = openCentralSession(record.device)
                }

                val active = session!!
                val framed = BleProtocol.encodeFrame(args.payload)
                val chunks = BleProtocol.chunkBytes(framed, active.chunkSize)

                val tWrite = System.currentTimeMillis()
                for (chunk in chunks) {
                    active.client.writeRequest(SERVICE_JAVA_UUID, WRITE_CHAR_JAVA_UUID, chunk)
                }
                Log.i(
                    TAG,
                    "Wrote ${framed.size}B in ${chunks.size} chunk(s) (${active.chunkSize}B/chunk) in ${System.currentTimeMillis() - tWrite}ms"
                )

                val responseStr = if (!waitForResponse) {
                    ""
                } else {
                    withTimeout(timeoutMs) {
                        var completed: String? = null
                        while (completed == null) {
                            if (!active.client.isConnected) {
                                throw IllegalStateException("BLE peripheral disconnected while waiting for response")
                            }
                            val raw = active.client.read(SERVICE_JAVA_UUID, READ_CHAR_JAVA_UUID)
                            completed = BleProtocol.decodeCompleteFrame(raw)
                            if (completed == null) {
                                delay(RESPONSE_POLL_INTERVAL_MS)
                            }
                        }
                        completed
                    }
                }

                if (keepAlive) {
                    sessionsMutex.withLock { activeSessions[key] = active }
                } else {
                    active.close()
                }

                val ret = JSObject().apply {
                    put("payload", responseStr)
                }
                invoke.resolve(ret)
            } catch (e: Exception) {
                session?.close()
                Log.e(TAG, "BLE sendSignal failed for ${args.bleAddress}", e)
                invoke.reject("BLE sendSignal failed: ${e.message}")
            }
        }
    }

    @Command
    fun showIncomingPrompt(invoke: Invoke) {
        val args = invoke.parseArgs(ShowIncomingPromptArgs::class.java)
        val notificationId = (args.requestId.hashCode() and 0x7fffffff).coerceAtLeast(1000)
        val prompt = PendingIncomingPrompt(
            requestId = args.requestId,
            senderName = args.senderName,
            senderOs = args.senderOs,
            fileName = args.fileName,
            totalSize = args.totalSize,
            isFolder = args.isFolder,
            timeoutMs = args.timeoutMs.coerceAtLeast(5_000L),
            notificationId = notificationId
        )

        dismissPromptUi(null)

        if (isForeground && !activity.isFinishing && !activity.isDestroyed) {
            synchronized(promptLock) {
                pendingPrompt = prompt
            }
            showNativeAlertDialog(prompt)
            invoke.resolve(JSObject().apply { put("shown", true) })
            return
        }

        if (hasOverlayPermission()) {
            synchronized(promptLock) {
                pendingPrompt = prompt
            }
            showSystemOverlayPrompt(prompt)
            invoke.resolve(JSObject().apply { put("shown", true) })
            return
        }

        val posted = postIncomingHeadsUpNotification(prompt)
        if (posted) {
            synchronized(promptLock) {
                pendingPrompt = prompt
            }
        }
        invoke.resolve(JSObject().apply { put("shown", posted) })
    }

    @Command
    fun dismissIncomingPrompt(invoke: Invoke) {
        val args = invoke.parseArgs(DismissIncomingPromptArgs::class.java)
        dismissPromptUi(args.requestId.takeIf { it.isNotEmpty() })
        invoke.resolve(JSObject())
    }

    private fun ensureIncomingNotificationChannel() {
        val manager = activity.applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return
        if (manager.getNotificationChannel(INCOMING_CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            INCOMING_CHANNEL_ID,
            "Nearby Incoming Transfers",
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "Confirmation prompts for incoming Nearby file transfers"
            enableVibration(true)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }
        manager.createNotificationChannel(channel)
    }

    private fun formatByteSize(bytes: Long): String {
        if (bytes <= 0L) return ""
        val units = arrayOf("B", "KB", "MB", "GB", "TB")
        var value = bytes.toDouble()
        var idx = 0
        while (value >= 1024.0 && idx < units.lastIndex) {
            value /= 1024.0
            idx += 1
        }
        return if (idx == 0) "${value.toLong()} B" else String.format(java.util.Locale.US, "%.1f %s", value, units[idx])
    }

    private fun formatPromptMessage(prompt: PendingIncomingPrompt): String {
        val kindLabel = if (prompt.isFolder) "folder" else "file"
        val sizeStr = formatByteSize(prompt.totalSize)
        val osSuffix = if (prompt.senderOs.isNotBlank()) " (${prompt.senderOs})" else ""
        val sizeSuffix = if (sizeStr.isNotEmpty()) " ($sizeStr)" else ""
        return "${prompt.senderName}$osSuffix wants to send $kindLabel:\n\n${prompt.fileName}$sizeSuffix"
    }

    private fun dp(context: Context, value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            context.resources.displayMetrics
        ).toInt()

    private fun removeOverlayView(view: View?) {
        if (view == null) return
        mainHandler.post {
            try {
                val wm = activity.applicationContext.getSystemService(Context.WINDOW_SERVICE) as? WindowManager
                if (view.isAttachedToWindow) {
                    wm?.removeViewImmediate(view)
                } else {
                    wm?.removeView(view)
                }
            } catch (_: Exception) {
            }
        }
    }

    private fun showSystemOverlayPrompt(prompt: PendingIncomingPrompt) {
        val appContext = activity.applicationContext
        mainHandler.post {
            val current = synchronized(promptLock) { pendingPrompt }
            if (current == null || current.requestId != prompt.requestId) {
                return@post
            }
            if (!hasOverlayPermission()) {
                postIncomingHeadsUpNotification(prompt)
                return@post
            }

            val oldOverlay = synchronized(promptLock) {
                val prev = activeOverlayView
                activeOverlayView = null
                prev
            }
            if (oldOverlay != null) {
                try {
                    val wm = appContext.getSystemService(Context.WINDOW_SERVICE) as? WindowManager
                    if (oldOverlay.isAttachedToWindow) wm?.removeViewImmediate(oldOverlay)
                } catch (_: Exception) {
                }
            }

            val wm = appContext.getSystemService(Context.WINDOW_SERVICE) as? WindowManager
            if (wm == null) {
                postIncomingHeadsUpNotification(prompt)
                return@post
            }

            try {
                val container = FrameLayout(appContext).apply {
                    setPadding(dp(appContext, 16), dp(appContext, 8), dp(appContext, 16), dp(appContext, 8))
                }

                val cardBg = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = dp(appContext, 16).toFloat()
                    setColor(Color.WHITE)
                    setStroke(dp(appContext, 1), Color.parseColor("#D8E2F0"))
                }

                val card = LinearLayout(appContext).apply {
                    orientation = LinearLayout.VERTICAL
                    background = cardBg
                    elevation = dp(appContext, 12).toFloat()
                    setPadding(
                        dp(appContext, 18),
                        dp(appContext, 16),
                        dp(appContext, 18),
                        dp(appContext, 16)
                    )
                }

                val titleView = TextView(appContext).apply {
                    text = "Incoming Nearby Transfer"
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(Color.parseColor("#111827"))
                }
                card.addView(titleView)

                val osSuffix = if (prompt.senderOs.isNotBlank()) " (${prompt.senderOs})" else ""
                val senderView = TextView(appContext).apply {
                    text = "From ${prompt.senderName}$osSuffix"
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                    setTextColor(Color.parseColor("#4B5563"))
                    val lp = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    )
                    lp.topMargin = dp(appContext, 4)
                    layoutParams = lp
                }
                card.addView(senderView)

                val fileBoxBg = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = dp(appContext, 10).toFloat()
                    setColor(Color.parseColor("#F3F6FA"))
                }
                val fileBox = LinearLayout(appContext).apply {
                    orientation = LinearLayout.VERTICAL
                    background = fileBoxBg
                    setPadding(dp(appContext, 12), dp(appContext, 10), dp(appContext, 12), dp(appContext, 10))
                    val lp = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    )
                    lp.topMargin = dp(appContext, 10)
                    layoutParams = lp
                }

                val fileNameView = TextView(appContext).apply {
                    text = prompt.fileName
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(Color.parseColor("#111827"))
                    isSingleLine = true
                    ellipsize = TextUtils.TruncateAt.MIDDLE
                }
                fileBox.addView(fileNameView)

                val kindLabel = if (prompt.isFolder) "Folder" else "File"
                val sizeStr = formatByteSize(prompt.totalSize)
                val metaView = TextView(appContext).apply {
                    text = if (sizeStr.isNotEmpty()) "$kindLabel · $sizeStr" else kindLabel
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    setTextColor(Color.parseColor("#6B7280"))
                    val lp = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    )
                    lp.topMargin = dp(appContext, 2)
                    layoutParams = lp
                }
                fileBox.addView(metaView)
                card.addView(fileBox)

                val buttonRow = LinearLayout(appContext).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.END
                    val lp = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    )
                    lp.topMargin = dp(appContext, 14)
                    layoutParams = lp
                }

                val declineBg = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = dp(appContext, 10).toFloat()
                    setColor(Color.parseColor("#F3F4F6"))
                }
                val declineBtn = Button(appContext).apply {
                    text = "Decline"
                    isAllCaps = false
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    setTextColor(Color.parseColor("#374151"))
                    background = declineBg
                    minHeight = dp(appContext, 40)
                    minimumHeight = dp(appContext, 40)
                    setPadding(dp(appContext, 18), 0, dp(appContext, 18), 0)
                    val lp = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    )
                    lp.marginEnd = dp(appContext, 10)
                    layoutParams = lp
                    setOnClickListener {
                        resolveIncomingPrompt(prompt.requestId, false)
                    }
                }
                buttonRow.addView(declineBtn)

                val acceptBg = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = dp(appContext, 10).toFloat()
                    setColor(Color.parseColor("#1976D2"))
                }
                val acceptBtn = Button(appContext).apply {
                    text = "Accept"
                    isAllCaps = false
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    setTextColor(Color.WHITE)
                    background = acceptBg
                    minHeight = dp(appContext, 40)
                    minimumHeight = dp(appContext, 40)
                    setPadding(dp(appContext, 20), 0, dp(appContext, 20), 0)
                    setOnClickListener {
                        resolveIncomingPrompt(prompt.requestId, true)
                        try {
                            val launchIntent = Intent(appContext, activity::class.java).apply {
                                flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                                    Intent.FLAG_ACTIVITY_SINGLE_TOP or
                                    Intent.FLAG_ACTIVITY_CLEAR_TOP
                            }
                            appContext.startActivity(launchIntent)
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed to bring activity to front after overlay accept: ${e.message}")
                        }
                    }
                }
                buttonRow.addView(acceptBtn)
                card.addView(buttonRow)

                container.addView(
                    card,
                    FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        FrameLayout.LayoutParams.WRAP_CONTENT
                    )
                )

                val params = WindowManager.LayoutParams(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT,
                    WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                    WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                        WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                    PixelFormat.TRANSLUCENT
                ).apply {
                    gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
                    y = dp(appContext, 44)
                }

                wm.addView(container, params)
                synchronized(promptLock) {
                    activeOverlayView = container
                }
                Log.i(TAG, "Displayed Android system overlay prompt for req=${prompt.requestId}")
            } catch (e: Throwable) {
                Log.e(TAG, "Failed to show Android system overlay; falling back to notification", e)
                postIncomingHeadsUpNotification(prompt)
            }
        }
    }

    private fun showNativeAlertDialog(prompt: PendingIncomingPrompt) {
        activity.runOnUiThread {
            if (activity.isFinishing || activity.isDestroyed) {
                postIncomingHeadsUpNotification(prompt)
                return@runOnUiThread
            }
            val current = synchronized(promptLock) { pendingPrompt }
            if (current == null || current.requestId != prompt.requestId) {
                return@runOnUiThread
            }
            try {
                NotificationManagerCompat.from(activity).cancel(prompt.notificationId)
            } catch (_: Exception) {
            }
            synchronized(promptLock) {
                try {
                    activeDialog?.dismiss()
                } catch (_: Exception) {
                }
                activeDialog = null
            }

            val dialog = AlertDialog.Builder(activity)
                .setTitle("Incoming Nearby Transfer")
                .setMessage(formatPromptMessage(prompt))
                .setPositiveButton("Accept") { _, _ ->
                    resolveIncomingPrompt(prompt.requestId, true)
                }
                .setNegativeButton("Decline") { _, _ ->
                    resolveIncomingPrompt(prompt.requestId, false)
                }
                .setOnCancelListener {
                    resolveIncomingPrompt(prompt.requestId, false)
                }
                .create()

            synchronized(promptLock) {
                activeDialog = dialog
            }
            dialog.show()
        }
    }

    @SuppressLint("MissingPermission")
    private fun postIncomingHeadsUpNotification(prompt: PendingIncomingPrompt): Boolean {
        if (!hasNotificationPermission()) {
            Log.w(TAG, "Cannot post incoming transfer notification: POST_NOTIFICATIONS not granted")
            return false
        }
        val nmCompat = NotificationManagerCompat.from(activity)
        if (!nmCompat.areNotificationsEnabled()) {
            Log.w(TAG, "Cannot post incoming transfer notification: notifications disabled by user")
            return false
        }

        return try {
            ensureIncomingNotificationChannel()

            val openIntent = Intent(activity, activity::class.java).apply {
                action = ACTION_OPEN_INCOMING
                putExtra(EXTRA_REQUEST_ID, prompt.requestId)
                putExtra(EXTRA_NOTIFICATION_ID, prompt.notificationId)
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_NEW_TASK
            }
            val openPendingIntent = PendingIntent.getActivity(
                activity,
                prompt.notificationId,
                openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            // Accept brings MainActivity to the foreground so Android SoftAP / WifiNetworkSpecifier
            // can run without background activity restrictions, and immediately accepts the transfer.
            val acceptIntent = Intent(activity, activity::class.java).apply {
                action = ACTION_ACCEPT_INCOMING
                putExtra(EXTRA_REQUEST_ID, prompt.requestId)
                putExtra(EXTRA_NOTIFICATION_ID, prompt.notificationId)
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_NEW_TASK
            }
            val acceptPendingIntent = PendingIntent.getActivity(
                activity,
                prompt.notificationId + 1,
                acceptIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            // Decline runs in the background via BroadcastReceiver without interrupting the user's current app.
            val declineIntent = Intent(activity, IncomingTransferActionReceiver::class.java).apply {
                action = ACTION_DECLINE_INCOMING
                putExtra(EXTRA_REQUEST_ID, prompt.requestId)
                putExtra(EXTRA_NOTIFICATION_ID, prompt.notificationId)
            }
            val declinePendingIntent = PendingIntent.getBroadcast(
                activity,
                prompt.notificationId + 2,
                declineIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )

            val kindLabel = if (prompt.isFolder) "Folder" else "File"
            val sizeStr = formatByteSize(prompt.totalSize)
            val shortText = if (sizeStr.isNotEmpty()) {
                "$kindLabel: ${prompt.fileName} ($sizeStr)"
            } else {
                "$kindLabel: ${prompt.fileName}"
            }

            val smallIcon = if (activity.applicationInfo.icon != 0) {
                activity.applicationInfo.icon
            } else {
                android.R.drawable.stat_sys_download
            }

            val notification = NotificationCompat.Builder(activity, INCOMING_CHANNEL_ID)
                .setSmallIcon(smallIcon)
                .setContentTitle("Incoming Transfer from ${prompt.senderName}")
                .setContentText(shortText)
                .setStyle(NotificationCompat.BigTextStyle().bigText(formatPromptMessage(prompt)))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_MESSAGE)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setAutoCancel(false)
                .setTimeoutAfter(prompt.timeoutMs)
                .setContentIntent(openPendingIntent)
                .setDeleteIntent(declinePendingIntent)
                .addAction(0, "Decline", declinePendingIntent)
                .addAction(0, "Accept", acceptPendingIntent)
                .build()

            nmCompat.notify(prompt.notificationId, notification)
            Log.i(TAG, "Posted heads-up incoming transfer notification id=${prompt.notificationId} req=${prompt.requestId}")
            true
        } catch (e: Throwable) {
            Log.e(TAG, "Failed to post incoming transfer notification", e)
            false
        }
    }

    private fun dismissPromptUi(requestId: String?) {
        val toClear: PendingIncomingPrompt?
        val dialogToDismiss: AlertDialog?
        val overlayToRemove: View?
        synchronized(promptLock) {
            if (requestId != null && pendingPrompt?.requestId != requestId) {
                return
            }
            toClear = pendingPrompt
            pendingPrompt = null
            dialogToDismiss = activeDialog
            activeDialog = null
            overlayToRemove = activeOverlayView
            activeOverlayView = null
        }

        if (toClear != null) {
            try {
                NotificationManagerCompat.from(activity).cancel(toClear.notificationId)
            } catch (_: Exception) {
            }
        }
        removeOverlayView(overlayToRemove)
        if (dialogToDismiss != null) {
            activity.runOnUiThread {
                try {
                    if (dialogToDismiss.isShowing) {
                        dialogToDismiss.dismiss()
                    }
                } catch (_: Exception) {
                }
            }
        }
    }

    internal fun resolveIncomingPrompt(requestId: String, accepted: Boolean) {
        val matched: PendingIncomingPrompt?
        val dialogToDismiss: AlertDialog?
        val overlayToRemove: View?
        synchronized(promptLock) {
            if (pendingPrompt?.requestId != requestId) {
                return
            }
            matched = pendingPrompt
            pendingPrompt = null
            dialogToDismiss = activeDialog
            activeDialog = null
            overlayToRemove = activeOverlayView
            activeOverlayView = null
        }

        if (matched != null) {
            try {
                NotificationManagerCompat.from(activity).cancel(matched.notificationId)
            } catch (_: Exception) {
            }
        }
        removeOverlayView(overlayToRemove)
        if (dialogToDismiss != null) {
            activity.runOnUiThread {
                try {
                    if (dialogToDismiss.isShowing) {
                        dialogToDismiss.dismiss()
                    }
                } catch (_: Exception) {
                }
            }
        }

        val evt = JSObject().apply {
            put("requestId", requestId)
            put("accepted", accepted)
        }
        trigger("incoming-transfer-decision", evt)
    }

    override fun onResume(activity: AppCompatActivity) {
        super.onResume(activity)
        isForeground = true
        val overlayToRemove: View?
        val pending: PendingIncomingPrompt?
        synchronized(promptLock) {
            overlayToRemove = activeOverlayView
            activeOverlayView = null
            pending = if (activeDialog?.isShowing == true) null else pendingPrompt
        }
        removeOverlayView(overlayToRemove)
        if (pending != null) {
            showNativeAlertDialog(pending)
        }
    }

    override fun onPause(activity: AppCompatActivity) {
        super.onPause(activity)
        isForeground = false
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val action = intent.action ?: return
        val requestId = intent.getStringExtra(EXTRA_REQUEST_ID).orEmpty()
        val notificationId = intent.getIntExtra(EXTRA_NOTIFICATION_ID, -1)
        if (notificationId >= 0) {
            try {
                NotificationManagerCompat.from(activity).cancel(notificationId)
            } catch (_: Exception) {
            }
        }
        when (action) {
            ACTION_ACCEPT_INCOMING -> {
                if (requestId.isNotEmpty()) {
                    Log.i(TAG, "Incoming transfer accepted from notification action: requestId=$requestId")
                    resolveIncomingPrompt(requestId, true)
                }
            }
            ACTION_OPEN_INCOMING -> {
                val pending = synchronized(promptLock) { pendingPrompt }
                if (pending != null && (requestId.isEmpty() || pending.requestId == requestId)) {
                    showNativeAlertDialog(pending)
                }
            }
        }
    }

    override fun onDestroy(activity: AppCompatActivity) {
        super.onDestroy(activity)
        if (activeInstance === this) {
            activeInstance = null
        }
        dismissPromptUi(null)
        stopHotspotInternal()
        scope.launch {
            stopInternal()
        }
        scope.cancel()
    }

    private suspend fun openCentralSession(device: BluetoothDevice): ActiveCentralSession {
        val t0 = System.currentTimeMillis()
        val wasScanning = scanningActive
        if (wasScanning) {
            stopNativeScan()
        }

        val client = AndroidGattClient(activity.applicationContext, device)
        try {
            client.connect()
        } catch (e: Exception) {
            client.close()
            throw e
        } finally {
            if (wasScanning && hasAllBlePermissions() && isBluetoothAdapterEnabled()) {
                try {
                    startNativeScan()
                } catch (e: Exception) {
                    Log.w(TAG, "Failed to resume native scan after connect: ${e.message}")
                }
            }
        }

        val chunkSize = (client.mtu - 3).coerceIn(20, BleProtocol.DEFAULT_NOTIFY_CHUNK_SIZE)
        Log.i(
            TAG,
            "Connected to remote peripheral in ${System.currentTimeMillis() - t0}ms (mtu=${client.mtu}, chunkSize=$chunkSize)"
        )
        return ActiveCentralSession(client, chunkSize)
    }

    private suspend fun stopInternal() {
        val sessions = sessionsMutex.withLock {
            val copy = activeSessions.values.toList()
            activeSessions.clear()
            copy
        }
        for (session in sessions) {
            session.close()
        }

        lifecycleMutex.withLock {
            for (job in serverJobs) {
                job.cancel()
            }
            serverJobs.clear()

            stopNativeScan()
            nativeScanner = null

            try {
                localPeripheral?.let {
                    if (it.isStarted) {
                        it.stop()
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to stop local peripheral: ${e.message}")
            }

            signalChar = null
            responseChar = null
            localPeripheral = null
            discoveredPeers.clear()
            inboundAssembler.reset()
            responsePayload = ByteArray(0)
        }
    }

    @SuppressLint("MissingPermission")
    private fun handleNativeScanResult(result: ScanResult) {
        try {
            val scanRecord = result.scanRecord ?: return
            val hasService = scanRecord.serviceUuids?.any {
                it.uuid == SERVICE_JAVA_UUID
            } == true

            // Strictly require our fixed 128-bit Flying Service UUID
            if (!hasService) return

            val device = result.device ?: return
            val bleAddress = device.address ?: return
            if (bleAddress.isBlank()) return

            val mfrBytes = scanRecord.getManufacturerSpecificData(BleProtocol.FLYING_COMPANY_ID)
            val mfrDecoded = mfrBytes?.let { BleProtocol.decodeManufacturerData(it) }

            val (deviceId, deviceKind) = mfrDecoded
                ?: Pair(BleProtocol.fallbackDeviceIdFromAddress(bleAddress), "unknown")

            if (localDeviceId.isNotEmpty() && deviceId.equals(localDeviceId, ignoreCase = true)) {
                return
            }

            // Prefer ScanRecord.deviceName (from live ADV / Scan Response) over cached BluetoothDevice.name
            val recordName = scanRecord.deviceName?.trim().orEmpty()
            val cachedName = try {
                device.name?.trim().orEmpty()
            } catch (_: Exception) {
                ""
            }
            val key = normalizeAddress(bleAddress)
            val existingName = discoveredPeers[key]?.name?.takeUnless { it.startsWith("Flying-") }.orEmpty()
            val name = recordName
                .ifEmpty { cachedName }
                .ifEmpty { existingName }
                .ifEmpty { "Flying-${deviceId.take(4)}" }

            val record = PeerRecord(
                deviceId = deviceId,
                name = name,
                deviceKind = deviceKind,
                bleAddress = bleAddress,
                rssi = result.rssi,
                device = device
            )
            discoveredPeers[key] = record
            trigger("peer-discovered", record.toJsObject())
        } catch (e: Exception) {
            Log.w(TAG, "Error handling native BLE scan result: ${e.message}")
        }
    }

    private fun normalizeAddress(address: String): String = address.trim().lowercase()
}
