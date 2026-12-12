package com.flying.plugin.ble

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSpecifier
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import java.net.Inet4Address
import java.util.concurrent.atomic.AtomicBoolean
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.PermissionCallback
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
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
import org.simpleble.android.Peripheral
import java.util.concurrent.ConcurrentHashMap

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

private data class PeerRecord(
    val deviceId: String,
    val name: String,
    val deviceKind: String,
    val bleAddress: String,
    val rssi: Int,
    val peripheral: Peripheral
) {
    fun toJsObject(): JSObject = JSObject().apply {
        put("deviceId", deviceId)
        put("name", name)
        put("deviceKind", deviceKind)
        put("bleAddress", bleAddress)
        put("rssi", rssi)
    }
}

private class ActiveCentralSession(
    val peripheral: Peripheral,
    val chunkSize: Int
) {
    suspend fun close() {
        try {
            if (peripheral.isConnected) {
                peripheral.disconnect()
            }
        } catch (e: Exception) {
            Log.w("BlePlugin", "Error disconnecting BLE peripheral: ${e.message}")
        }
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
        )
    ]
)
class BlePlugin(private val activity: Activity) : Plugin(activity) {
    companion object {
        private const val TAG = "BlePlugin"
        private const val DEFAULT_SIGNAL_TIMEOUT_MS = 65_000L
        private const val RESPONSE_POLL_INTERVAL_MS = 200L
        private val REQUIRED_BLE_PERMISSIONS = arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE
        )
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()
    private val sessionsMutex = Mutex()

    private var adapter: Adapter? = null
    private var localPeripheral: LocalPeripheral? = null
    private var signalChar: LocalCharacteristic? = null
    private var responseChar: LocalCharacteristic? = null
    private var scanJobs: MutableList<Job> = mutableListOf()
    private var localDeviceId: String = ""

    private val discoveredPeers = ConcurrentHashMap<String, PeerRecord>()
    private val activeSessions = mutableMapOf<String, ActiveCentralSession>()
    private val inboundAssembler = FrameAssembler()
    @Volatile
    private var responsePayload: ByteArray = ByteArray(0)

    // SoftAP Host & Join state
    private val hotspotLock = Any()
    private var hotspotReservation: WifiManager.LocalOnlyHotspotReservation? = null
    private var activeNetworkCallback: ConnectivityManager.NetworkCallback? = null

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
        return JSObject().apply {
            put("granted", granted)
            put("bluetoothEnabled", btEnabled)
        }
    }

    @Command
    fun checkBlePermissions(invoke: Invoke) {
        invoke.resolve(buildPermissionStatus())
    }

    @Command
    fun requestBlePermissions(invoke: Invoke) {
        val needNearbyWifi = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasHotspotHostPermission()
        if (hasAllBlePermissions() && !needNearbyWifi) {
            invoke.resolve(buildPermissionStatus())
            return
        }
        if (!isPermissionDeclared("ble")) {
            invoke.reject("BLE permissions are not declared in AndroidManifest.xml")
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && isPermissionDeclared("wifi_nearby")) {
            requestPermissionForAliases(arrayOf("ble", "wifi_nearby"), invoke, "blePermissionsCallback")
        } else {
            requestPermissionForAlias("ble", invoke, "blePermissionsCallback")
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

                    val foundJob = scope.launch {
                        btAdapter.onScanFound.collect { p -> handleScannedPeripheral(p) }
                    }
                    val updatedJob = scope.launch {
                        btAdapter.onScanUpdated.collect { p -> handleScannedPeripheral(p) }
                    }

                    btAdapter.scanStart()

                    adapter = btAdapter
                    localPeripheral = lp
                    signalChar = writeChar
                    responseChar = readChar
                    scanJobs = mutableListOf(clientConnectJob, clientDisconnectJob, foundJob, updatedJob)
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
                if (existing != null && existing.peripheral.isConnected) {
                    session = existing
                } else {
                    existing?.close()
                    val record = discoveredPeers[key]
                        ?: throw IllegalArgumentException("BLE peer not found: ${args.bleAddress}")
                    session = openCentralSession(record.peripheral)
                }

                val active = session!!
                val serviceUuid = BluetoothUUID(BleProtocol.FLYING_SERVICE_UUID)
                val writeCharUuid = BluetoothUUID(BleProtocol.FLYING_SIGNAL_CHAR_UUID)
                val readCharUuid = BluetoothUUID(BleProtocol.FLYING_RESPONSE_CHAR_UUID)
                val framed = BleProtocol.encodeFrame(args.payload)
                val chunks = BleProtocol.chunkBytes(framed, active.chunkSize)

                val tWrite = System.currentTimeMillis()
                for (chunk in chunks) {
                    active.peripheral.writeRequest(serviceUuid, writeCharUuid, chunk)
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
                            if (!active.peripheral.isConnected) {
                                throw IllegalStateException("BLE peripheral disconnected while waiting for response")
                            }
                            val raw = active.peripheral.read(serviceUuid, readCharUuid)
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

    override fun onDestroy(activity: AppCompatActivity) {
        super.onDestroy(activity)
        stopHotspotInternal()
        scope.launch {
            stopInternal()
        }
        scope.cancel()
    }

    private suspend fun openCentralSession(peripheral: Peripheral): ActiveCentralSession {
        val t0 = System.currentTimeMillis()
        val pausedScan = try {
            val bt = adapter
            if (bt != null && bt.scanIsActive) {
                bt.scanStop()
                true
            } else {
                false
            }
        } catch (_: Exception) {
            false
        }

        try {
            peripheral.connect()
        } finally {
            if (pausedScan) {
                try {
                    adapter?.scanStart()
                } catch (_: Exception) {
                }
            }
        }

        val mtu = try {
            peripheral.mtu
        } catch (_: Exception) {
            23
        }
        val chunkSize = (mtu - 3).coerceIn(20, BleProtocol.DEFAULT_NOTIFY_CHUNK_SIZE)
        Log.i(
            TAG,
            "Connected to remote peripheral in ${System.currentTimeMillis() - t0}ms (mtu=$mtu, chunkSize=$chunkSize)"
        )
        return ActiveCentralSession(peripheral, chunkSize)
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
            for (job in scanJobs) {
                job.cancel()
            }
            scanJobs.clear()

            try {
                adapter?.let {
                    if (it.scanIsActive) {
                        it.scanStop()
                    }
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to stop BLE scan: ${e.message}")
            }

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
            adapter = null
            discoveredPeers.clear()
            inboundAssembler.reset()
            responsePayload = ByteArray(0)
        }
    }

    private fun handleScannedPeripheral(peripheral: Peripheral) {
        try {
            val services = try {
                peripheral.services()
            } catch (_: Exception) {
                emptyList()
            }
            val hasService = services.any {
                it.uuid.value.equals(BleProtocol.FLYING_SERVICE_UUID, ignoreCase = true)
            }

            val mfrMap = try {
                peripheral.manufacturerData()
            } catch (_: Exception) {
                emptyMap()
            }
            val mfrDecoded = mfrMap[BleProtocol.FLYING_COMPANY_ID]?.let {
                BleProtocol.decodeManufacturerData(it)
            }

            if (!hasService && mfrDecoded == null) {
                return
            }

            val bleAddress = peripheral.address.value
            if (bleAddress.isBlank()) return

            val (deviceId, deviceKind) = mfrDecoded
                ?: Pair(BleProtocol.fallbackDeviceIdFromAddress(bleAddress), "unknown")

            if (localDeviceId.isNotEmpty() && deviceId.equals(localDeviceId, ignoreCase = true)) {
                return
            }

            val rawName = try {
                peripheral.identifier.trim()
            } catch (_: Exception) {
                ""
            }
            val name = rawName.ifEmpty { "Flying-${deviceId.take(4)}" }
            val rssi = try {
                peripheral.rssi
            } catch (_: Exception) {
                -100
            }

            val key = normalizeAddress(bleAddress)
            val record = PeerRecord(
                deviceId = deviceId,
                name = name,
                deviceKind = deviceKind,
                bleAddress = bleAddress,
                rssi = rssi,
                peripheral = peripheral
            )
            discoveredPeers[key] = record
            trigger("peer-discovered", record.toJsObject())
        } catch (e: Exception) {
            Log.w(TAG, "Error handling scanned peripheral: ${e.message}")
        }
    }

    private fun normalizeAddress(address: String): String = address.trim().lowercase()
}
