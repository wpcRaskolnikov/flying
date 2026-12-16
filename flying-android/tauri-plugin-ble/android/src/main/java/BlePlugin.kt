package com.plugin.ble

import android.Manifest
import android.app.Activity
import android.bluetooth.BluetoothAdapter
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter

import android.os.SystemClock
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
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
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.simpleble.android.Adapter
import org.simpleble.android.BluetoothUUID
import org.simpleble.android.LocalCharacteristic
import org.simpleble.android.LocalCharacteristicCapability
import org.simpleble.android.LocalPeripheral
import org.simpleble.android.Peripheral
import org.simpleble.android.SimpleDroidBle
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

@TauriPlugin(
    permissions = [
        Permission(
            strings = [
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE
            ],
            alias = "ble"
        )
    ]
)
class BlePlugin(private val activity: Activity) : Plugin(activity) {
    companion object {
        private const val TAG = "BlePlugin"
        private const val DEFAULT_SIGNAL_TIMEOUT_MS = 65_000L
        private const val RESPONSE_POLL_INTERVAL_MS = 200L

        private val serviceUuid = BluetoothUUID(BleProtocol.FLYING_SERVICE_UUID)
        private val writeCharUuid = BluetoothUUID(BleProtocol.FLYING_SIGNAL_CHAR_UUID)
        private val readCharUuid = BluetoothUUID(BleProtocol.FLYING_RESPONSE_CHAR_UUID)
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleMutex = Mutex()
    private val sendingPeers = ConcurrentHashMap.newKeySet<String>()

    @Volatile private var localPeripheral: LocalPeripheral? = null
    private var signalChar: LocalCharacteristic? = null
    private var responseChar: LocalCharacteristic? = null
    private var serverJobs: MutableList<Job> = mutableListOf()
    private var localDeviceId: String = ""

    @Volatile private var visible = false
    private var adapter: Adapter? = null
    private val scanJobs = mutableListOf<Job>()
    private var pendingConnections = 0
    private val scanPolicy = BleScanPolicy()
    private var delayedScan: Job? = null
    private var healthCheck: Job? = null
    private var adapterInvalidated = false
    private val connectedClients = mutableSetOf<String>()

    private val discoveredPeers = ConcurrentHashMap<String, PeerRecord>()
    private val activeSessions = mutableMapOf<String, Peripheral>()
    private val inboundAssembler = FrameAssembler()
    @Volatile
    private var responsePayload: ByteArray = ByteArray(0)

    private val adapterReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_ON -> scheduleHealthCheck()
                BluetoothAdapter.ACTION_STATE_CHANGED -> {
                    val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
                    if (state != BluetoothAdapter.STATE_TURNING_ON) scheduleHealthCheck(invalidated = true)
                }
            }
        }
    }

    init {
        // Bluetooth broadcasts can originate from a privileged process outside the system UID.
        ContextCompat.registerReceiver(
            activity.applicationContext, adapterReceiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED).apply { addAction(Intent.ACTION_SCREEN_ON) },
            ContextCompat.RECEIVER_EXPORTED
        )
        // An observer also receives ON_START when Tauri loads the plugin after the Activity is visible.
        activity.runOnUiThread {
            (activity as AppCompatActivity).lifecycle.addObserver(LifecycleEventObserver { _, event ->
                when (event) {
                    Lifecycle.Event.ON_START -> visible = true
                    Lifecycle.Event.ON_STOP -> visible = false
                    else -> return@LifecycleEventObserver
                }
                if (visible) scheduleHealthCheck()
                scope.launch {
                    lifecycleMutex.withLock {
                        if (!visible) scanPolicy.resetFailures()
                        updateScanLocked()
                    }
                }
            })
        }
    }

    // A Bluetooth service restart invalidates GATT handles even if SimpleBLE still reports started.
    // Coalesce power transitions and give advertising time to resume after a client disconnects.
    private fun scheduleHealthCheck(invalidated: Boolean = false) {
        scope.launch {
            lifecycleMutex.withLock {
                if (invalidated) {
                    adapterInvalidated = true
                    stopScanLocked()
                }
                healthCheck?.cancel()
                healthCheck = scope.launch {
                    delay(750)
                    lifecycleMutex.withLock {
                        healthCheck = null
                        if (peripheralHealthyLocked()) {
                            updateScanLocked()
                        } else if (localPeripheral != null || (hasAllBlePermissions() && isBluetoothAdapterEnabled())) {
                            // Rust owns the saved configuration, user opt-out and transfer lock.
                            trigger("recovery-needed", JSObject())
                        }
                    }
                }
            }
        }
    }

    private fun peripheralHealthyLocked(): Boolean {
        val peripheral = localPeripheral ?: return false
        if (adapterInvalidated || !hasAllBlePermissions() || !isBluetoothAdapterEnabled()) return false
        return try {
            peripheral.isStarted && (connectedClients.isNotEmpty() || peripheral.isAdvertising)
        } catch (e: Exception) {
            Log.w(TAG, "BLE peripheral health check failed", e)
            false
        }
    }

    @Command
    fun peripheralHealthy(invoke: Invoke) {
        scope.launch {
            invoke.resolveObject(lifecycleMutex.withLock { peripheralHealthyLocked() })
        }
    }

    private fun hasAllBlePermissions(): Boolean =
        SimpleDroidBle.hasPermissions(activity) && SimpleDroidBle.hasPeripheralPermissions(activity)

    private fun isBluetoothAdapterEnabled(): Boolean {
        return try {
            Adapter.isBluetoothEnabled()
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

    private fun scheduleScanLocked(waitMs: Long) {
        delayedScan = scope.launch {
            delay(waitMs)
            lifecycleMutex.withLock {
                delayedScan = null
                updateScanLocked()
            }
        }
    }

    // Only central discovery follows Activity visibility. Advertising and GATT stay available.
    private fun updateScanLocked() {
        val scanner = adapter
        if (!visible || adapterInvalidated || scanner == null || pendingConnections > 0) {
            stopScanLocked()
            return
        }
        if (scanJobs.isNotEmpty() || delayedScan != null || !hasAllBlePermissions() || !isBluetoothAdapterEnabled()) return

        val waitMs = scanPolicy.reserve(SystemClock.elapsedRealtime()) ?: return
        if (waitMs > 0) {
            scheduleScanLocked(waitMs)
            return
        }
        try {
            // Neither SharedFlow replays results. Subscribe before starting the scanner.
            for (events in listOf(scanner.onScanFound, scanner.onScanUpdated)) {
                scanJobs += scope.launch(start = CoroutineStart.UNDISPATCHED) {
                    events.collect { peripheral ->
                        lifecycleMutex.withLock {
                            if (isActive && visible) handleScanResult(peripheral)
                        }
                    }
                }
            }
            scanner.scanStart()
            Log.i(TAG, "Started SimpleDroidBLE scan")
        } catch (e: Exception) {
            stopScanLocked()
            Log.w(TAG, "Failed to start SimpleDroidBLE scan", e)
            scanPolicy.failed(SystemClock.elapsedRealtime(), retryable = e !is SecurityException)
            updateScanLocked()
        }
    }

    private fun stopScanLocked() {
        delayedScan?.cancel()
        delayedScan = null
        if (scanJobs.isEmpty()) return
        scanJobs.forEach { it.cancel() }
        scanJobs.clear()
        try {
            adapter?.scanStop()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to stop SimpleDroidBLE scan", e)
        }
    }

    @Command
    fun checkBlePermissions(invoke: Invoke) {
        invoke.resolve(buildPermissionStatus())
    }

    @Command
    fun requestBlePermissions(invoke: Invoke) {
        if (hasAllBlePermissions()) {
            invoke.resolve(buildPermissionStatus())
            return
        }
        if (!isPermissionDeclared("ble")) {
            invoke.reject("BLE permissions are not declared in AndroidManifest.xml")
            return
        }
        requestPermissionForAlias("ble", invoke, "blePermissionsCallback")
    }

    @PermissionCallback
    fun blePermissionsCallback(invoke: Invoke) {
        invoke.resolve(buildPermissionStatus())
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

                    readChar.setReadHandler { if (localPeripheral === lp) responsePayload else ByteArray(0) }

                    writeChar.setWriteHandler { bytes ->
                        if (localPeripheral !== lp) return@setWriteHandler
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

                    localPeripheral = lp
                    serverJobs.add(scope.launch {
                        lp.onClientConnected.collect { address ->
                            lifecycleMutex.withLock {
                                if (localPeripheral === lp) connectedClients.add(address.toString())
                            }
                        }
                    })
                    serverJobs.add(scope.launch {
                        lp.onClientDisconnected.collect { address ->
                            lifecycleMutex.withLock {
                                if (localPeripheral === lp) {
                                    connectedClients.remove(address.toString())
                                    inboundAssembler.reset()
                                    responsePayload = ByteArray(0)
                                    scheduleHealthCheck()
                                }
                            }
                        }
                    })
                    try {
                        lp.start()
                    } catch (e: Throwable) {
                        stopPeripheralLocked()
                        throw e
                    }
                    adapter = btAdapter
                    adapterInvalidated = false
                    signalChar = writeChar
                    responseChar = readChar
                    updateScanLocked()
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
                val session = lifecycleMutex.withLock { activeSessions.remove(key) }
                session?.disconnectSafely()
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
            try {
                val response = exchangeSignal(args)
                invoke.resolve(JSObject().apply { put("payload", response) })
            } catch (e: Exception) {
                Log.e(TAG, "BLE sendSignal failed for ${args.bleAddress}", e)
                invoke.reject("BLE sendSignal failed: ${e.message}")
            }
        }
    }

    private suspend fun exchangeSignal(args: SendSignalArgs): String {
        val key = normalizeAddress(args.bleAddress)
        val timeoutMs = args.timeoutMs ?: DEFAULT_SIGNAL_TIMEOUT_MS
        val keepAlive = args.keepAlive ?: false
        val waitForResponse = args.waitForResponse ?: true

        // SimpleDroidBLE caches a single GATT handle per peer, including across scan updates.
        check(sendingPeers.add(key)) { "A BLE signal is already in progress for ${args.bleAddress}" }
        try {
            val peripheral = lifecycleMutex.withLock {
                activeSessions.remove(key) ?: discoveredPeers[key]?.peripheral
                    ?: throw IllegalArgumentException("BLE peer not found: ${args.bleAddress}")
            }
            var retained = false
            try {
                if (!peripheral.isConnected) connectPeripheral(peripheral)
                val framed = BleProtocol.encodeFrame(args.payload)
                val chunkSize = BleProtocol.writeChunkSize(peripheral.mtu)
                val chunks = BleProtocol.chunkBytes(framed, chunkSize)

                val tWrite = System.currentTimeMillis()
                for (chunk in chunks) {
                    withTimeout(5_000L) { peripheral.writeRequest(serviceUuid, writeCharUuid, chunk) }
                }
                Log.i(
                    TAG,
                    "Wrote ${framed.size}B in ${chunks.size} chunk(s) (${chunkSize}B/chunk) in ${System.currentTimeMillis() - tWrite}ms"
                )

                val responseStr = if (!waitForResponse) {
                    ""
                } else {
                    withTimeout(timeoutMs) {
                        var completed: String? = null
                        while (completed == null) {
                            if (!peripheral.isConnected) {
                                throw IllegalStateException("BLE peripheral disconnected while waiting for response")
                            }
                            val raw = withTimeout(5_000L) { peripheral.read(serviceUuid, readCharUuid) }
                            completed = BleProtocol.decodeCompleteFrame(raw)
                            if (completed == null) {
                                delay(RESPONSE_POLL_INTERVAL_MS)
                            }
                        }
                        completed
                    }
                }

                if (keepAlive) {
                    lifecycleMutex.withLock {
                        if (discoveredPeers[key]?.peripheral === peripheral && !adapterInvalidated) {
                            activeSessions[key] = peripheral
                            retained = true
                        }
                    }
                }
                return responseStr
            } finally {
                if (!retained) peripheral.disconnectSafely()
            }
        } finally {
            sendingPeers.remove(key)
        }
    }

    override fun onDestroy(activity: AppCompatActivity) {
        super.onDestroy(activity)
        if (activity !== this.activity) return
        activity.applicationContext.unregisterReceiver(adapterReceiver)
        visible = false
        scope.launch {
            try {
                stopInternal()
            } finally {
                scope.cancel()
            }
        }
    }

    private suspend fun Peripheral.disconnectSafely() {
        withContext<Unit>(NonCancellable) {
            try {
                if (isConnected) {
                    disconnect()
                }
            } catch (e: Exception) {
                Log.w(TAG, "Failed to disconnect SimpleDroidBLE peer", e)
            }
        }
    }

    private suspend fun connectPeripheral(peripheral: Peripheral) {
        lifecycleMutex.withLock {
            pendingConnections++
            updateScanLocked()
        }
        try {
            withTimeout(12_000L) { peripheral.connect() }
        } finally {
            withContext(NonCancellable) {
                lifecycleMutex.withLock {
                    pendingConnections--
                    updateScanLocked()
                }
            }
        }
    }

    private suspend fun stopInternal() {
        val sessions = lifecycleMutex.withLock {
            val copy = activeSessions.values.toList()
            activeSessions.clear()
            stopPeripheralLocked()
            copy
        }
        for (session in sessions) session.disconnectSafely()
    }

    private suspend fun stopPeripheralLocked() {
        healthCheck?.cancel()
        healthCheck = null
        for (job in serverJobs) job.cancel()
        serverJobs.clear()
        connectedClients.clear()
        stopScanLocked()
        adapter = null
        scanPolicy.resetFailures()
        val peripheral = localPeripheral
        localPeripheral = null
        try {
            if (peripheral != null && peripheral.isStarted) peripheral.stop()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to stop local peripheral: ${e.message}")
        }
        signalChar = null
        responseChar = null
        discoveredPeers.clear()
        inboundAssembler.reset()
        responsePayload = ByteArray(0)
    }

    private fun handleScanResult(peripheral: Peripheral) {
        try {
            // SimpleDroidBLE exposes advertised services before connection, without a ScanFilter.
            if (peripheral.services().none { it.uuid.value.equals(serviceUuid.value, ignoreCase = true) }) return
            val address = peripheral.address.value
            if (address.isBlank()) return
            val manufacturer = peripheral.manufacturerData()[BleProtocol.FLYING_COMPANY_ID]
            val (deviceId, deviceKind) = manufacturer?.let(BleProtocol::decodeManufacturerData)
                ?: (BleProtocol.fallbackDeviceIdFromAddress(address) to "unknown")
            if (deviceId.equals(localDeviceId, ignoreCase = true)) return

            val key = normalizeAddress(address)
            val name = peripheral.identifier.trim().ifEmpty {
                discoveredPeers[key]?.name?.takeUnless { it.startsWith("Flying-") }
                    ?: "Flying-${deviceId.take(4)}"
            }
            val record = PeerRecord(deviceId, name, deviceKind, address, peripheral.rssi, peripheral)
            discoveredPeers[key] = record
            trigger("peer-discovered", record.toJsObject())
        } catch (e: Exception) {
            Log.w(TAG, "Error handling SimpleDroidBLE scan result", e)
        }
    }

    private fun normalizeAddress(address: String): String = address.trim().lowercase()
}
