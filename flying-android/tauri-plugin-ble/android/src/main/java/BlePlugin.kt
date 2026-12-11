package com.flying.plugin.ble

import android.Manifest
import android.app.Activity
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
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

private class ActiveCentralSession(
    val peripheral: Peripheral,
    val notifyChannel: Channel<ByteArray>,
    val notifyJob: Job,
    val mtu: Int
) {
    suspend fun close() {
        notifyJob.cancel()
        notifyChannel.close()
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
        )
    ]
)
class BlePlugin(private val activity: Activity) : Plugin(activity) {
    companion object {
        private const val TAG = "BlePlugin"
        private const val DEFAULT_SIGNAL_TIMEOUT_MS = 65_000L
        private const val NOTIFY_CHUNK_DELAY_MS = 20L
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
    private var scanJobs: MutableList<Job> = mutableListOf()
    private var localDeviceId: String = ""

    private val discoveredPeers = ConcurrentHashMap<String, PeerRecord>()
    private val activeSessions = mutableMapOf<String, ActiveCentralSession>()
    private val inboundAssembler = FrameAssembler()

    private fun hasAllBlePermissions(): Boolean {
        return REQUIRED_BLE_PERMISSIONS.all { perm ->
            ContextCompat.checkSelfPermission(activity, perm) == PackageManager.PERMISSION_GRANTED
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
                    val serviceUuid = BluetoothUUID(BleProtocol.FLYING_SERVICE_UUID)
                    val charUuid = BluetoothUUID(BleProtocol.FLYING_SIGNAL_CHAR_UUID)

                    val lp = btAdapter.createLocalPeripheral(activity.applicationContext)
                    lp.addAdvertisedService(serviceUuid)
                    lp.setAdvertisedManufacturerData(
                        BleProtocol.FLYING_COMPANY_ID,
                        BleProtocol.encodeManufacturerData(args.deviceId, args.deviceKind)
                    )

                    val service = lp.addService(serviceUuid)
                    val characteristic = service.addCharacteristic(
                        charUuid,
                        LocalCharacteristicCapability.WriteRequest,
                        LocalCharacteristicCapability.Notify
                    )

                    inboundAssembler.reset()
                    characteristic.setWriteHandler { bytes ->
                        try {
                            val completed = inboundAssembler.push(bytes)
                            if (completed != null) {
                                val evt = JSObject().apply {
                                    put("payload", completed)
                                }
                                trigger("signal-received", evt)
                            }
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed to reassemble inbound BLE write: ${e.message}")
                        }
                    }

                    val clientDisconnectJob = scope.launch {
                        lp.onClientDisconnected.collect {
                            inboundAssembler.reset()
                        }
                    }
                    val unsubJob = scope.launch {
                        characteristic.onUnsubscribed.collect {
                            inboundAssembler.reset()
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
                    signalChar = characteristic
                    scanJobs = mutableListOf(clientDisconnectJob, unsubJob, foundJob, updatedJob)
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
                val characteristic = signalChar
                    ?: throw IllegalStateException("BLE service is not running")

                val framed = BleProtocol.encodeFrame(args.payload)
                val chunks = BleProtocol.chunkBytes(framed, BleProtocol.DEFAULT_NOTIFY_CHUNK_SIZE)
                for ((idx, chunk) in chunks.withIndex()) {
                    characteristic.value = chunk
                    if (idx + 1 < chunks.size) {
                        delay(NOTIFY_CHUNK_DELAY_MS)
                    }
                }
                invoke.resolve(JSObject())
            } catch (e: Exception) {
                Log.e(TAG, "Failed to send BLE reply notification", e)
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
                val charUuid = BluetoothUUID(BleProtocol.FLYING_SIGNAL_CHAR_UUID)
                val chunkSize = (active.mtu - 3).coerceIn(20, BleProtocol.DEFAULT_NOTIFY_CHUNK_SIZE)
                val framed = BleProtocol.encodeFrame(args.payload)
                val chunks = BleProtocol.chunkBytes(framed, chunkSize)

                for (chunk in chunks) {
                    active.peripheral.writeRequest(serviceUuid, charUuid, chunk)
                }

                val responsePayload = withTimeout(timeoutMs) {
                    val assembler = FrameAssembler()
                    var completed: String? = null
                    while (completed == null) {
                        val incoming = active.notifyChannel.receive()
                        completed = assembler.push(incoming)
                    }
                    completed
                }

                if (keepAlive) {
                    sessionsMutex.withLock { activeSessions[key] = active }
                } else {
                    active.close()
                }

                val ret = JSObject().apply {
                    put("payload", responsePayload)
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
        scope.launch {
            stopInternal()
        }
        scope.cancel()
    }

    private suspend fun openCentralSession(peripheral: Peripheral): ActiveCentralSession {
        peripheral.connect()
        val mtu = try {
            peripheral.mtu
        } catch (_: Exception) {
            23
        }
        val serviceUuid = BluetoothUUID(BleProtocol.FLYING_SERVICE_UUID)
        val charUuid = BluetoothUUID(BleProtocol.FLYING_SIGNAL_CHAR_UUID)
        val channel = Channel<ByteArray>(Channel.UNLIMITED)
        val notifyJob = scope.launch {
            try {
                peripheral.notify(serviceUuid, charUuid).collect { data ->
                    channel.trySend(data)
                }
            } catch (e: Exception) {
                Log.d(TAG, "BLE notify stream ended: ${e.message}")
            } finally {
                channel.close()
            }
        }
        // Small grace period to ensure CCCD subscription completes before the first writeRequest
        delay(80)
        return ActiveCentralSession(peripheral, channel, notifyJob, mtu)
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
            localPeripheral = null
            adapter = null
            discoveredPeers.clear()
            inboundAssembler.reset()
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
