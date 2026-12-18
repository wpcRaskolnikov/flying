package com.plugin.ble

import android.Manifest
import android.app.Activity
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import app.tauri.annotation.Command
import app.tauri.annotation.Permission
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.first
import org.simpleble.android.*
import java.util.concurrent.ConcurrentHashMap

private class Disconnected : Exception("BLE connection closed")
private class NoAdapter : Exception("No BLE adapter")

private fun JSObject.bytes(key: String) =
    getJSONArray(key).let { ByteArray(it.length()) { i -> it.getInt(i).toByte() } }

private fun ByteArray.toU8List() = map { it.toInt() and 0xff }

private class ScanSession(val id: Long, val adapter: Adapter, val scope: CoroutineScope)

private class ConnectionSession(
    val peer: Peripheral,
    val service: BluetoothUUID,
    val writeChar: BluetoothUUID,
    val indicateChar: BluetoothUUID,
    val scope: CoroutineScope
) {
    suspend fun awaitIndications() {
        // SimpleDroidBLE's callbackFlow starts the CCCD write asynchronously. Only a
        // confirmed indication bit (0x0002, little-endian) permits the first BTP write.
        val cccd = BluetoothUUID("00002902-0000-1000-8000-00805f9b34fb")
        var lastError: SimpleDroidBleException? = null
        repeat(20) {
            delay(100)
            if (!peer.isConnected) throw Disconnected()
            val value = try {
                peer.read(service, indicateChar, cccd)
            } catch (error: SimpleDroidBleException) {
                // Android may reject the read while the descriptor write is pending.
                lastError = error
                return@repeat
            }
            if (value.size == 2 && (value[0].toInt() and 0x02) != 0) return
            lastError = null
        }
        throw IllegalStateException("BLE indication subscription not confirmed for $indicateChar", lastError)
    }
}

private class ServerSession(
    val id: Long,
    private val local: LocalPeripheral,
    private val scope: CoroutineScope,
    private val emit: (String, Any) -> Unit
) {
    private var writeChar: LocalCharacteristic? = null
    private var indicateChar: LocalCharacteristic? = null
    private var client: String? = null

    // Emit under the lock so a write never overtakes the clientConnected that admitted it.
    @Synchronized
    private fun onClient(address: String, connected: Boolean) {
        if (connected && client == null) {
            client = address
            emit("clientConnected", id)
        } else if (connected && client != address) {
            // Writes have no source address. End this server rather than mix clients.
            client = null
            emit("peripheralStopped", id)
        } else if (!connected && client == address) {
            client = null
            emit("clientDisconnected", id)
        }
    }

    @Synchronized
    private fun onWrite(data: ByteArray) {
        if (client != null) emit("written", mapOf("id" to id, "data" to data.toU8List()))
    }

    @Synchronized
    private fun onSubscribed() {
        if (client != null) emit("subscribed", id)
    }

    suspend fun start(args: JSObject) {
        val uuid = BluetoothUUID(args.getString("serviceUuid"))
        local.addAdvertisedService(uuid)
        if (!args.isNull("companyId") && !args.isNull("manufacturerData")) {
            local.setAdvertisedManufacturerData(args.getInt("companyId"), args.bytes("manufacturerData"))
        }
        val service = local.addService(uuid)
        writeChar = service.addCharacteristic(
            BluetoothUUID(args.getString("writeCharUuid")),
            LocalCharacteristicCapability.WriteRequest
        )
        indicateChar = service.addCharacteristic(
            BluetoothUUID(args.getString("indicateCharUuid")),
            LocalCharacteristicCapability.Indicate
        )
        writeChar!!.setWriteHandler(::onWrite)
        scope.launch(Dispatchers.Unconfined, start = CoroutineStart.UNDISPATCHED) {
            indicateChar!!.onSubscribed.collect { onSubscribed() }
        }
        scope.launch(Dispatchers.Unconfined, start = CoroutineStart.UNDISPATCHED) {
            local.onClientConnected.collect { onClient(it.value, true) }
        }
        scope.launch(Dispatchers.Unconfined, start = CoroutineStart.UNDISPATCHED) {
            local.onClientDisconnected.collect { onClient(it.value, false) }
        }
        local.start()
    }

    @Synchronized
    fun indicate(data: ByteArray) {
        if (client == null) throw Disconnected()
        indicateChar!!.value = data
    }

    suspend fun stop() {
        scope.cancel()
        try {
            local.stop()
        } finally {
            writeChar?.setWriteHandler(null)
        }
    }
}

@TauriPlugin(
    permissions = [
        Permission(
            alias = "bluetooth",
            strings = [
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE,
            ]
        )
    ]
)
class BlePlugin(private val activity: Activity) : Plugin(activity) {
    private val context = activity.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val connections = ConcurrentHashMap<Long, ConnectionSession>()

    @Volatile private var lastAdapter: Adapter? = null
    @Volatile private var scan: ScanSession? = null
    @Volatile private var server: ServerSession? = null

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == BluetoothAdapter.ACTION_STATE_CHANGED &&
                intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, -1) != BluetoothAdapter.STATE_ON
            ) {
                scope.launch { resetAll(notify = true) }
            }
        }
    }

    init {
        ContextCompat.registerReceiver(
            context,
            receiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_EXPORTED
        )
    }

    private fun emit(name: String, value: Any) = triggerObject("ble", mapOf(name to value))

    private fun childScope() = CoroutineScope(scope.coroutineContext + SupervisorJob(scope.coroutineContext.job))

    private fun launchCommand(
        invoke: Invoke,
        jobScope: CoroutineScope = scope,
        block: suspend () -> Any
    ) {
        jobScope.launch {
            runCatching { block() }.fold(
                { if (it == Unit) invoke.resolve() else invoke.resolveObject(it) },
                {
                    when (it) {
                        is NoAdapter -> invoke.reject(it.message, "NO_ADAPTER")
                        is SecurityException -> invoke.reject(it.message, "PERMISSION_DENIED")
                        is Disconnected, is CancellationException -> invoke.reject(it.message, "DISCONNECTED")
                        is UnsupportedOperationException -> invoke.reject(it.message, "UNSUPPORTED")
                        else -> invoke.reject(it.message ?: it.toString(), "PLATFORM")
                    }
                }
            )
        }
    }

    private val adapter: BluetoothAdapter?
        get() = context.getSystemService(BluetoothManager::class.java)?.adapter

    private fun checkAdapter(invoke: Invoke): Boolean {
        try {
            val current = adapter
            when {
                current == null -> invoke.reject("No BLE adapter", "NO_ADAPTER")
                current.state != BluetoothAdapter.STATE_ON -> invoke.reject("Bluetooth is turned off", "DISABLED")
                else -> return true
            }
        } catch (error: SecurityException) {
            invoke.reject(error.message, "PERMISSION_DENIED")
        }
        return false
    }

    private fun nativeAdapter(): Adapter = Adapter.getAdapters().firstOrNull() ?: throw NoAdapter()

    @Command
    fun capabilities(invoke: Invoke) {
        val current = adapter
        if (current != null && context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            invoke.reject("Bluetooth access denied", "PERMISSION_DENIED")
            return
        }
        try {
            invoke.resolveObject(mapOf(
                "hasAdapter" to (current != null),
                "enabled" to (current?.state == BluetoothAdapter.STATE_ON)
            ))
        } catch (error: SecurityException) {
            invoke.reject(error.message, "PERMISSION_DENIED")
        }
    }

    @Command
    fun startScan(invoke: Invoke) {
        val args = invoke.getArgs()
        val id = args.getLong("id")
        val array = args.optJSONArray("serviceUuids")
        val services = List(array?.length() ?: 0) { array!!.getString(it) }
        if (scan != null) {
            invoke.reject("BLE scan already active", "BUSY")
            return
        }
        if (!checkAdapter(invoke)) return
        launchCommand(invoke) {
            val scanner = nativeAdapter().also { lastAdapter = it }
            val session = ScanSession(id, scanner, childScope())
            scan = session
            try {
                for (flow in listOf(scanner.onScanFound, scanner.onScanUpdated)) {
                    session.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                        flow.collect { peer -> if (scan === session) discovered(id, services, peer) }
                    }
                }
                session.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                    scanner.onScanStop.first()
                    if (scan === session) {
                        scan = null
                        session.scope.cancel()
                        emit("scanStopped", id)
                    }
                }
                scanner.scanStart()
            } catch (error: Throwable) {
                releaseScan(id, notify = false)
                throw error
            }
        }
    }

    private fun discovered(id: Long, serviceUuids: List<String>, peer: Peripheral) {
        val address = peer.address.value.ifBlank { return }
        val services = peer.services().map { it.uuid.value }
        if (serviceUuids.isNotEmpty() &&
            services.none { s -> serviceUuids.any { it.equals(s, ignoreCase = true) } }
        ) return
        emit(
            "discovered",
            mapOf(
                "id" to id,
                "result" to mapOf(
                    "address" to address,
                    "name" to peer.identifier.ifBlank { null },
                    "rssi" to peer.rssi,
                    "serviceUuids" to services,
                    "manufacturerData" to peer.manufacturerData().mapValues { it.value.toU8List() }
                )
            )
        )
    }

    private fun releaseScan(id: Long?, notify: Boolean) {
        val session = scan ?: return
        if (id != null && session.id != id) return
        scan = null
        session.scope.cancel()
        runCatching { session.adapter.scanStop() }
        if (notify) emit("scanStopped", session.id)
    }

    @Command
    fun stopScan(invoke: Invoke) {
        val id = invoke.getArgs().getLong("id")
        launchCommand(invoke) { releaseScan(id, notify = false) }
    }

    @Command
    fun startPeripheral(invoke: Invoke) {
        val args = invoke.getArgs()
        val id = args.getLong("id")
        if (server != null) {
            invoke.reject("BLE peripheral already active", "BUSY")
            return
        }
        if (!checkAdapter(invoke)) return
        launchCommand(invoke) {
            val session = ServerSession(
                id,
                nativeAdapter().createLocalPeripheral(context),
                childScope(),
                ::emit
            )
            server = session
            try {
                session.start(args)
            } catch (error: Throwable) {
                releaseServer(id, notify = false)
                throw error
            }
        }
    }

    private suspend fun releaseServer(id: Long?, notify: Boolean) {
        val session = server ?: return
        if (id != null && session.id != id) return
        server = null
        if (notify) emit("peripheralStopped", session.id)
        withContext(NonCancellable) { runCatching { session.stop() } }
    }

    @Command
    fun stopPeripheral(invoke: Invoke) {
        val id = invoke.getArgs().getLong("id")
        launchCommand(invoke) { releaseServer(id, notify = false) }
    }

    @Command
    fun indicate(invoke: Invoke) {
        val args = invoke.getArgs()
        val id = args.getLong("id")
        val data = args.bytes("data")
        launchCommand(invoke) {
            val session = server?.takeIf { it.id == id } ?: throw Disconnected()
            session.indicate(data)
        }
    }

    @Command
    fun connect(invoke: Invoke) {
        if (!checkAdapter(invoke)) return
        val args = invoke.getArgs()
        val id = args.getLong("id")
        val address = args.getString("address")
        val peer = lastAdapter?.scanGetResults()?.firstOrNull { it.address.value == address }
        if (peer == null) {
            invoke.reject("BLE peripheral not found: $address", "PEER_NOT_FOUND")
            return
        }
        val session = ConnectionSession(
            peer,
            BluetoothUUID(args.getString("serviceUuid")),
            BluetoothUUID(args.getString("writeCharUuid")),
            BluetoothUUID(args.getString("indicateCharUuid")),
            childScope()
        )
        connections[id] = session
        launchCommand(invoke, session.scope) {
            try {
                session.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                    peer.onDisconnected.first()
                    releaseConnection(id, notify = true)
                }
                if (!peer.isConnected) peer.connect()
                if (!peer.isConnected || connections[id] !== session) throw Disconnected()
                session.scope.launch(start = CoroutineStart.UNDISPATCHED) {
                    try {
                        peer.indicate(session.service, session.indicateChar).collect { data ->
                            if (connections[id] === session) {
                                emit("indicated", mapOf("id" to id, "data" to data.toU8List()))
                            }
                        }
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        // This collector outlives connect(), so launchCommand cannot catch its failures.
                        Log.w("BlePlugin", "BLE indication failed for connection $id", error)
                    } finally {
                        if (connections[id] === session) {
                            releaseConnection(id, notify = true)
                        }
                    }
                }
                session.awaitIndications()
                if (connections[id] !== session) throw Disconnected()
                peer.mtu
            } catch (error: Throwable) {
                releaseConnection(id, notify = false)
                throw error
            }
        }
    }

    @Command
    fun write(invoke: Invoke) {
        val args = invoke.getArgs()
        val id = args.getLong("id")
        val session = connections[id]
        if (session == null || !session.peer.isConnected) {
            invoke.reject("BLE connection closed", "DISCONNECTED")
            return
        }
        val data = args.bytes("data")
        launchCommand(invoke, session.scope) {
            session.peer.writeRequest(session.service, session.writeChar, data)
        }
    }

    private suspend fun releaseConnection(id: Long, notify: Boolean) {
        val session = connections.remove(id) ?: return
        if (notify) emit("disconnected", id)
        session.scope.cancel()
        withContext(NonCancellable) {
            if (session.peer.isConnected) runCatching { session.peer.disconnect() }
        }
    }

    @Command
    fun disconnect(invoke: Invoke) {
        val id = invoke.getArgs().getLong("id")
        launchCommand(invoke) { releaseConnection(id, notify = false) }
    }

    private suspend fun resetAll(notify: Boolean) {
        releaseScan(null, notify)
        releaseServer(null, notify)
        connections.keys.toList().forEach { releaseConnection(it, notify) }
    }

    override fun onDestroy(activity: AppCompatActivity) {
        if (activity !== this.activity) return
        runCatching { context.unregisterReceiver(receiver) }
        runBlocking { withTimeoutOrNull(2_000) { resetAll(notify = false) } }
        scope.cancel()
    }
}
