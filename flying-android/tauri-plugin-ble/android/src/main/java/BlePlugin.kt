package com.plugin.ble

import android.Manifest
import android.app.Activity
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.*
import android.content.pm.PackageManager
import android.util.Log
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import app.tauri.annotation.*
import app.tauri.plugin.Invoke
import app.tauri.plugin.Plugin
import kotlinx.coroutines.*
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import org.simpleble.android.*
import java.util.concurrent.ConcurrentHashMap

private const val REPLY_HEADER = 9

private class Disconnected : Exception("BLE peripheral disconnected")

@InvokeArg
class BleArgs {
    var epoch: Long = 0
    var session: Long = 0
    var id: Long = 0
    var filter: ScanFilter = ScanFilter()
    lateinit var peer: String
    lateinit var options: GattOptions
    lateinit var chunks: Array<ByteArray>
    lateinit var data: ByteArray
}

@InvokeArg
class ScanFilter {
    var serviceUuids: Array<String> = emptyArray()
    var minRssi: Int? = null
    var allowDuplicates: Boolean = false
}

@InvokeArg
class GattOptions {
    lateinit var serviceUuid: String
    lateinit var requestCharUuid: String
    lateinit var responseCharUuid: String
    var manufacturerData: ManufacturerData? = null
    var localName: String? = null // SimpleDroidBLE uses the system name; never rename the adapter.
}

@InvokeArg
class ManufacturerData {
    var companyId: Int = -1
    lateinit var data: ByteArray
}

private class Connection(val peer: Peripheral, options: GattOptions) {
    val service = BluetoothUUID(options.serviceUuid)
    val request = BluetoothUUID(options.requestCharUuid)
    val response = BluetoothUUID(options.responseCharUuid)
    val jobs = mutableListOf<Job>()

    fun verifyCharacteristics() {
        val chars = peer.services()
            .firstOrNull { it.uuid.value.equals(service.value, ignoreCase = true) }
            ?.characteristics.orEmpty()
        if (chars.none { it.uuid.value.equals(request.value, true) && it.canWriteRequest } ||
            chars.none { it.uuid.value.equals(response.value, true) && it.canRead && it.canNotify }
        ) {
            throw UnsupportedOperationException("Requested GATT write/read+notify characteristics unavailable")
        }
    }
}

private class Server(
    private val local: LocalPeripheral,
    val epoch: Long,
    private val listeners: CoroutineScope,
    private val emit: (String, Any) -> Unit
) {
    private var request: LocalCharacteristic? = null
    private var responseChar: LocalCharacteristic? = null
    private val pending = Channel<Pair<String, Map<String, Any>>>(128)
    private val clients = mutableSetOf<String>()
    private var response = byteArrayOf()
    private var session = 0L
    private var blocked = false
    private var closed = false

    // Called under the server lock. Dropping a client event would desynchronize Rust's session.
    private fun enqueue(name: String, fields: Map<String, Any>) {
        if (pending.trySend(name to fields).isSuccess) return
        closed = true
        pending.cancel()
        listeners.launch {
            emit("failed", mapOf("epoch" to epoch, "reason" to "BLE server event queue overflow"))
        }
    }

    @Synchronized
    private fun onClient(address: String, connected: Boolean) {
        if (closed) return
        if (connected) {
            if (clients.add(address) && clients.size > 1 && !blocked) {
                blocked = true
                session++
                response = byteArrayOf()
            }
            enqueue("clientConnected", mapOf("address" to address))
        } else {
            clients.remove(address)
            if (clients.isEmpty()) blocked = false
            session++
            response = byteArrayOf()
            enqueue("clientDisconnected", mapOf("address" to address))
        }
    }

    @Synchronized
    private fun onWrite(chunk: ByteArray) {
        if (!closed && !blocked) enqueue("inbound", mapOf("chunk" to chunk))
    }

    @Synchronized
    private fun onRead(): ByteArray {
        if (closed || blocked) return byteArrayOf()
        if (response.isNotEmpty()) enqueue("responseRead", mapOf("data" to response))
        return if (closed) byteArrayOf() else response
    }

    @Synchronized
    private fun hasClients() = clients.isNotEmpty()

    suspend fun start(options: GattOptions) {
        val uuid = BluetoothUUID(options.serviceUuid)
        local.addAdvertisedService(uuid)
        options.manufacturerData?.let { local.setAdvertisedManufacturerData(it.companyId, it.data) }
        val service = local.addService(uuid)
        request = service.addCharacteristic(
            BluetoothUUID(options.requestCharUuid), LocalCharacteristicCapability.WriteRequest
        )
        responseChar = service.addCharacteristic(
            BluetoothUUID(options.responseCharUuid),
            LocalCharacteristicCapability.Read, LocalCharacteristicCapability.Notify
        )
        // Keep Jackson/JNI off the GATT Binder thread while preserving FIFO event ordering.
        listeners.launch { for ((name, fields) in pending) emit(name, fields + ("epoch" to epoch)) }
        request!!.setWriteHandler(::onWrite)
        responseChar!!.setReadHandler(::onRead)
        listeners.launch(Dispatchers.Unconfined, start = CoroutineStart.UNDISPATCHED) {
            local.onClientConnected.collect { onClient(it.value, true) }
        }
        listeners.launch(Dispatchers.Unconfined, start = CoroutineStart.UNDISPATCHED) {
            local.onClientDisconnected.collect { onClient(it.value, false) }
        }
        local.start()
        listeners.launch {
            while (isActive) {
                delay(5_000)
                check(local.isStarted && (hasClients() || local.isAdvertising)) {
                    "BLE peripheral stopped advertising"
                }
            }
        }
    }

    fun stage(expectedSession: Long, data: ByteArray) {
        val char = synchronized(this) {
            if (closed || blocked || session != expectedSession) throw Disconnected()
            response = data
            responseChar
        } ?: throw Disconnected()
        char.value = data.copyOf(REPLY_HEADER)
    }

    suspend fun stop() {
        synchronized(this) {
            closed = true
            clients.clear()
            response = byteArrayOf()
        }
        pending.cancel()
        listeners.cancel()
        try {
            local.stop()
        } finally {
            request?.setWriteHandler(null)
            responseChar?.setReadHandler(null)
        }
    }
}

@TauriPlugin(
    permissions = [
        Permission(strings = [Manifest.permission.BLUETOOTH_SCAN], alias = "scan"),
        Permission(strings = [Manifest.permission.BLUETOOTH_CONNECT], alias = "connect"),
        Permission(strings = [Manifest.permission.BLUETOOTH_ADVERTISE], alias = "advertise")
    ]
)
class BlePlugin(private val activity: Activity) : Plugin(activity) {
    private val context = activity.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val connections = ConcurrentHashMap<Long, Connection>()
    private val activeIo = ConcurrentHashMap<Long, Job>()

    @Volatile private var scanner: Adapter? = null
    @Volatile private var scan: CoroutineScope? = null
    @Volatile private var server: Server? = null

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == BluetoothAdapter.ACTION_STATE_CHANGED) emit("adapter", state())
        }
    }

    init {
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_EXPORTED
        )
    }

    private fun emit(name: String, value: Any) = triggerObject("ble", mapOf(name to value))

    private fun listeners(epoch: Long): CoroutineScope {
        val errors = CoroutineExceptionHandler { _, error ->
            emit("failed", mapOf("epoch" to epoch, "reason" to error.toString()))
        }
        return CoroutineScope(scope.coroutineContext + SupervisorJob(scope.coroutineContext.job) + errors)
    }

    private fun command(invoke: Invoke, id: Long? = null, block: suspend () -> Any) {
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            val job = coroutineContext.job
            if (id != null) activeIo[id] = job
            val result = runCatching {
                yield()
                block()
            }
            if (id != null) activeIo.remove(id, job)
            result.fold({ if (it == Unit) invoke.resolve() else invoke.resolveObject(it) }) {
                when (it) {
                    is Disconnected -> invoke.reject(it.message, "DISCONNECTED")
                    is UnsupportedOperationException -> invoke.reject(it.message, "UNSUPPORTED")
                    else -> invoke.reject(it.message ?: it.toString())
                }
            }
        }
    }

    private val adapter: BluetoothAdapter?
        get() = context.getSystemService(BluetoothManager::class.java)?.adapter

    private fun state(): String {
        val device = adapter ?: return "unavailable"
        if (context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
            return "unauthorized"
        }
        return when (device.state) {
            BluetoothAdapter.STATE_ON -> "poweredOn"
            BluetoothAdapter.STATE_OFF, BluetoothAdapter.STATE_TURNING_OFF -> "poweredOff"
            else -> "unknown"
        }
    }

    private fun nativeAdapter(): Adapter = Adapter.getAdapters().firstOrNull()
        ?: throw UnsupportedOperationException("No BLE adapter")

    @Command
    fun adapterState(invoke: Invoke) = command(invoke) { state() }

    @Command
    fun capabilities(invoke: Invoke) = command(invoke) {
        val device = adapter
        val ble = device != null && context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)
        mapOf(
            "hasAdapter" to (device != null),
            "canScan" to ble,
            "canAdvertise" to if (device == null || !ble) false else if (state() != "poweredOn") null else device.isMultipleAdvertisementSupported,
            "canGattClient" to ble,
            "canGattServer" to if (!ble) false else if (server != null) true else null
        )
    }

    @Command
    fun startScan(invoke: Invoke) = command(invoke) {
        val args = invoke.parseArgs(BleArgs::class.java)
        val scanner = nativeAdapter().also { this.scanner = it }
        val session = listeners(args.epoch).also { scan = it }
        try {
            for (flow in listOf(scanner.onScanFound, scanner.onScanUpdated)) {
                session.launch(start = CoroutineStart.UNDISPATCHED) {
                    flow.collect { peer -> if (scan === session) discovered(args.epoch, args.filter, peer) }
                }
            }
            session.launch(start = CoroutineStart.UNDISPATCHED) {
                scanner.onScanStop.first()
                if (scan === session) emit("failed", mapOf("epoch" to args.epoch, "reason" to "BLE scan stopped unexpectedly"))
            }
            scanner.scanStart()
        } catch (error: Throwable) {
            runCatching { releaseScan() }
            throw error
        }
    }

    private fun discovered(epoch: Long, filter: ScanFilter, peer: Peripheral) {
        val address = peer.address.value.ifBlank { return }
        val rssi = peer.rssi
        if (filter.minRssi != null && rssi < filter.minRssi!!) return
        val services = peer.services().map { it.uuid.value }
        if (filter.serviceUuids.isNotEmpty() &&
            services.none { s -> filter.serviceUuids.any { it.equals(s, ignoreCase = true) } }
        ) return
        emit(
            "discovered",
            mapOf(
                "epoch" to epoch,
                "result" to mapOf(
                    "peripheralId" to address,
                    "name" to peer.identifier.ifBlank { null },
                    "rssi" to rssi,
                    "serviceUuids" to services,
                    "manufacturerData" to peer.manufacturerData()
                )
            )
        )
    }

    private fun releaseScan() {
        val session = scan ?: return
        scan = null
        session.cancel()
        scanner?.scanStop()
    }

    @Command
    fun stopScan(invoke: Invoke) = command(invoke) { releaseScan() }

    @Command
    fun startPeripheral(invoke: Invoke) = command(invoke) {
        val args = invoke.parseArgs(BleArgs::class.java)
        val session = Server(nativeAdapter().createLocalPeripheral(context), args.epoch, listeners(args.epoch), ::emit)
        server = session
        try {
            session.start(args.options)
        } catch (error: Throwable) {
            runCatching { releaseServer() }
            throw error
        }
    }

    private suspend fun releaseServer() {
        val session = server ?: return
        server = null
        withContext(NonCancellable) { session.stop() }
    }

    @Command
    fun stopPeripheral(invoke: Invoke) = command(invoke) { releaseServer() }

    @Command
    fun stage(invoke: Invoke) = command(invoke) {
        val args = invoke.parseArgs(BleArgs::class.java)
        val session = server?.takeIf { it.epoch == args.epoch } ?: throw Disconnected()
        session.stage(args.session, args.data)
    }

    @Command
    fun connect(invoke: Invoke) {
        val args = invoke.parseArgs(BleArgs::class.java)
        command(invoke, args.id) {
            val peer = scanner?.scanGetResults()?.firstOrNull { it.address.value == args.peer }
                ?: error("BLE peripheral not discovered: ${args.peer}")
            val connection = Connection(peer, args.options).also { connections[args.id] = it }
            connection.jobs += scope.launch(start = CoroutineStart.UNDISPATCHED) {
                peer.onDisconnected.first()
                if (connections[args.id] === connection) {
                    emit("disconnected", mapOf("id" to args.id, "reason" to "Remote BLE disconnect"))
                }
            }
            if (!peer.isConnected) peer.connect()
            if (!peer.isConnected) throw Disconnected()
            connection.verifyCharacteristics()
            connection.jobs += scope.launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    peer.notify(connection.service, connection.response).collect { data ->
                        if (connections[args.id] === connection) emit("notified", mapOf("id" to args.id, "data" to data))
                    }
                    if (isActive && connections[args.id] === connection) {
                        Log.w("BlePlugin", "Notify stream ended for ${args.id}; using fallback reads")
                    }
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (error: Exception) {
                    Log.w("BlePlugin", "Notify failed for ${args.id}; using fallback reads", error)
                }
            }
            peer.mtu
        }
    }

    private fun io(invoke: Invoke, operation: suspend Connection.(BleArgs) -> Any) {
        val args = invoke.parseArgs(BleArgs::class.java)
        command(invoke, args.id) {
            val connection = connections[args.id]?.takeIf { it.peer.isConnected } ?: throw Disconnected()
            try {
                connection.operation(args)
            } catch (error: Exception) {
                if (!connection.peer.isConnected) throw Disconnected() else throw error
            }
        }
    }

    @Command
    fun write(invoke: Invoke) = io(invoke) { args ->
        for (chunk in args.chunks) {
            currentCoroutineContext().ensureActive()
            peer.writeRequest(service, request, chunk)
        }
    }

    @Command
    fun read(invoke: Invoke) = io(invoke) { peer.read(service, response) }

    @Command
    fun cancelIo(invoke: Invoke) {
        activeIo[invoke.parseArgs(BleArgs::class.java).id]?.cancel()
        invoke.resolve()
    }

    private suspend fun releaseConnection(id: Long) {
        val connection = connections.remove(id) ?: return
        connection.jobs.forEach { it.cancel() }
        withContext(NonCancellable) { if (connection.peer.isConnected) connection.peer.disconnect() }
    }

    @Command
    fun disconnect(invoke: Invoke) = command(invoke) { releaseConnection(invoke.parseArgs(BleArgs::class.java).id) }

    private val cleanup = CoroutineScope(Dispatchers.IO).async(start = CoroutineStart.LAZY) {
        runCatching { context.unregisterReceiver(receiver) }
        scope.coroutineContext.job.cancelAndJoin()
        runCatching { releaseScan() }.onFailure { Log.w("BlePlugin", "Stopping scan", it) }
        runCatching { releaseServer() }.onFailure { Log.w("BlePlugin", "Stopping peripheral", it) }
        connections.keys.forEach { runCatching { releaseConnection(it) }.onFailure { e -> Log.w("BlePlugin", "Disconnecting peer", e) } }
        scanner = null
    }

    @Command
    fun shutdown(invoke: Invoke) {
        cleanup.invokeOnCompletion { invoke.resolve() }
        cleanup.start()
    }

    override fun onDestroy(activity: AppCompatActivity) {
        if (activity === this.activity) cleanup.start()
        super.onDestroy(activity)
    }
}
