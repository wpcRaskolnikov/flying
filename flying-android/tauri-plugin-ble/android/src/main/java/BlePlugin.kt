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
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.Plugin
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import no.nordicsemi.kotlin.ble.advertiser.android.AdvertisingPayload
import no.nordicsemi.kotlin.ble.advertiser.android.BluetoothLeAdvertiser
import no.nordicsemi.kotlin.ble.advertiser.android.native
import no.nordicsemi.kotlin.ble.client.RemoteCharacteristic
import no.nordicsemi.kotlin.ble.client.RemoteServices
import no.nordicsemi.kotlin.ble.client.android.CentralManager
import no.nordicsemi.kotlin.ble.client.android.Peripheral
import no.nordicsemi.kotlin.ble.client.android.native
import no.nordicsemi.kotlin.ble.core.CharacteristicProperty
import no.nordicsemi.kotlin.ble.core.ConnectionState
import no.nordicsemi.kotlin.ble.core.OperationStatus
import no.nordicsemi.kotlin.ble.core.Permission as GattPermission
import no.nordicsemi.kotlin.ble.core.WriteType
import no.nordicsemi.kotlin.ble.environment.android.NativeAndroidEnvironment
import no.nordicsemi.kotlin.ble.server.WriteResponse
import no.nordicsemi.kotlin.ble.server.android.LocalServer
import no.nordicsemi.kotlin.ble.server.android.native
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration
import kotlin.uuid.ExperimentalUuidApi
import kotlin.uuid.Uuid

@InvokeArg
open class SessionArgs {
    var id: Long? = null

    fun sessionId(): Long = requireNotNull(id) { "id is required" }
}

@InvokeArg
class ScanArgs : SessionArgs() {
    lateinit var serviceUuids: List<String>
}

@InvokeArg
open class GattArgs : SessionArgs() {
    lateinit var serviceUuid: String
    lateinit var writeCharUuid: String
    lateinit var indicateCharUuid: String
}

@InvokeArg
class PeripheralArgs : GattArgs() {
    lateinit var serviceData: Map<String, List<Int>>
}

@InvokeArg
class ConnectArgs : GattArgs() {
    lateinit var address: String
}

@InvokeArg
class SendDataArgs : SessionArgs() {
    lateinit var data: List<Int>
}

private fun List<Int>.toBleBytes(): ByteArray = ByteArray(size) { index ->
    val value = this[index]
    require(value in 0..255) { "BLE data values must be between 0 and 255" }
    value.toByte()
}

private class BleError(val code: String, message: String) : Exception(message)
private class Disconnected : Exception("BLE connection closed")

private fun ByteArray.toU8List() = map { it.toInt() and 0xff }

@OptIn(ExperimentalUuidApi::class)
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
    private val pluginScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val sessions = ConcurrentHashMap<Long, Session>()
    private val environment by lazy {
        NativeAndroidEnvironment.getInstance(context, isNeverForLocationFlagSet = true)
    }
    private val centralManager = lazy { CentralManager.Factory.native(environment, pluginScope) }
    private val central by centralManager

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == BluetoothAdapter.ACTION_STATE_CHANGED &&
                intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, -1) != BluetoothAdapter.STATE_ON
            ) {
                pluginScope.launch { resetAll(notify = true) }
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

    private abstract inner class Session(val id: Long) {
        val job = SupervisorJob(pluginScope.coroutineContext.job)
        val scope = CoroutineScope(pluginScope.coroutineContext + job)
        val cleanup: Deferred<Unit> by lazy {
            pluginScope.async {
                withContext(NonCancellable) {
                    try {
                        job.cancelAndJoin()
                        stop()
                    } finally {
                        sessions.remove(id, this@Session)
                    }
                }
            }
        }

        fun emit(event: Any) = triggerObject("ble", mapOf("id" to id, "event" to event))
        fun ended() {
            emit("stopped")
            scope.cancel()
        }

        fun observe(ready: CompletableDeferred<Unit>? = null, block: suspend () -> Unit) {
            scope.launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    block()
                    throw Disconnected()
                } catch (error: CancellationException) {
                    ready?.cancel(error)
                    throw error
                } catch (error: Exception) {
                    if (ready?.completeExceptionally(error) != true) {
                        if (error !is Disconnected) Log.w("BlePlugin", "BLE session $id stopped", error)
                        ended()
                    }
                }
            }
        }

        abstract suspend fun start(): Any
        open suspend fun stop() {}
        open suspend fun send(data: ByteArray): Unit = throw Disconnected()
    }

    private fun command(invoke: Invoke, block: suspend () -> Any) {
        pluginScope.launch {
            try {
                val result = block()
                if (result == Unit) invoke.resolve() else invoke.resolveObject(result)
            } catch (error: Throwable) {
                val code = when (error) {
                    is BleError -> error.code
                    is SecurityException -> "PERMISSION_DENIED"
                    is Disconnected, is CancellationException -> "DISCONNECTED"
                    is UnsupportedOperationException -> "UNSUPPORTED"
                    else -> "PLATFORM"
                }
                invoke.reject(error.message ?: error.toString(), code)
            }
        }
    }

    private val adapter: BluetoothAdapter?
        get() = context.getSystemService(BluetoothManager::class.java)?.adapter


    @Command
    fun capabilities(invoke: Invoke) = command(invoke) {
        val current = adapter
        if (current != null && context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) !=
            PackageManager.PERMISSION_GRANTED
        ) throw SecurityException("Bluetooth access denied")
        mapOf("hasAdapter" to (current != null), "enabled" to (current?.state == BluetoothAdapter.STATE_ON))
    }

    private fun start(invoke: Invoke, session: Session) {
        // Register before dispatch so cancellation during startup can find the session.
        sessions[session.id] = session
        command(invoke) {
            session.scope.async {
                val current = adapter ?: throw BleError("NO_ADAPTER", "No BLE adapter")
                if (current.state != BluetoothAdapter.STATE_ON) {
                    throw BleError("DISABLED", "Bluetooth is turned off")
                }
                session.start()
            }.await()
        }
    }

    @Command
    fun startScan(invoke: Invoke) = start(invoke, ScanSession(invoke.parseArgs(ScanArgs::class.java)))

    @Command
    fun startPeripheral(invoke: Invoke) = start(invoke, ServerSession(invoke.parseArgs(PeripheralArgs::class.java)))

    @Command
    fun connect(invoke: Invoke) = start(invoke, ConnectionSession(invoke.parseArgs(ConnectArgs::class.java)))

    @Command
    fun sendData(invoke: Invoke) = command(invoke) {
        val args = invoke.parseArgs(SendDataArgs::class.java)
        val session = sessions[args.sessionId()] ?: throw Disconnected()
        val data = args.data.toBleBytes()
        session.scope.async { session.send(data) }.await()
    }

    @Command
    fun stop(invoke: Invoke) = command(invoke) {
        release(invoke.parseArgs(SessionArgs::class.java).sessionId())
    }

    private suspend fun release(id: Long, notify: Boolean = false) {
        val session = sessions[id] ?: return
        if (notify) session.emit("stopped")
        session.cleanup.await()
    }

    private suspend fun resetAll(notify: Boolean) {
        for (id in sessions.keys.toList()) {
            try {
                release(id, notify)
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                Log.w("BlePlugin", "BLE cleanup failed for $id", error)
            }
        }
    }

    override fun onDestroy(activity: AppCompatActivity) {
        if (activity !== this.activity) return
        runCatching { context.unregisterReceiver(receiver) }
        runBlocking { withTimeoutOrNull(2_000) { resetAll(notify = false) } }
        if (centralManager.isInitialized()) central.close()
        pluginScope.cancel()
    }

    private inner class ScanSession(args: ScanArgs) : Session(args.sessionId()) {
        private val filters = args.serviceUuids.map { Uuid.parse(it) }

        override suspend fun start() {
            observe {
                central.scan(timeout = Duration.INFINITE) {
                    if (filters.isNotEmpty()) Any { filters.forEach { ServiceUuid(it) } }
                }.collect { result ->
                    val ad = result.advertisingData
                    emit(mapOf("scan" to mapOf(
                        "address" to result.peripheral.identifier,
                        "name" to (ad.name ?: result.peripheral.name),
                        "rssi" to result.rssi,
                        "serviceUuids" to ad.serviceUuids.map { it.toString() },
                        "serviceData" to ad.serviceData.mapKeys { it.key.toString() }.mapValues { it.value.toU8List() }
                    )))
                }
            }
        }
    }

    private inner class ServerSession(args: PeripheralArgs) : Session(args.sessionId()) {
        private lateinit var local: LocalServer
        private val serviceUuid = Uuid.parse(args.serviceUuid)
        private val writeUuid = Uuid.parse(args.writeCharUuid)
        private val indicateUuid = Uuid.parse(args.indicateCharUuid)
        private val serviceData = args.serviceData.map { (uuid, data) -> Uuid.parse(uuid) to data.toBleBytes() }
        private var client: String? = null
        private var subscribed = false

        private fun peripheral(event: Any) = emit(mapOf("peripheral" to event))

        private fun syncClient(address: String?, didSubscribe: Boolean) {
            if (client != address) {
                if (client != null) peripheral("disconnected")
                client = address
                subscribed = false
                if (address != null) peripheral("connected")
            }
            if (didSubscribe && !subscribed) peripheral("subscribed")
            subscribed = didSubscribe
        }

        override suspend fun start() {
            val ready = CompletableDeferred<Unit>()
            local = LocalServer.Factory.native(environment, scope)
            val service = local.setup {
                Service(serviceUuid) {
                    Characteristic(writeUuid, CharacteristicProperty.WRITE, GattPermission.WRITE)
                    Characteristic(indicateUuid, CharacteristicProperty.INDICATE)
                }
            }.single()
            val rx = service.characteristics.first { it.uuid == writeUuid }
            val tx = service.characteristics.first { it.uuid == indicateUuid }

            // Both the Nordic state flows and the write handler may observe a new client first.
            fun sync() {
                val connected = local.connectedClients.value.singleOrNull()?.address
                syncClient(connected, tx.subscribers.value.any { it.identifier == connected })
            }
            rx.onWrite {
                synchronized(this@ServerSession) {
                    sync()
                    if (!responseNeeded || client.identifier != this@ServerSession.client) {
                        WriteResponse.Failure(OperationStatus.WriteNotPermitted)
                    } else {
                        peripheral(mapOf("write" to value.toU8List()))
                        WriteResponse.Success
                    }
                }
            }
            observe {
                combine(local.connectedClients, tx.subscribers) { clients, _ -> clients }.collect {
                    if (it.size > 1) throw Disconnected()
                    synchronized(this@ServerSession) { sync() }
                }
            }

            observe(ready) {
                BluetoothLeAdvertiser.Factory.native(environment).advertise(
                    connectable = true,
                    payload = AdvertisingPayload(
                        advertisingData = { ServiceUuid(serviceUuid) },
                        scanResponse = {
                            serviceData.forEach { (uuid, data) -> ServiceData(uuid, data) }
                        },
                    ),
                ) { ready.complete(Unit) }
            }
            ready.await()
        }

        override suspend fun send(data: ByteArray) {
            val address = synchronized(this) { client } ?: throw Disconnected()
            val tx = local.services(address).value.singleOrNull()?.characteristics
                ?.firstOrNull { it.uuid == indicateUuid } ?: throw Disconnected()
            if (tx.subscribers.value.isEmpty()) throw Disconnected()
            tx.update(data)
        }

        override suspend fun stop() {
            if (::local.isInitialized) local.close()
        }
    }

    private inner class ConnectionSession(args: ConnectArgs) : Session(args.sessionId()) {
        private lateinit var peer: Peripheral
        private lateinit var writeChar: RemoteCharacteristic
        private val address = args.address
        private val serviceUuid = Uuid.parse(args.serviceUuid)
        private val writeUuid = Uuid.parse(args.writeCharUuid)
        private val indicateUuid = Uuid.parse(args.indicateCharUuid)

        override suspend fun start(): Any {
            peer = central.getPeripheralById(address)
                ?: throw BleError("PEER_NOT_FOUND", "BLE peripheral not found: $address")
            central.connect(peer, CentralManager.ConnectionOptions.Direct(retry = 0))
            observe { peer.state.first { it is ConnectionState.Disconnected } }

            val services = peer.services(listOf(serviceUuid)).first {
                it is RemoteServices.Discovered || it is RemoteServices.Failed
            }
            if (services is RemoteServices.Failed) error("BLE service discovery failed: ${services.reason}")
            val service = (services as RemoteServices.Discovered).services.firstOrNull { it.uuid == serviceUuid }
                ?: error("BLE service not found: $serviceUuid")

            writeChar = service.characteristics.firstOrNull { it.uuid == writeUuid }
                ?: error("BLE write characteristic not found: $writeUuid")
            val indicateChar = service.characteristics.firstOrNull { it.uuid == indicateUuid }
                ?: error("BLE indication characteristic not found: $indicateUuid")
            val ready = CompletableDeferred<Unit>()
            observe(ready) {
                indicateChar.subscribe { ready.complete(Unit) }.collect {
                    emit(mapOf("indication" to it.toU8List()))
                }
            }
            ready.await()
            return peer.mtu.value ?: throw Disconnected()
        }

        override suspend fun send(data: ByteArray) {
            writeChar.write(data, WriteType.WITH_RESPONSE)
        }

        override suspend fun stop() {
            if (::peer.isInitialized) peer.disconnect()
        }
    }
}
