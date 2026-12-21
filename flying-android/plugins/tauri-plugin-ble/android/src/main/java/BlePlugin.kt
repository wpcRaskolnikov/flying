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
import androidx.activity.result.ActivityResult
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.Plugin
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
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
import no.nordicsemi.kotlin.ble.server.android.Client
import no.nordicsemi.kotlin.ble.server.android.LocalServer
import no.nordicsemi.kotlin.ble.server.android.native
import java.util.concurrent.ConcurrentHashMap
import kotlin.time.Duration
import kotlin.uuid.Uuid

private const val TAG = "BlePlugin"

@InvokeArg
open class TaskArgs {
    var id: Long? = null
    fun taskId(): Long = requireNotNull(id) { "id is required" }
}

@InvokeArg
class ScanArgs : TaskArgs() {
    lateinit var serviceUuids: List<String>
}

@InvokeArg
open class GattArgs : TaskArgs() {
    lateinit var serviceUuid: String
    lateinit var writeCharUuid: String
    lateinit var indicateCharUuid: String
}

@InvokeArg
class PeripheralArgs : GattArgs() {
    lateinit var serviceData: Map<String, ByteArray>
}

@InvokeArg
class ConnectArgs : GattArgs() {
    lateinit var address: String
}

@InvokeArg
class SendDataArgs : TaskArgs() {
    lateinit var data: ByteArray
}

private fun ByteArray.toU8Array(): IntArray =
    IntArray(size) { index -> this[index].toUByte().toInt() }

private class BleError(val code: String, message: String) : Exception(message)
private class Disconnected : Exception("BLE connection closed")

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
    private val environment by lazy {
        NativeAndroidEnvironment.getInstance(context, isNeverForLocationFlagSet = true)
    }
    private val central = lazy { CentralManager.Factory.native(environment, pluginScope) }

    private val tasks = ConcurrentHashMap<Long, Task>()

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != BluetoothAdapter.ACTION_STATE_CHANGED) return

            if (intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, -1) != BluetoothAdapter.STATE_OFF) return

            val taskIds = tasks.keys.toMutableList()
            if (taskIds.isNotEmpty()) pluginScope.launch { releaseTasks(notify = true, taskIds = taskIds) }
        }
    }

    init {
        ContextCompat.registerReceiver(
            context,
            stateReceiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_EXPORTED
        )
    }

    private abstract inner class Task(val id: Long) {
        val job = SupervisorJob(pluginScope.coroutineContext.job)
        val scope = CoroutineScope(pluginScope.coroutineContext + job)

        val cleanup: Deferred<Unit> by lazy {
            pluginScope.async {
                withContext(NonCancellable) {
                    try {
                        job.cancelAndJoin()
                        stop()
                    } finally {
                        tasks.remove(id, this@Task)
                    }
                }
            }
        }

        fun emit(event: Any) = triggerObject("ble", mapOf("id" to id, "event" to event))

        private fun requestStop() {
            pluginScope.launch { releaseTasks(notify = true, taskIds = listOf(id)) }
            scope.cancel()
        }

        // Normal completion means closure. Startup failures go to ready for start() to clean up;
        // other failures request task shutdown. Cancellation propagates normally.
        fun observe(ready: CompletableDeferred<Unit>? = null, block: suspend () -> Unit) {
            scope.launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    block()
                    throw Disconnected()
                } catch (error: CancellationException) {
                    ready?.cancel(error)
                    throw error
                } catch (error: Exception) {
                    val reportedToStartup = ready?.completeExceptionally(error) == true
                    if (!reportedToStartup) {
                        if (error !is Disconnected) Log.w(TAG, "BLE task $id stopped", error)
                        requestStop()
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

    private var enableRequest: Invoke? = null

    @Command
    fun requestEnable(invoke: Invoke) {
        activity.runOnUiThread {
            if (enableRequest != null || activity.isFinishing || activity.isDestroyed) {
                invoke.reject("Cannot request Bluetooth enablement now", "PLATFORM")
                return@runOnUiThread
            }
            enableRequest = invoke
            try {
                val intent = Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE)
                startActivityForResult(invoke, intent, ::onEnableResult.name)
            } catch (error: RuntimeException) {
                enableRequest = null
                val code = if (error is SecurityException) "PERMISSION_DENIED" else "PLATFORM"
                invoke.reject(error.message ?: "Could not request Bluetooth activation", code)
            }
        }
    }

    @ActivityCallback
    private fun onEnableResult(invoke: Invoke, result: ActivityResult) {
        if (enableRequest !== invoke) return
        enableRequest = null
        command(invoke) {
            result.resultCode == Activity.RESULT_OK && adapter?.state == BluetoothAdapter.STATE_ON
        }
    }

    private fun start(invoke: Invoke, task: Task) {
        // Register before dispatch so cancellation during startup can find the task.
        tasks[task.id] = task
        command(invoke) {
            try {
                task.scope.async {
                    val current = adapter ?: throw BleError("NO_ADAPTER", "No BLE adapter")
                    if (current.state != BluetoothAdapter.STATE_ON) {
                        throw BleError("DISABLED", "Bluetooth is turned off")
                    }
                    task.start()
                }.await()
            } catch (error: Exception) {
                try {
                    // Cleanup joins the task job, so wait outside the task's own scope.
                    withContext(NonCancellable) {
                        task.cleanup.await()
                    }
                } catch (cleanupError: Exception) {
                    Log.w(TAG, "BLE cleanup failed after startup failure for ${task.id}", cleanupError)
                }
                throw error
            }
        }
    }

    @Command
    fun startScan(invoke: Invoke) = start(invoke, ScanTask(invoke.parseArgs(ScanArgs::class.java)))

    @Command
    fun startPeripheral(invoke: Invoke) = start(invoke, PeripheralTask(invoke.parseArgs(PeripheralArgs::class.java)))

    @Command
    fun connect(invoke: Invoke) = start(invoke, ConnectionTask(invoke.parseArgs(ConnectArgs::class.java)))

    @Command
    fun sendData(invoke: Invoke) = command(invoke) {
        val args = invoke.parseArgs(SendDataArgs::class.java)
        val task = tasks[args.taskId()] ?: throw Disconnected()
        task.scope.async { task.send(args.data) }.await()
    }

    @Command
    fun stop(invoke: Invoke) = command(invoke) {
        release(invoke.parseArgs(TaskArgs::class.java).taskId())
    }

    private suspend fun release(id: Long, notify: Boolean = false) {
        val task = tasks[id] ?: return
        try {
            if (notify) task.emit("stopped")
        } finally {
            task.cleanup.await()
        }
    }

    private suspend fun releaseTasks(notify: Boolean, taskIds: List<Long> = tasks.keys.toMutableList()) {
        for (id in taskIds) {
            try {
                release(id, notify)
            } catch (error: CancellationException) {
                throw error
            } catch (error: Exception) {
                Log.w(TAG, "BLE cleanup failed for $id", error)
            }
        }
    }

    override fun onDestroy(activity: AppCompatActivity) {
        if (activity !== this.activity) return
        enableRequest?.reject("Activity destroyed", "PLATFORM")
        enableRequest = null
        runCatching { context.unregisterReceiver(stateReceiver) }
        runBlocking {
            withTimeoutOrNull(timeMillis = 2_000) {
                releaseTasks(notify = false)
            }
        }
        if (central.isInitialized()) central.value.close()
        pluginScope.cancel()
    }

    private inner class ScanTask(args: ScanArgs) : Task(args.taskId()) {
        private val filters = args.serviceUuids.map { Uuid.parse(it) }

        override suspend fun start() {
            observe {
                central.value.scan(timeout = Duration.INFINITE) {
                    if (filters.isNotEmpty()) Any { filters.forEach { ServiceUuid(it) } }
                }.collect { result ->
                    val ad = result.advertisingData
                    val payload = mapOf(
                        "address" to result.peripheral.identifier,
                        "name" to (ad.name ?: result.peripheral.name),
                        "rssi" to result.rssi,
                        "serviceUuids" to ad.serviceUuids.map { it.toString() },
                        "serviceData" to ad.serviceData.entries.associate { (uuid, data) ->
                            uuid.toString() to data.toU8Array()
                        },
                    )
                    emit(mapOf("scan" to payload))
                }
            }
        }
    }

    private inner class PeripheralTask(args: PeripheralArgs) : Task(args.taskId()) {
        private lateinit var local: LocalServer
        private val serviceUuid = Uuid.parse(args.serviceUuid)
        private val writeUuid = Uuid.parse(args.writeCharUuid)
        private val indicateUuid = Uuid.parse(args.indicateCharUuid)
        private val serviceData = args.serviceData.map { (uuid, data) -> Uuid.parse(uuid) to data }
        private var clientAddress: String? = null
        private var subscribed = false

        private fun peripheral(event: Any) = emit(mapOf("peripheral" to event))

        private fun syncClient(address: String?, isSubscribed: Boolean) {
            if (clientAddress != address) {
                if (clientAddress != null) peripheral("disconnected")
                clientAddress = address
                subscribed = false
                if (address != null) peripheral("connected")
            }
            if (isSubscribed && !subscribed) peripheral("subscribed")
            subscribed = isSubscribed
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
            fun sync(): Client? {
                val connected = local.connectedClients.value.singleOrNull()
                syncClient(connected?.address, tx.subscribers.value.any { it.identifier == connected?.address })
                return connected
            }
            rx.onWrite {
                synchronized(this@PeripheralTask) {
                    val connected = sync()
                    if (!responseNeeded || connected == null || client.identifier != connected.address) {
                        WriteResponse.Failure(OperationStatus.WriteNotPermitted)
                    } else {
                        // MTU negotiation may finish after the connection event.
                        val write = mapOf("data" to value.toU8Array(), "mtu" to connected.mtu.value)
                        peripheral(mapOf("write" to write))
                        WriteResponse.Success
                    }
                }
            }
            observe {
                combine(local.connectedClients, tx.subscribers) { clients, _ -> clients }.collect {
                    if (it.size > 1) throw Disconnected()
                    synchronized(this@PeripheralTask) { sync() }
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
            val address = synchronized(this) { clientAddress } ?: throw Disconnected()
            val tx = local.services(address).value.singleOrNull()?.characteristics
                ?.firstOrNull { it.uuid == indicateUuid } ?: throw Disconnected()
            if (tx.subscribers.value.isEmpty()) throw Disconnected()
            tx.update(data)
        }

        override suspend fun stop() {
            if (::local.isInitialized) local.close()
        }
    }

    private inner class ConnectionTask(args: ConnectArgs) : Task(args.taskId()) {
        private lateinit var peer: Peripheral
        private lateinit var writeChar: RemoteCharacteristic
        private val address = args.address
        private val serviceUuid = Uuid.parse(args.serviceUuid)
        private val writeUuid = Uuid.parse(args.writeCharUuid)
        private val indicateUuid = Uuid.parse(args.indicateCharUuid)

        override suspend fun start(): Any {
            val manager = central.value
            peer = manager.getPeripheralById(address)
                ?: throw BleError("PEER_NOT_FOUND", "BLE peripheral not found: $address")
            manager.connect(peer, CentralManager.ConnectionOptions.Direct(retry = 0))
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
                    emit(mapOf("indication" to it.toU8Array()))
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
