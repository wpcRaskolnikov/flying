package com.plugin.ble

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

internal object BleProtocol {
    const val FLYING_SERVICE_UUID = "f1000001-466c-7969-6e67-41697244726f"
    const val FLYING_SIGNAL_CHAR_UUID = "f1000002-466c-7969-6e67-41697244726f"
    const val FLYING_RESPONSE_CHAR_UUID = "f1000003-466c-7969-6e67-41697244726f"
    const val FLYING_COMPANY_ID = 0xFFFF
    const val PROTOCOL_VERSION: Byte = 1
    const val MAX_FRAME_LEN = 16 * 1024
    const val MAX_GATT_READ_RESPONSE_LEN = 512
    const val DEFAULT_NOTIFY_CHUNK_SIZE = 180

    fun deviceKindToByte(kind: String?): Byte = when (kind?.lowercase()) {
        "desktop" -> 1
        "mobile" -> 2
        else -> 0
    }

    fun deviceKindFromByte(value: Byte): String = when (value.toInt() and 0xFF) {
        1 -> "desktop"
        2 -> "mobile"
        else -> "unknown"
    }

    /**
     * Compact 6-byte ManufacturerData payload:
     * `[0] = version (1)`, `[1..5] = 4-byte deviceId`, `[5] = deviceKind`.
     * Fits alongside a 128-bit Service UUID in Android's 31-byte legacy ADV packet.
     */
    fun encodeManufacturerData(deviceIdHex: String, deviceKind: String?): ByteArray {
        val idBytes = parseDeviceIdBytes(deviceIdHex)
        return byteArrayOf(
            PROTOCOL_VERSION,
            idBytes[0],
            idBytes[1],
            idBytes[2],
            idBytes[3],
            deviceKindToByte(deviceKind)
        )
    }

    fun decodeManufacturerData(bytes: ByteArray): Pair<String, String>? {
        if (bytes.size < 6 || bytes[0] != PROTOCOL_VERSION) {
            return null
        }
        val deviceId = String.format(
            "%02x%02x%02x%02x",
            bytes[1].toInt() and 0xFF,
            bytes[2].toInt() and 0xFF,
            bytes[3].toInt() and 0xFF,
            bytes[4].toInt() and 0xFF
        )
        val kind = deviceKindFromByte(bytes[5])
        return Pair(deviceId, kind)
    }

    fun fallbackDeviceIdFromAddress(bleAddress: String): String {
        var hash = 0x811c9dc5L
        for (ch in bleAddress.lowercase()) {
            if (ch == ':' || ch == '-') continue
            hash = hash xor (ch.code.toLong() and 0xFFL)
            hash = (hash * 0x01000193L) and 0xFFFFFFFFL
        }
        return String.format("%08x", hash)
    }

    private fun parseDeviceIdBytes(deviceIdHex: String): ByteArray {
        val cleaned = deviceIdHex.filter { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }.take(8)
        if (cleaned.length == 8) {
            try {
                val out = ByteArray(4)
                for (i in 0 until 4) {
                    out[i] = cleaned.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
                return out
            } catch (_: NumberFormatException) {
                // Fall through to hash fallback
            }
        }
        var hash = 0x811c9dc5L
        for (b in deviceIdHex.toByteArray(StandardCharsets.UTF_8)) {
            hash = hash xor (b.toLong() and 0xFFL)
            hash = (hash * 0x01000193L) and 0xFFFFFFFFL
        }
        return byteArrayOf(
            ((hash ushr 24) and 0xFF).toByte(),
            ((hash ushr 16) and 0xFF).toByte(),
            ((hash ushr 8) and 0xFF).toByte(),
            (hash and 0xFF).toByte()
        )
    }

    fun encodeFrame(payload: String): ByteArray {
        val bytes = payload.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size <= MAX_FRAME_LEN && bytes.size <= 0xFFFF) {
            "Frame payload too large: ${bytes.size} bytes"
        }
        val out = ByteArray(2 + bytes.size)
        out[0] = (bytes.size and 0xFF).toByte()
        out[1] = ((bytes.size ushr 8) and 0xFF).toByte()
        System.arraycopy(bytes, 0, out, 2, bytes.size)
        return out
    }

    fun decodeCompleteFrame(bytes: ByteArray): String? {
        if (bytes.isEmpty()) return null
        if (bytes.size < 2) {
            throw IllegalArgumentException("Truncated BLE frame header")
        }
        val expected = (bytes[0].toInt() and 0xFF) or ((bytes[1].toInt() and 0xFF) shl 8)
        if (expected == 0 || expected > MAX_FRAME_LEN) {
            throw IllegalArgumentException("Invalid BLE frame length: $expected")
        }
        if (bytes.size < 2 + expected) {
            throw IllegalArgumentException(
                "Incomplete BLE frame: got ${bytes.size - 2} bytes, expected $expected"
            )
        }
        return String(bytes.copyOfRange(2, 2 + expected), StandardCharsets.UTF_8)
    }

    // SimpleDroidBLE 1.4.0 reports the writable payload (ATT MTU minus 3), not the raw MTU.
    fun writeChunkSize(mtu: Int): Int = mtu.coerceIn(20, DEFAULT_NOTIFY_CHUNK_SIZE)

    fun chunkBytes(data: ByteArray, maxChunk: Int): List<ByteArray> {
        val size = maxOf(20, maxChunk)
        val chunks = mutableListOf<ByteArray>()
        var offset = 0
        while (offset < data.size) {
            val end = minOf(offset + size, data.size)
            chunks.add(data.copyOfRange(offset, end))
            offset = end
        }
        return chunks
    }
}

internal class FrameAssembler(private val nowNanos: () -> Long = System::nanoTime) {
    private val buffer = ByteArrayOutputStream()
    private var expectedLen: Int? = null
    private var lastChunkNanos = 0L

    private companion object {
        const val FRAME_IDLE_NANOS = 5_000_000_000L
    }

    @Synchronized
    fun reset() {
        buffer.reset()
        expectedLen = null
    }

    @Synchronized
    fun push(chunk: ByteArray): String? {
        if (chunk.isEmpty()) return null
        val now = nowNanos()
        if (buffer.size() > 0 && now - lastChunkNanos >= FRAME_IDLE_NANOS) reset()
        lastChunkNanos = now
        buffer.write(chunk)
        val raw = buffer.toByteArray()

        if (expectedLen == null) {
            if (raw.size < 2) return null
            val len = (raw[0].toInt() and 0xFF) or ((raw[1].toInt() and 0xFF) shl 8)
            if (len == 0 || len > BleProtocol.MAX_FRAME_LEN) {
                reset()
                throw IllegalArgumentException("Invalid BLE frame length: $len")
            }
            expectedLen = len
        }

        val expected = expectedLen!!
        if (raw.size < 2 + expected) {
            return null
        }

        val payloadBytes = raw.copyOfRange(2, 2 + expected)
        val remainder = if (raw.size > 2 + expected) raw.copyOfRange(2 + expected, raw.size) else ByteArray(0)
        buffer.reset()
        if (remainder.isNotEmpty()) {
            buffer.write(remainder)
        }
        expectedLen = null
        return String(payloadBytes, StandardCharsets.UTF_8)
    }
}
