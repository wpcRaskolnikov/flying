package com.plugin.ble

import org.junit.Assert.assertEquals
import org.junit.Test

class BleProtocolTest {
    @Test
    fun usesSimpleDroidBlePayloadSizeWithoutSubtractingAttHeaderTwice() {
        assertEquals(20, BleProtocol.writeChunkSize(0))
        assertEquals(20, BleProtocol.writeChunkSize(20))
        assertEquals(97, BleProtocol.writeChunkSize(97))
        assertEquals(180, BleProtocol.writeChunkSize(514))
    }

    @Test
    fun expiresPartialHeadersAndBodiesAfterAnIdleGap() {
        for (partial in listOf(byteArrayOf(10), byteArrayOf(10, 0, 1))) {
            var now = 0L
            val assembler = FrameAssembler { now }
            assertEquals(null, assembler.push(partial))
            now += 5_000_000_000L
            assertEquals("next", assembler.push(BleProtocol.encodeFrame("next")))
        }
    }

    @Test
    fun progressRefreshesFrameIdleDeadline() {
        var now = 0L
        val assembler = FrameAssembler { now }
        val frame = BleProtocol.encodeFrame("test")
        assertEquals(null, assembler.push(frame.copyOfRange(0, 2)))
        now += 4_000_000_000L
        assertEquals(null, assembler.push(frame.copyOfRange(2, 4)))
        now += 4_000_000_000L
        assertEquals("test", assembler.push(frame.copyOfRange(4, 6)))
    }

    @Test
    fun fragmentedWritesReassembleAcrossNegotiatedPayloadSizes() {
        val payload = "附近设备".repeat(60)
        for (mtu in listOf(20, 97, 514)) {
            val chunks = BleProtocol.chunkBytes(BleProtocol.encodeFrame(payload), BleProtocol.writeChunkSize(mtu))
            val assembler = FrameAssembler()
            assertEquals(listOf(payload), chunks.mapNotNull(assembler::push))
        }
    }
}
