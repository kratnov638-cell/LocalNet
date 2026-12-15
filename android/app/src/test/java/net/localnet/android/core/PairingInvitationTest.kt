package net.localnet.android.core

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingInvitationTest {
    private fun goldenCode(): String = PairingInvitation.SHARE_PREFIX +
        javaClass.classLoader!!.getResourceAsStream("pairing-invitation-v2.golden.hex")!!
            .bufferedReader().use { it.readText().trim() }

    @Test
    fun parsesRustGoldenInvitationAndRoundTripsExactly() {
        val code = goldenCode()
        val bytes = code.removePrefix(PairingInvitation.SHARE_PREFIX).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val expiry = ByteBuffer.wrap(bytes, 78, 8).order(ByteOrder.BIG_ENDIAN).long
        val invitation = PairingInvitation.parseShareCode(code, expiry - 900)

        assertEquals("10.203.0.0", invitation.overlayNetwork.hostAddress)
        assertEquals(24, invitation.prefixLength)
        assertEquals("10.203.0.2", invitation.overlayAddress.hostAddress)
        assertEquals(2, invitation.candidates.size)
        assertEquals("192.168.10.25", invitation.candidates[0].address.hostAddress)
        assertEquals(51820, invitation.candidates[0].port)
        assertEquals(code, invitation.shareCode())
    }

    @Test
    fun rejectsExpiredInvitation() {
        val code = goldenCode()
        val bytes = code.removePrefix(PairingInvitation.SHARE_PREFIX).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val expiry = ByteBuffer.wrap(bytes, 78, 8).order(ByteOrder.BIG_ENDIAN).long
        try {
            PairingInvitation.parseShareCode(code, expiry)
            throw AssertionError("expired invitation was accepted")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("истекло"))
        }
    }

    @Test
    fun allocatesDifferentUsableAddressWithinHostPrefix() {
        val code = goldenCode()
        val bytes = code.removePrefix(PairingInvitation.SHARE_PREFIX).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val expiry = ByteBuffer.wrap(bytes, 78, 8).order(ByteOrder.BIG_ENDIAN).long
        val invitation = PairingInvitation.parseShareCode(code, expiry - 900)
        val allocated = PairingInvitation.allocateLocalAddress(invitation)

        assertEquals("10.203.0.1", allocated.hostAddress)
        assertFalse(allocated == invitation.overlayAddress)
    }

    @Test
    fun createsReciprocalInvitationWithTheSameNetworkAndNewDeviceIdentity() {
        val code = goldenCode()
        val bytes = code.removePrefix(PairingInvitation.SHARE_PREFIX).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val expiry = ByteBuffer.wrap(bytes, 78, 8).order(ByteOrder.BIG_ENDIAN).long
        val host = PairingInvitation.parseShareCode(code, expiry - 900)
        val localAddress = PairingInvitation.allocateLocalAddress(host)
        val deviceId = ByteArray(16) { (it + 1).toByte() }
        val publicKey = ByteArray(32) { (it + 2).toByte() }
        val localCandidate = EndpointCandidate(0, InetAddress.getByName("192.168.10.40") as java.net.Inet4Address, 51820)
        val local = PairingInvitation.createLocal(host, deviceId, publicKey, localAddress, listOf(localCandidate), expiry - 900)
        val decoded = PairingInvitation.parseShareCode(local.shareCode(), expiry - 900)

        assertTrue(host.networkId.contentEquals(decoded.networkId))
        assertEquals("10.203.0.1", decoded.overlayAddress.hostAddress)
        assertTrue(deviceId.contentEquals(decoded.deviceId))
        assertEquals(1, decoded.candidates.size)
    }
}
