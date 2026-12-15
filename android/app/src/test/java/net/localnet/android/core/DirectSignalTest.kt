package net.localnet.android.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.Assert.*
import org.junit.Test

class DirectSignalTest {
    private val secret = "1b".repeat(32)
    private fun endpoint(value: String) = requireNotNull(CoordinatorAddress.parse(value)).endpoint
    private fun stunResponse(nonce: ByteArray, ip: Int, port: Int): ByteArray = ByteBuffer.allocate(32)
        .putShort(0x101).putShort(12).putInt(0x2112A442).put(nonce).putShort(0x20).putShort(8)
        .put(0).put(1).putShort((port xor 0x2112).toShort()).putInt(ip xor 0x2112A442).array()

    @Test fun verifiesStunTransactionAndRejectsInternalMappings() {
        val nonce = ByteArray(12) { it.toByte() }
        val bytes = stunResponse(nonce, 0x01020304, 22345)
        assertEquals(endpoint("1.2.3.4:22345"), DirectSignal.parseStun(bytes, bytes.size, nonce))
        assertNull(DirectSignal.parseStun(bytes, bytes.size, ByteArray(12)))
        assertNull(DirectSignal.parseStun(bytes, bytes.size - 1, nonce))
        val internal = stunResponse(nonce, 0x0a4d0001, 47989)
        assertNull(DirectSignal.parseStun(internal, internal.size, nonce))
        assertNull(DirectSignal.server("stun:100.64.1.1:3478"))
        assertNull(DirectSignal.server("stun:192.0.2.1:3478"))
    }

    @Test(timeout = 6000) fun discoversOnTheSocketThatRemainsOpenForPeerTraffic() {
        val loop = InetAddress.getByAddress(byteArrayOf(127,0,0,1))
        DatagramSocket(InetSocketAddress(loop,0)).use { stun ->
            stun.soTimeout = 2400
            DatagramSocket(InetSocketAddress(loop,0)).use { local ->
                val expectedPort = local.localPort
                val fixture = thread(isDaemon = true) {
                    val request = DatagramPacket(ByteArray(20),20)
                    stun.receive(request)
                    val reply = stunResponse(request.data.copyOfRange(8,20),0x01020304,request.port)
                    stun.send(DatagramPacket(reply,reply.size,request.socketAddress))
                    val next = DatagramPacket(ByteArray(10),10)
                    stun.receive(next)
                    stun.send(DatagramPacket(next.data,next.length,next.socketAddress))
                }
                val addr = InetSocketAddress(loop, stun.localPort)
                assertEquals(endpoint("1.2.3.4:" + expectedPort), DirectSignal.stunMapping(local, addr))
                val probe = byteArrayOf(9,8,7)
                local.send(DatagramPacket(probe,probe.size,addr))
                local.soTimeout = 1500
                val observed = DatagramPacket(ByteArray(10),10)
                local.receive(observed)
                assertArrayEquals(probe,observed.data.copyOf(observed.length))
                fixture.join(1500)
            }
        }
    }

    @Test(timeout = 10000) fun httpsSignalsAddressOnlyAndRejectsUnsafePeers() {
        val cert = HeldCertificate.Builder().commonName("localhost").addSubjectAlternativeName("localhost")
            .addSubjectAlternativeName("127.0.0.1").build()
        val server = HandshakeCertificates.Builder().heldCertificate(cert).build()
        val trust = HandshakeCertificates.Builder().addTrustedCertificate(cert.certificate).build()
        val client = RelayWebSocket.defaultClient.newBuilder().sslSocketFactory(trust.sslSocketFactory(), trust.trustManager).build()
        MockWebServer().use { edge ->
            edge.useHttps(server.sslSocketFactory(),false)
            edge.start()
            edge.enqueue(MockResponse().setResponseCode(204))
            edge.enqueue(MockResponse().setBody("4.3.2.1:2222"))
            edge.enqueue(MockResponse().setBody("10.77.0.1:47989"))
            edge.enqueue(MockResponse().setResponseCode(302).setHeader("Location", edge.url("/unexpected")))
            val origin = edge.url("/").toString()
            val local = endpoint("1.2.3.4:1111")
            assertNull(DirectSignal.exchange(origin, secret, local, client))
            assertEquals(endpoint("4.3.2.1:2222"),DirectSignal.exchange(origin, secret, local, client))
            assertThrows(java.io.IOException::class.java) { DirectSignal.exchange(origin, secret, local, client) }
            assertThrows(java.io.IOException::class.java) { DirectSignal.exchange(origin, secret, local, client) }
            val req = requireNotNull(edge.takeRequest(1,TimeUnit.SECONDS))
            assertEquals("/localnet/v3/direct",req.path)
            assertEquals("Bearer $secret",req.getHeader("Authorization"))
            assertEquals("1.2.3.4:1111",req.body.readUtf8())
            assertEquals(4,edge.requestCount)
        }
    }
}
