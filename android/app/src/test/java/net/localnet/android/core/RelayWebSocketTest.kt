package net.localnet.android.core

import java.util.concurrent.TimeUnit
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import okio.ByteString
import org.junit.Assert.*
import org.junit.Test

class RelayWebSocketTest {
    private val secret = "1a".repeat(32)

    private fun withTLS(block: (MockWebServer, okhttp3.OkHttpClient) -> Unit) {
        val cert = HeldCertificate.Builder().commonName("localhost").addSubjectAlternativeName("localhost").addSubjectAlternativeName("127.0.0.1").build()
        val server = HandshakeCertificates.Builder().heldCertificate(cert).build()
        val trust = HandshakeCertificates.Builder().addTrustedCertificate(cert.certificate).build()
        val client = RelayWebSocket.defaultClient.newBuilder().sslSocketFactory(trust.sslSocketFactory(), trust.trustManager).build()
        MockWebServer().use { edge ->
            edge.useHttps(server.sslSocketFactory(), false)
            edge.start()
            block(edge, client)
        }
    }

    @Test(timeout = 10000) fun sendsReceivesAndUsesOneAuthenticatedUpgrade() = withTLS { edge, client ->
        edge.enqueue(MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
            override fun onMessage(webSocket: WebSocket, bytes: ByteString) { webSocket.send(bytes) }
        }))
        RelayWebSocket.connect(edge.url("/").toString(), secret, client).use { relay ->
            val received = ByteArray(RelayBridge.MAX_DATAGRAM)
            for (i in 0 until 12) {
                val sent = ByteArray(1400) { (it + i).toByte() }
                relay.send(sent, sent.size)
                val n = relay.receive(received)
                assertEquals(sent.size, n)
                assertArrayEquals(sent, received.copyOf(n))
            }
            val req = requireNotNull(edge.takeRequest(1, TimeUnit.SECONDS))
            assertEquals("/localnet/v2/socket", req.path)
            assertEquals("Bearer $secret", req.getHeader("Authorization"))
            assertNull(req.getHeader("Origin"))
            assertEquals(1, edge.requestCount)
        }
    }

    @Test(timeout = 10000) fun distinguishesUnsupportedFromAuthorizationFailure() = withTLS { edge, client ->
        edge.enqueue(MockResponse().setResponseCode(404))
        edge.enqueue(MockResponse().setResponseCode(401))
        assertThrows(UnsupportedRelaySocket::class.java) {
            RelayWebSocket.connect(edge.url("/").toString(), secret, client).close()
        }
        val denied = assertThrows(java.io.IOException::class.java) {
            RelayWebSocket.connect(edge.url("/").toString(), secret, client).close()
        }
        assertFalse(denied is UnsupportedRelaySocket)
    }
}
