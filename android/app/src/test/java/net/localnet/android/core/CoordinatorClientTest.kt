package net.localnet.android.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class CoordinatorClientTest {
    private val loop = InetAddress.getByName("127.0.0.1")
    private fun socket() = DatagramSocket(InetSocketAddress(loop, 0)).also { it.soTimeout = 2_500 }
    private fun receive(s: DatagramSocket): DatagramPacket =
        DatagramPacket(ByteArray(256), 256).also(s::receive)
    private fun send(s: DatagramSocket, bytes: ByteArray, destination: InetSocketAddress) {
        s.send(DatagramPacket(bytes, bytes.size, destination))
    }

    @Test
    fun packetMatchesIndependentHmacVector() {
        val token = ByteArray(32).also { it[0] = 1 }
        val nonce = ByteArray(16).also { it[0] = 42 }
        val packet = CoordinatorClient.frame(1, nonce, token)
        assertEquals("4c4e4301010100002a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002120071768d980654a8445fcb90ab8abc1edae753d2f7d9b694aeb5fc32d5c94", packet.joinToString("") { "%02x".format(it) })
        assertNull(CoordinatorAddress.parse("https://127.0.0.1:8444"))
        assertNull(CoordinatorAddress.parse("224.0.0.1:8444"))
        assertNull(CoordinatorClient.token("0".repeat(64)))
        assertNotNull(CoordinatorAddress.parse("127.0.0.1:8444"))
    }

    @Test
    fun peerPayloadUsesTheExactSocketSeenByCoordinator() {
        val token = ByteArray(32).also { it[0] = 1 }
        socket().use { coordinator ->
            socket().use { peer ->
                socket().use { underlay ->
                    socket().use { wireGuard ->
                        val seen = AtomicReference<InetSocketAddress>()
                        val serverFailure = AtomicReference<Throwable?>()
                        val server = Thread {
                            try {
                                val hello = receive(coordinator)
                                val remote = hello.socketAddress as InetSocketAddress
                                seen.set(remote)
                                val nonce = hello.data.copyOfRange(8, 24)
                                val cookie = ByteArray(32) { 17 }
                                val wrong = token.copyOf().also { it[0] = 2 }
                                send(coordinator, CoordinatorClient.frame(2, nonce, wrong, cookie), remote)
                                send(coordinator, CoordinatorClient.frame(2, nonce, token, cookie), remote)
                                val confirmation = receive(coordinator)
                                assertEquals(remote, confirmation.socketAddress)
                                assertEquals(3, confirmation.data[4].toInt())
                                assertArrayEquals(cookie, confirmation.data.copyOfRange(24, 56))
                                val field = ByteArray(32)
                                loop.address.copyInto(field)
                                field[4] = (peer.localPort shr 8).toByte()
                                field[5] = peer.localPort.toByte()
                                send(coordinator, CoordinatorClient.frame(4, nonce, token, field), remote)
                            } catch (error: Throwable) {
                                serverFailure.set(error)
                            }
                        }.also { it.isDaemon = true; it.start() }
                        val observedPeer = CoordinatorClient.exchange(underlay,
                            CoordinatorAddress(coordinator.localSocketAddress as InetSocketAddress), token)
                        server.join(2_500)
                        serverFailure.get()?.let { throw AssertionError(it) }
                        coordinator.close()
                        DirectUdpBridge.openPeer(underlay, observedPeer).use { bridge ->
                            val poke = receive(peer)
                            assertEquals(seen.get(), poke.socketAddress)
                            assertArrayEquals(byteArrayOf(76, 78, 80, 1), poke.data.copyOf(poke.length))
                            bridge.expectWireGuard(wireGuard.localPort)
                            val out = byteArrayOf(4, 33, 99)
                            send(wireGuard, out, InetSocketAddress(loop, bridge.localEndpoint.port))
                            val arrived = receive(peer)
                            assertEquals(seen.get(), arrived.socketAddress)
                            assertArrayEquals(out, arrived.data.copyOf(arrived.length))
                            val back = byteArrayOf(4, 44, 99)
                            send(peer, back, seen.get())
                            val incoming = receive(wireGuard)
                            assertArrayEquals(back, incoming.data.copyOf(incoming.length))
                        }
                    }
                }
            }
        }
    }
}
