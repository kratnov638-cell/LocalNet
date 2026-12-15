package net.localnet.android.core

import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test

/** Opt-in test of Android/JVM against the packaged Go coordinator, not a mock. */
class PackagedCoordinatorTest {
    private val loop = InetAddress.getByName("127.0.0.1")
    private fun socket() = DatagramSocket(InetSocketAddress(loop, 0)).also { it.soTimeout = 2_500 }
    private fun receive(socket: DatagramSocket): DatagramPacket =
        DatagramPacket(ByteArray(512), 512).also(socket::receive)
    private fun send(socket: DatagramSocket, bytes: ByteArray, destination: InetSocketAddress) =
        socket.send(DatagramPacket(bytes, bytes.size, destination))

    @Test
    fun androidNegotiatesWithPackagedGoCoordinatorThenUsesDirectUdp() {
        val path = System.getenv("LOCALNET_TEST_COORD_EXE")
        assumeTrue("Set by scripts/test-localnet-path.ps1", !path.isNullOrBlank())
        val binary = File(requireNotNull(path)).canonicalFile
        require(binary.isFile)
        val random = SecureRandom()
        val hostKey = ByteArray(32).also(random::nextBytes)
        val phoneKey = ByteArray(32).also(random::nextBytes)
        val process = ProcessBuilder(binary.absolutePath, "-listen", "127.0.0.1:0")
            .redirectErrorStream(true).apply {
                environment()["LOCALNET_COORD_HOST_TOKEN"] = hostKey.hex()
                environment()["LOCALNET_COORD_PHONE_TOKEN"] = phoneKey.hex()
            }.start()
        try {
            val server = CoordinatorAddress(readAddress(process))
            val address = "127.0.0.1:" + server.endpoint.port
            val checker = ProcessBuilder(binary.absolutePath, "-check", address, "-role", "phone")
                .redirectErrorStream(true).apply {
                    environment()["LOCALNET_COORD_PHONE_TOKEN"] = phoneKey.hex()
                }.start()
            try {
                check(checker.waitFor(5, TimeUnit.SECONDS) && checker.exitValue() == 0)
                assertEquals("LOCALNET_COORDINATOR_UDP_OK", checker.inputStream.bufferedReader().readText().trim())
            } finally {
                if (checker.isAlive) checker.destroyForcibly()
            }
            socket().use { host ->
                socket().use { outer ->
                    socket().use { engine ->
                        publishHost(host, server.endpoint, hostKey, random)
                        val hostEndpoint = CoordinatorClient.exchange(outer, server, phoneKey)
                        assertEquals(host.localSocketAddress, hostEndpoint)
                        // No service traffic is needed after discovering the peer.
                        process.destroy()
                        check(process.waitFor(5, TimeUnit.SECONDS))
                        DirectUdpBridge.openPeer(outer, hostEndpoint).use { bridge ->
                            val poke = receive(host)
                            assertEquals(outer.localSocketAddress, poke.socketAddress)
                            bridge.expectWireGuard(engine.localPort)
                            val outbound = byteArrayOf(4, 23, 12)
                            send(engine, outbound, InetSocketAddress(loop, bridge.localEndpoint.port))
                            val arrived = receive(host)
                            assertEquals(outer.localSocketAddress, arrived.socketAddress)
                            assertArrayEquals(outbound, arrived.data.copyOf(arrived.length))
                            val reverse = byteArrayOf(4, 77, 42)
                            send(host, reverse, outer.localSocketAddress as InetSocketAddress)
                            val inbound = receive(engine)
                            assertArrayEquals(reverse, inbound.data.copyOf(inbound.length))
                        }
                    }
                }
            }
        } finally {
            if (process.isAlive) process.destroyForcibly().waitFor(5, TimeUnit.SECONDS)
            hostKey.fill(0)
            phoneKey.fill(0)
        }
    }

    private fun readAddress(process: Process): InetSocketAddress {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        val output = process.inputStream.bufferedReader()
        while (System.nanoTime() < deadline) {
            if (output.ready()) {
                val line = output.readLine().orEmpty()
                val port = Regex("127[.]0[.]0[.]1:([0-9]+)").find(line)?.groupValues?.get(1)?.toInt()
                if (port != null && port in 1..65535) return InetSocketAddress(loop, port)
            }
            if (!process.isAlive) break
            Thread.sleep(25)
        }
        error("Packaged Go coordinator did not start on IPv4 loopback")
    }

    // Only the test emulates the Windows role; the native Windows Bind
    // implementation is already exercised by its Go integration test.
    private fun publishHost(sock: DatagramSocket, server: InetSocketAddress, key: ByteArray, random: SecureRandom) {
        val nonce = ByteArray(16).also(random::nextBytes)
        fun hostPacket(op: Int, field: ByteArray): ByteArray =
            CoordinatorClient.frame(op, nonce, key, field).also {
                it[5] = 0
                val mac = Mac.getInstance("HmacSHA256")
                mac.init(SecretKeySpec(key, "HmacSHA256"))
                mac.update("localnet-rendezvous-frame-v1".toByteArray(Charsets.US_ASCII))
                mac.update(it, 0, 56)
                mac.doFinal().copyInto(it, 56)
            }
        send(sock, hostPacket(1, ByteArray(32)), server)
        val challenge = receive(sock)
        assertEquals(2, challenge.data[4].toInt())
        assertEquals(server, challenge.socketAddress)
        send(sock, hostPacket(3, challenge.data.copyOfRange(24,56)), server)
        val accepted = receive(sock)
        assertEquals(4, accepted.data[4].toInt())
        assertEquals(server, accepted.socketAddress)
    }

    private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }
}
