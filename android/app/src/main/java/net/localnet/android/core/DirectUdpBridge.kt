package net.localnet.android.core

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

interface TunnelBridge : AutoCloseable {
    val localEndpoint: EndpointCandidate
    val isRelay: Boolean
    fun expectWireGuard(port: Int)
}

/** The socket used to discover the mapping becomes the peer socket.
 *  The Internet never sees the loopback port of the WireGuard engine. */
internal class DirectUdpBridge private constructor(
    private val outer: DatagramSocket,
    private val local: DatagramSocket,
    private val peer: InetSocketAddress,
) : TunnelBridge {
    private val open = AtomicBoolean(true)
    private val latestSource = AtomicInteger()
    private val wireGuardSource = AtomicInteger()
    override val localEndpoint = EndpointCandidate(0, LOOPBACK, local.localPort)
    override val isRelay = false
    override fun expectWireGuard(port: Int) {
        latestSource.set(port)
        wireGuardSource.set(port)
    }
    private fun pump(socket: DatagramSocket, send: (DatagramPacket) -> Unit): Thread = Thread({
        val bytes = ByteArray(MAX + 1)
        val packet = DatagramPacket(bytes, bytes.size)
        try {
            while (open.get()) {
                packet.length = bytes.size
                socket.receive(packet)
                if (packet.length in 1..MAX) send(packet)
            }
        } catch (_: IOException) {
            close()
        }
    }, "LocalNet direct UDP path").also { it.isDaemon = true }

    private fun start() {
        val outbound = pump(local) { packet ->
            val required = wireGuardSource.get()
            if (packet.address == LOOPBACK && (required == 0 || required == packet.port)) {
                latestSource.set(packet.port)
                outer.send(DatagramPacket(packet.data, packet.length, peer))
            }
        }
        val inbound = pump(outer) { packet ->
            if (packet.socketAddress == peer && !(packet.length == POKE.size &&
                    packet.data.copyOfRange(0, POKE.size).contentEquals(POKE))) {
                val port = latestSource.get()
                if (port != 0) local.send(DatagramPacket(packet.data, packet.length, LOOPBACK, port))
            }
        }
        outbound.start()
        inbound.start()
    }
    override fun close() {
        if (!open.compareAndSet(true, false)) return
        local.close()
        outer.close()
    }

    companion object {
        private const val MAX = 2048
        private val LOOPBACK = InetAddress.getByAddress(byteArrayOf(127,0,0,1)) as Inet4Address
        private val POKE = byteArrayOf(76,78,80,1)

        fun dial(server: CoordinatorAddress, token: ByteArray, overlayHost: Inet4Address): DirectUdpBridge {
            val outer = DatagramSocket()
            try {
                val peer = CoordinatorClient.exchange(outer, server, token)
                // Never route transport into our own VPN's only AllowedIP.
                if (peer.address == overlayHost || peer.address.isLoopbackAddress) {
                    throw IOException("Координатор вернул недоступный адрес ПК")
                }
                return openPeer(outer, peer)
            } catch (error: Exception) {
                outer.close()
                throw error
            }
        }

        internal fun openPeer(outer: DatagramSocket, peer: InetSocketAddress): DirectUdpBridge {
            outer.connect(peer)
            // Starts the outbound mapping. The authenticated QR / WireGuard
            // retry traffic then supplies further probes from this same port.
            outer.send(DatagramPacket(POKE, POKE.size, peer))
            val local = DatagramSocket(InetSocketAddress(LOOPBACK, 0))
            return DirectUdpBridge(outer, local, peer).also { it.start() }
        }
    }
}
