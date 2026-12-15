package net.localnet.android.core

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** TLS carries opaque WireGuard datagrams; the server cannot decrypt WireGuard. */
class RelayBridge private constructor(
    private val tls: SSLSocket?,
    private val udp: DatagramSocket,
    private val incoming: DataInputStream?,
    private val outgoing: DataOutputStream?,
    private val http: RelayDatagrams? = null,
) : TunnelBridge {
    private val open = AtomicBoolean(true)
    private val targetPort = AtomicInteger(0)
    private val wireGuardPort = AtomicInteger(0)
    private val workers = mutableListOf<Thread>()
    override val isRelay = true
    val isOpen: Boolean get() = open.get()
    val usesWebSocket: Boolean get() = http is RelayWebSocket
    override val localEndpoint = EndpointCandidate(0, LOOPBACK, udp.localPort)

    override fun expectWireGuard(port: Int) {
        targetPort.set(port)
        wireGuardPort.set(port)
    }

    private fun start() {
        workers += Thread({
            val payload = ByteArray(MAX_DATAGRAM + 1)
            val packet = DatagramPacket(payload, payload.size)
            try {
                while (open.get()) {
                    packet.length = payload.size
                    udp.receive(packet)
                    if (packet.address != LOOPBACK || packet.length !in 1..MAX_DATAGRAM) continue
                    val required = wireGuardPort.get()
                    if (required != 0 && required != packet.port) continue
                    targetPort.set(packet.port)
                    send(payload, packet.length)
                }
            } catch (_: IOException) { close() }
        }, "LocalNet relay transmit")
        workers += Thread({
            val payload = ByteArray(MAX_DATAGRAM)
            try {
                while (open.get()) {
                    val size = if (http != null) {
                        http.receive(payload)
                    } else {
                        val input = requireNotNull(incoming)
                        val length = input.readUnsignedShort()
                        if (length == 0) continue
                        if (length > MAX_DATAGRAM) throw IOException("invalid relay frame")
                        input.readFully(payload, 0, length)
                        length
                    }
                    val target = targetPort.get()
                    if (target != 0) udp.send(DatagramPacket(payload, size, LOOPBACK, target))
                }
            } catch (_: IOException) { close() }
        }, "LocalNet relay receive")
        if (tls != null) workers += Thread({
            try {
                while (open.get()) {
                    Thread.sleep(20_000)
                    if (open.get()) send(ByteArray(0), 0)
                }
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            } catch (_: IOException) { close() }
        }, "LocalNet relay keepalive")
        workers.forEach { it.isDaemon = true }
        workers.forEach { it.start() }
    }

    @Synchronized private fun send(payload: ByteArray, size: Int) {
        if (http != null) {
            http.send(payload, size)
            return
        }
        val output = requireNotNull(outgoing)
        output.writeShort(size)
        output.write(payload, 0, size)
        output.flush()
    }

    override fun close() {
        if (!open.compareAndSet(true, false)) return
        udp.close()
        runCatching { tls?.close() }
        http?.close()
        workers.filter { it != Thread.currentThread() }.forEach { it.interrupt() }
    }

    companion object {
        const val MAX_DATAGRAM = 2048
        private val LOOPBACK = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)) as Inet4Address
        private val NAME = Regex("[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
        private val TOKEN = Regex("[0-9a-fA-F]{64}")

        fun validConfiguration(server: String, token: String): Boolean {
            return validTlsConfiguration(server, token) || (RelayHttp.isValid(server) && validToken(token))
        }

        fun validTlsConfiguration(server: String, token: String): Boolean {
            val host = server.substringBeforeLast(':', "")
            val port = server.substringAfterLast(':', "").toIntOrNull()
            return NAME.matches(host) && port != null && port in 1..65535 && validToken(token)
        }

        private fun validToken(token: String): Boolean = TOKEN.matches(token) && token.any { it != '0' }

        internal fun configuredRelay(server: String?, token: String?): (() -> RelayBridge)? {
            if (server == null || token == null || !validConfiguration(server, token)) return null
            return { connect(server, token) }
        }

        fun connect(server: String, token: String): RelayBridge {
            require(validConfiguration(server, token)) { "Некорректный адрес или токен реле" }
            if (RelayHttp.isValid(server)) {
                val http = try {
                    RelayWebSocket.connect(server, token)
                } catch (_: UnsupportedRelaySocket) {
                    RelayHttp.connect(server, token)
                }
                try {
                    val socket = DatagramSocket(InetSocketAddress(LOOPBACK, 0))
                    return RelayBridge(null, socket, null, null, http).also { it.start() }
                } catch (error: Exception) {
                    http.close()
                    throw error
                }
            }
            val host = server.substringBeforeLast(':')
            val port = server.substringAfterLast(':').toInt()
            val plain = Socket()
            var secure: SSLSocket? = null
            var udp: DatagramSocket? = null
            try {
                plain.connect(InetSocketAddress(host, port), 5_000)
                plain.soTimeout = 5_000
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val tls = factory.createSocket(plain, host, port, true) as SSLSocket
                secure = tls
                tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                tls.startHandshake()
                val output = DataOutputStream(tls.outputStream)
                val input = DataInputStream(tls.inputStream)
                output.write(byteArrayOf(76, 78, 82, 1))
                output.write(ByteArray(32) { token.substring(it * 2, it * 2 + 2).toInt(16).toByte() })
                output.flush()
                if (input.readUnsignedByte() != 1) throw IOException("Реле не подтвердило доступ")
                tls.soTimeout = 75_000
                val socket = DatagramSocket(InetSocketAddress(LOOPBACK, 0))
                udp = socket
                return RelayBridge(tls, socket, input, output).also { it.start() }
            } catch (error: Exception) {
                udp?.close()
                runCatching { secure?.close() ?: plain.close() }
                throw error
            }
        }
    }
}
