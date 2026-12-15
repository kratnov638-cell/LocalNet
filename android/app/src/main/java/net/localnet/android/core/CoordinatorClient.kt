package net.localnet.android.core

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal data class CoordinatorAddress(val endpoint: InetSocketAddress) {
    companion object {
        fun parse(value: String): CoordinatorAddress? {
            val host = value.substringBeforeLast(':', "")
            val fields = host.split('.')
            val port = value.substringAfterLast(':', "").toIntOrNull() ?: return null
            if (fields.size != 4 || port !in 1..65535) return null
            val bytes = ByteArray(4)
            fields.forEachIndexed { index, octet ->
                if (octet.length !in 1..3 || octet.any { it !in '0'..'9' }) return null
                val number = octet.toInt()
                if (number !in 0..255) return null
                bytes[index] = number.toByte()
            }
            val address = InetAddress.getByAddress(bytes) as Inet4Address
            return if (usablePeerAddress(address)) CoordinatorAddress(InetSocketAddress(address, port)) else null
        }
    }
}

internal fun usablePeerAddress(ip: Inet4Address): Boolean {
    val first = ip.address[0].toInt() and 255
    return first in 1..223 && !ip.isAnyLocalAddress && !ip.isLinkLocalAddress && !ip.isMulticastAddress
}

internal object CoordinatorClient {
    internal const val SIZE = 88
    private val MAGIC = byteArrayOf(76, 78, 67, 1)
    private val DOMAIN = "localnet-rendezvous-frame-v1".toByteArray(Charsets.US_ASCII)
    private val RANDOM = SecureRandom()
    private const val PHONE = 1

    fun token(value: String): ByteArray? {
        if (value.length != 64 || value.any { it !in '0'..'9' && it.lowercaseChar() !in 'a'..'f' }) return null
        return ByteArray(32) { value.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
            .takeIf { bytes -> bytes.any { it != 0.toByte() } }
    }

    internal fun frame(operation: Int, nonce: ByteArray, token: ByteArray, field: ByteArray = ByteArray(32)): ByteArray {
        require(nonce.size == 16 && field.size == 32)
        val packet = ByteArray(SIZE)
        MAGIC.copyInto(packet)
        packet[4] = operation.toByte()
        packet[5] = PHONE.toByte()
        nonce.copyInto(packet, 8)
        field.copyInto(packet, 24)
        mac(packet, token).copyInto(packet, 56)
        return packet
    }

    private fun mac(packet: ByteArray, key: ByteArray): ByteArray {
        val hmac = Mac.getInstance("HmacSHA256")
        hmac.init(SecretKeySpec(key, "HmacSHA256"))
        hmac.update(DOMAIN)
        hmac.update(packet, 0, 56)
        return hmac.doFinal()
    }

    private fun valid(packet: ByteArray, operation: Int, nonce: ByteArray, key: ByteArray): Boolean =
        packet.copyOfRange(0, 4).contentEquals(MAGIC) && packet[4].toInt() == operation &&
            packet[5].toInt() == PHONE && packet[6] == 0.toByte() && packet[7] == 0.toByte() &&
            packet.copyOfRange(8, 24).contentEquals(nonce) &&
            MessageDigest.isEqual(mac(packet, key), packet.copyOfRange(56, SIZE))

    fun exchange(socket: DatagramSocket, server: CoordinatorAddress, token: ByteArray): InetSocketAddress {
        val before = socket.soTimeout
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(4)
        try {
            while (System.nanoTime() < deadline) {
                if (Thread.currentThread().isInterrupted) throw InterruptedException()
                val nonce = ByteArray(16).also(RANDOM::nextBytes)
                val attempt = minOf(deadline, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(500))
                try {
                    val challenge = request(socket, server.endpoint, token, nonce, frame(1, nonce, token), 2, attempt)
                    val response = request(socket, server.endpoint, token, nonce,
                        frame(3, nonce, token, challenge.copyOfRange(24, 56)), 4, attempt)
                    val ip = InetAddress.getByAddress(response.copyOfRange(24, 28)) as Inet4Address
                    val port = ((response[28].toInt() and 255) shl 8) or (response[29].toInt() and 255)
                    if (port != 0 && usablePeerAddress(ip)) {
                        val peer = InetSocketAddress(ip, port)
                        if (peer != server.endpoint) return peer
                    }
                } catch (_: SocketTimeoutException) {
                    // A lost datagram does not reuse a previous nonce or cookie.
                }
                Thread.sleep(150)
            }
        } finally {
            if (!socket.isClosed) socket.soTimeout = before
        }
        throw IOException("Координатор LocalNet не нашёл доступного адреса ПК")
    }

    private fun request(socket: DatagramSocket, server: InetSocketAddress, key: ByteArray,
        nonce: ByteArray, outgoing: ByteArray, operation: Int, deadline: Long): ByteArray {
        socket.send(DatagramPacket(outgoing, outgoing.size, server))
        val incoming = ByteArray(SIZE + 1)
        val packet = DatagramPacket(incoming, incoming.size)
        while (true) {
            val remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
            if (remaining <= 0) throw SocketTimeoutException()
            socket.soTimeout = remaining.toInt()
            packet.length = incoming.size
            socket.receive(packet)
            if (packet.socketAddress == server && packet.length == SIZE && valid(incoming, operation, nonce, key)) {
                return incoming.copyOf(SIZE)
            }
        }
    }
}
