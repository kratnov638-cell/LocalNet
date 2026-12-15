package net.localnet.android.core

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.TimeUnit
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

/** The HTTPS origin only swaps candidate addresses; WireGuard uses the STUN socket directly. */
internal object DirectSignal {
    private const val MAGIC = 0x2112A442
    private val random = SecureRandom()
    private val text = "text/plain".toMediaType()
    private val client = RelayWebSocket.defaultClient.newBuilder().callTimeout(2800, TimeUnit.MILLISECONDS).build()

    fun server(value: String): CoordinatorAddress? = if (!value.startsWith("stun:")) null else
        CoordinatorAddress.parse(value.removePrefix("stun:"))?.takeIf { isPublic(it.endpoint) }

    internal fun isPublic(endpoint: InetSocketAddress): Boolean {
        val ip = endpoint.address as? Inet4Address ?: return false
        if (endpoint.port !in 1..65535 || !usablePeerAddress(ip) || ip.isSiteLocalAddress) return false
        val (a, b, c) = ip.address.map { it.toInt() and 255 }
        return !(a == 127 || (a == 100 && b in 64..127) || (a == 192 && (
            (b == 0 && c in listOf(0, 2)) || (b == 88 && c == 99) )) ||
            (a == 198 && (b in 18..19 || (b == 51 && c == 100))) ||
            (a == 203 && b == 0 && c == 113))
    }

    internal fun stunMapping(socket: DatagramSocket, server: InetSocketAddress): InetSocketAddress {
        val nonce = ByteArray(12).also(random::nextBytes)
        val request = ByteBuffer.allocate(20).putShort(1).putShort(0).putInt(MAGIC).put(nonce).array()
        val previous = socket.soTimeout
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1400)
        val raw = ByteArray(513)
        val packet = DatagramPacket(raw, raw.size)
        try {
            socket.send(DatagramPacket(request, request.size, server))
            while (true) {
                val remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())
                if (remaining <= 0) throw SocketTimeoutException("LocalNet STUN timeout")
                socket.soTimeout = remaining.toInt().coerceAtLeast(1)
                packet.length = raw.size
                socket.receive(packet)
                if (packet.socketAddress != server) continue
                parseStun(raw, packet.length, nonce)?.let { return it }
            }
        } finally {
            socket.soTimeout = previous
        }
    }

    internal fun parseStun(raw: ByteArray, length: Int, nonce: ByteArray): InetSocketAddress? {
        if (length !in 20..512 || length > raw.size || nonce.size != 12) return null
        val data = ByteBuffer.wrap(raw, 0, length)
        if ((data.short.toInt() and 65535) != 0x0101) return null
        val size = data.short.toInt() and 65535
        if (size != length - 20 || size % 4 != 0 || data.int != MAGIC) return null
        if (!ByteArray(12).also { data.get(it) }.contentEquals(nonce)) return null
        var outer: InetSocketAddress? = null
        while (data.remaining() >= 4) {
            val kind = data.short.toInt() and 65535
            val len = data.short.toInt() and 65535
            val padded = (len + 3) and -4
            if (padded > data.remaining()) return null
            val next = data.position() + padded
            if (kind == 0x20 && len == 8) {
                if (outer != null || data.get().toInt() != 0 || data.get().toInt() != 1) return null
                val port = (data.short.toInt() and 65535) xor (MAGIC ushr 16)
                val bytes = ByteBuffer.allocate(4).putInt(data.int xor MAGIC).array()
                outer = InetSocketAddress(InetAddress.getByAddress(bytes), port)
                if (!isPublic(outer)) return null
            }
            data.position(next)
        }
        return if (!data.hasRemaining()) outer else null
    }

    internal fun exchange(
        origin: String, credential: String, mapped: InetSocketAddress, http: OkHttpClient = client,
    ): InetSocketAddress? {
        if (!RelayHttp.isValid(origin) || !isPublic(mapped)) throw IOException("Invalid direct signaling configuration")
        val key = CoordinatorClient.token(credential) ?: throw IOException("Invalid direct signaling credential")
        key.fill(0)
        val host = mapped.address.hostAddress ?: throw IOException("Missing public mapping")
        val request = Request.Builder().url(origin.trimEnd('/') + "/localnet/v3/direct")
            .header("Authorization", "Bearer " + credential.lowercase(Locale.ROOT))
            .post((host + ":" + mapped.port).toRequestBody(text))
            .build()
        return http.newCall(request).execute().use { response ->
            when (response.code) {
                204, 429 -> null
                404, 405 -> throw IOException("Direct signaling is not enabled on this origin")
                200 -> {
                    val source = response.body?.source() ?: throw IOException("Missing direct candidate")
                    if (source.request(33)) throw IOException("Oversized direct candidate")
                    val peer = CoordinatorAddress.parse(source.readUtf8())?.endpoint
                    if (peer == null || !isPublic(peer) || peer == mapped) throw IOException("Invalid direct candidate")
                    peer
                }
                else -> throw IOException("Direct signaling unavailable")
            }
        }
    }

    fun dial(origin: String, credential: String, stun: CoordinatorAddress): DirectUdpBridge {
        val socket = DatagramSocket()
        try {
            val mapped = stunMapping(socket, stun.endpoint)
            repeat(3) { attempt ->
                exchange(origin, credential, mapped)?.let { peer ->
                    if (peer == stun.endpoint) throw IOException("Direct peer is STUN server")
                    return DirectUdpBridge.openPeer(socket, peer)
                }
                if (attempt < 2) {
                    try {
                        Thread.sleep(800)
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw IOException("Direct signaling interrupted")
                    }
                }
            }
            throw IOException("No fresh direct peer")
        } catch (error: Exception) {
            socket.close()
            throw error
        }
    }
}
