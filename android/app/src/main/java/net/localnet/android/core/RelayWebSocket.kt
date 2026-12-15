package net.localnet.android.core

import java.io.IOException
import java.net.Proxy
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString

internal interface RelayDatagrams : AutoCloseable {
    fun send(data: ByteArray, length: Int)
    fun receive(buffer: ByteArray): Int
}

internal class UnsupportedRelaySocket : IOException("Relay does not offer WebSocket")
private class RelaySocketRejected(cause: Throwable? = null) : IOException("Relay rejected WebSocket authorization or protocol", cause)

/** One authenticated encrypted connection with small bounded queues and no redirects. */
internal class RelayWebSocket private constructor(private val request: Request, private val httpClient: OkHttpClient) : RelayDatagrams {
    private val open = AtomicBoolean(true)
    private val current = AtomicReference<Session?>()
    private val connecting = AtomicReference<Session?>()

    private class Session : WebSocketListener() {
        val ready = CountDownLatch(1)
        val failed = AtomicBoolean(false)
        val messages = ArrayBlockingQueue<ByteArray>(32)
        @Volatile var socket: WebSocket? = null
        @Volatile var error: IOException? = null

        override fun onOpen(webSocket: WebSocket, response: Response) { ready.countDown() }

        override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
            if (bytes.size !in 1..RelayBridge.MAX_DATAGRAM) {
                fail(RelaySocketRejected(), webSocket)
                return
            }
            val packet = bytes.toByteArray()
            if (!messages.offer(packet)) {
                messages.poll()
                messages.offer(packet)
            }
        }

        override fun onMessage(webSocket: WebSocket, text: String) = fail(RelaySocketRejected(), webSocket)

        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) =
            fail(if (code in 1002..1009 && code != 1006) RelaySocketRejected() else IOException("Relay socket closed"), webSocket)

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            val failure = when (response?.code) {
                404, 405, 426, 501 -> UnsupportedRelaySocket()
                401, 403 -> RelaySocketRejected()
                else -> if (t is javax.net.ssl.SSLException) RelaySocketRejected(t) else IOException("Secure relay socket unavailable")
            }
            response?.close()
            fail(failure, webSocket)
        }

        fun fail(cause: IOException, webSocket: WebSocket? = socket) {
            error = cause
            failed.set(true)
            webSocket?.cancel()
            ready.countDown()
        }
    }

    private fun dial(): Session {
        val attempt = Session()
        if (!connecting.compareAndSet(null, attempt)) throw IOException("Concurrent relay dial")
        try {
            if (!open.get()) throw IOException("Relay closed")
            attempt.socket = httpClient.newWebSocket(request, attempt)
            if (!await { attempt.ready.await(6, TimeUnit.SECONDS) }) throw IOException("Relay socket timed out")
            attempt.error?.let { throw it }
            if (!open.get()) throw IOException("Relay closed")
            current.getAndSet(attempt)?.socket?.cancel()
            if (!open.get()) {
                current.compareAndSet(attempt, null)
                throw IOException("Relay closed")
            }
            return attempt
        } catch (e: IOException) {
            attempt.socket?.cancel()
            throw e
        } finally {
            connecting.compareAndSet(attempt, null)
        }
    }

    override fun send(data: ByteArray, length: Int) {
        if (!open.get()) throw IOException("Relay closed")
        require(length in 1..minOf(data.size, RelayBridge.MAX_DATAGRAM))
        val session = current.get() ?: return
        val socket = session.socket ?: return
        // Discard on transient disconnection or backpressure. Never replay a
        // datagram that might already have gone out over the old connection.
        if (session.failed.get() || socket.queueSize() >= 64 * 1024) return
        if (!socket.send(data.toByteString(0, length))) session.fail(IOException("Relay socket send stopped"))
    }

    override fun receive(buffer: ByteArray): Int {
        while (open.get()) {
            val session = current.get() ?: throw IOException("Relay not started")
            if (session.failed.get()) {
                session.error?.let { if (it is RelaySocketRejected) throw it }
                reconnect()
                continue
            }
            val packet = await { session.messages.poll(350, TimeUnit.MILLISECONDS) } ?: continue
            if (packet.size > buffer.size) throw IOException("Relay frame exceeds buffer")
            packet.copyInto(buffer)
            return packet.size
        }
        throw IOException("Relay closed")
    }

    private fun reconnect() {
        var delay = 250L
        repeat(5) {
            if (!open.get()) throw IOException("Relay closed")
            await { Thread.sleep(delay) }
            try {
                dial()
                return
            } catch (e: RelaySocketRejected) {
                throw e
            } catch (_: IOException) {
                delay = minOf(delay * 2, 4_000)
            }
        }
        throw IOException("Relay socket reconnect failed")
    }

    override fun close() {
        if (!open.compareAndSet(true, false)) return
        connecting.get()?.fail(IOException("Relay closed"))
        current.getAndSet(null)?.fail(IOException("Relay closed"))
    }

    companion object {
        internal val defaultClient = OkHttpClient.Builder()
            .proxy(Proxy.NO_PROXY)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .connectTimeout(5, TimeUnit.SECONDS)
            .pingInterval(20, TimeUnit.SECONDS)
            .build()

        fun connect(origin: String, token: String, httpClient: OkHttpClient = defaultClient): RelayWebSocket {
            require(RelayHttp.isValid(origin))
            val url = origin.trimEnd('/') + "/localnet/v2/socket"
            // OkHttp's HTTPS WebSocket upgrade retains standard CA and hostname verification.
            val link = RelayWebSocket(Request.Builder().url(url)
                .header("Authorization", "Bearer " + token.lowercase(java.util.Locale.ROOT)).build(), httpClient)
            try {
                link.dial()
                return link
            } catch (e: IOException) {
                link.close()
                throw e
            }
        }

        private fun <T> await(action: () -> T): T = try {
            action()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw IOException("Relay operation interrupted")
        }
    }
}
