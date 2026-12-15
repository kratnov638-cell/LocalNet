package net.localnet.android.core

import java.io.EOFException
import java.io.IOException
import java.io.InterruptedIOException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.net.URI
import javax.net.ssl.HttpsURLConnection

/** HTTP transport for a temporary origin tunnel. TLS verification stays on. */
internal class RelayHttp private constructor(
    private val endpoint: URI,
    private val token: String,
) : RelayDatagrams {
    private val lock = Any()
    private val active = mutableSetOf<HttpsURLConnection>()
    private var closed = false

    private fun <T> request(method: String, data: ByteArray? = null, size: Int = 0, block: (HttpsURLConnection) -> T): T {
        val link = endpoint.toURL().openConnection(java.net.Proxy.NO_PROXY) as HttpsURLConnection
        link.instanceFollowRedirects = false
        link.connectTimeout = 5_000
        link.readTimeout = if (method == "GET") 18_000 else 5_000
        link.useCaches = false
        link.requestMethod = method
        link.setRequestProperty("Authorization", "Bearer $token")
        synchronized(lock) {
            if (closed) throw IOException("Туннель закрыт")
            active.add(link)
        }
        try {
            if (data != null) {
                link.doOutput = true
                link.setRequestProperty("Content-Type", "application/octet-stream")
                link.setFixedLengthStreamingMode(size)
                link.outputStream.use { it.write(data, 0, size) }
            }
            return block(link)
        } finally {
            synchronized(lock) { active.remove(link) }
            link.disconnect()
        }
    }

    override fun send(data: ByteArray, length: Int) = retry { request("POST", data, length) {
        if (isRetryableRelayStatus(it.responseCode)) throw TemporaryRelayResponse(it.responseCode)
        if (it.responseCode != 204) throw IOException("Туннель не принял пакет")
    } }

    private fun <T> retry(action: () -> T): T = withRelayRetries(
        isOpen = { synchronized(lock) { !closed } },
        action = action,
    )

    override fun receive(buffer: ByteArray): Int {
        while (true) {
            val size = retry { request("GET") { conn ->
                when (conn.responseCode) {
                    204 -> 0
                    200 -> {
                        if (conn.contentType != "application/octet-stream") throw IOException("Некорректный ответ туннеля")
                        conn.inputStream.use { input ->
                            var received = 0
                            while (received < buffer.size) {
                                val n = input.read(buffer, received, buffer.size - received)
                                if (n < 0) break
                                received += n
                            }
                            if (received == 0 || (received == buffer.size && input.read() != -1)) throw IOException("Некорректный размер пакета")
                            received
                        }
                    }
                    in 400..599 -> {
                        if (isRetryableRelayStatus(conn.responseCode)) throw TemporaryRelayResponse(conn.responseCode)
                        throw IOException("Relay HTTP error: " + conn.responseCode)
                    }
                    else -> throw IOException("Туннель недоступен")
                }
            } }
            if (size > 0) return size
        }
    }

    override fun close() {
        val closing = synchronized(lock) {
            closed = true
            active.toList()
        }
        closing.forEach { it.disconnect() }
    }

    companion object {
        private fun origin(input: String): URI {
            val u = URI(input)
            val host = u.host?.lowercase(java.util.Locale.ROOT)?.trimEnd('.')
            require(host != "trycloudflare.com" && host?.endsWith(".trycloudflare.com") != true) {
                "Старый временный туннель больше не поддерживается"
            }
            require(u.scheme == "https" && u.host != null && u.userInfo == null &&
                u.rawQuery == null && u.rawFragment == null && (u.rawPath.isNullOrEmpty() || u.rawPath == "/") &&
                (u.port == -1 || u.port in 1..65535)) { "Нужен корректный адрес https://…" }
            return URI("https", null, u.host, u.port, "/localnet/v1/datagram", null, null)
        }
        fun isValid(input: String): Boolean = runCatching { origin(input) }.isSuccess
        fun connect(server: String, token: String): RelayHttp {
            val link = RelayHttp(origin(server), token.lowercase(java.util.Locale.ROOT))
            try {
                link.request("HEAD") { if (it.responseCode != 204) throw IOException("Туннель не подтвердил доступ") }
                return link
            } catch (error: Exception) {
                link.close()
                throw error
            }
        }
    }
}

internal fun isRetryableRelayStatus(status: Int): Boolean =
    status == 408 || status == 429 || status == 500 || status == 502 || status == 503 || status == 504

internal class TemporaryRelayResponse(status: Int) : IOException("Temporary relay HTTP error: $status")

internal fun <T> withRelayRetries(
    isOpen: () -> Boolean,
    sleep: (Long) -> Unit = { Thread.sleep(it) },
    action: () -> T,
): T {
    var delay = 400L
    repeat(4) { attempt ->
        if (!isOpen()) throw IOException("Relay closed")
        try {
            return action()
        } catch (e: IOException) {
            if (attempt == 3 || !isOpen() || (e !is TemporaryRelayResponse && e !is SocketTimeoutException &&
                    e !is SocketException && e !is EOFException && e !is UnknownHostException)) throw e
            try {
                sleep(delay)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                throw InterruptedIOException("Relay retry interrupted")
            }
            delay *= 2
        }
    }
    error("Unreachable retry state")
}
