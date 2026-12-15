package net.localnet.android.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class QREnrollmentOffer(
    val networkId: ByteArray,
    val hostDeviceId: ByteArray,
    val hostPublicKey: ByteArray,
    val overlayNetwork: Inet4Address,
    val prefixLength: Int,
    val hostOverlay: Inet4Address,
    val clientOverlay: Inet4Address,
    val expiresAt: Long,
    val offerId: ByteArray,
    val secret: ByteArray,
    val candidates: List<EndpointCandidate>,
) {
    fun withHostEndpoints(host: PairingInvitation): QREnrollmentOffer {
        require(networkId.contentEquals(host.networkId) && hostDeviceId.contentEquals(host.deviceId) &&
            hostPublicKey.contentEquals(host.publicKey) && overlayNetwork == host.overlayNetwork &&
            prefixLength == host.prefixLength && hostOverlay == host.overlayAddress) {
            "Адреса относятся к другому хосту или сети"
        }
        require(host.candidates.isNotEmpty()) { "В приглашении нет адресов Windows" }
        return copy(candidates = host.candidates)
    }

    fun asHostInvitation(): PairingInvitation = PairingInvitation(
        networkId.copyOf(), hostDeviceId.copyOf(), hostPublicKey.copyOf(),
        overlayNetwork, prefixLength, hostOverlay, expiresAt, offerId.copyOf(), candidates,
    )

    companion object {
        const val PREFIX = "localnet-enroll-v1:"
        private const val HEADER_SIZE = 139
        private const val CANDIDATE_SIZE = 7
        private const val MAX_CANDIDATES = 8
        private const val LIFETIME_SECONDS = 300L

        fun parse(
            value: String,
            nowSeconds: Long = System.currentTimeMillis() / 1000L,
            allowExpired: Boolean = false,
        ): QREnrollmentOffer {
            require(value.startsWith(PREFIX)) { "Это не QR-приглашение LocalNet" }
            val encoded = value.substring(PREFIX.length)
            require(encoded.isNotEmpty() && encoded.length <= 2048) { "Неверная длина QR-приглашения" }
            val bytes = try {
                Base64.getUrlDecoder().decode(encoded)
            } catch (_: IllegalArgumentException) {
                throw IllegalArgumentException("QR-приглашение содержит некорректные данные")
            }
            require(bytes.size in HEADER_SIZE..(HEADER_SIZE + MAX_CANDIDATES * CANDIDATE_SIZE)) {
                "Неверный размер QR-приглашения"
            }
            val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            val magic = ByteArray(4).also(buffer::get)
            require(magic.contentEquals(byteArrayOf(76, 78, 81, 82))) { "Неверная сигнатура QR-приглашения" }
            require(buffer.get().toInt() and 0xff == 1) { "Версия QR-приглашения не поддерживается" }
            val networkId = ByteArray(16).also(buffer::get)
            val hostDeviceId = ByteArray(16).also(buffer::get)
            val hostPublicKey = ByteArray(32).also(buffer::get)
            val network = ipv4(ByteArray(4).also(buffer::get))
            val prefixLength = buffer.get().toInt() and 0xff
            val hostOverlay = ipv4(ByteArray(4).also(buffer::get))
            val clientOverlay = ipv4(ByteArray(4).also(buffer::get))
            val expiresAt = buffer.long
            require(expiresAt > 0) { "Некорректный срок действия QR-приглашения" }
            val offerId = ByteArray(16).also(buffer::get)
            val secret = ByteArray(32).also(buffer::get)
            val count = buffer.get().toInt() and 0xff
            require(count <= MAX_CANDIDATES && bytes.size == HEADER_SIZE + count * CANDIDATE_SIZE) {
                "Количество endpoint-кандидатов не соответствует размеру QR-приглашения"
            }
            val candidates = List(count) {
                val kind = buffer.get().toInt() and 0xff
                val address = ipv4(ByteArray(4).also(buffer::get))
                val port = buffer.short.toInt() and 0xffff
                EndpointCandidate(kind, address, port)
            }
            require(networkId.any { it.toInt() != 0 } && hostDeviceId.any { it.toInt() != 0 } &&
                hostPublicKey.any { it.toInt() != 0 } && offerId.any { it.toInt() != 0 } && secret.any { it.toInt() != 0 }) {
                "QR-приглашение содержит пустой идентификатор или ключ"
            }
            require(prefixLength in 8..30 && isPrivate(network) && isCanonicalNetwork(network, prefixLength)) {
                "Некорректная overlay-подсеть в QR-приглашении"
            }
            require(isAssignable(hostOverlay, network, prefixLength) && isAssignable(clientOverlay, network, prefixLength) && hostOverlay != clientOverlay) {
                "Некорректные адреса устройств в QR-приглашении"
            }
            if (!allowExpired) require(expiresAt > nowSeconds) { "QR-приглашение истекло — создай новое в Windows" }
            if (expiresAt > nowSeconds) require(expiresAt - nowSeconds <= LIFETIME_SECONDS) { "Срок действия QR-приглашения превышает 5 минут" }
            require(candidates.isNotEmpty() && candidates.distinctBy { "${it.address.hostAddress}:${it.port}" }.size == candidates.size) {
                "QR-приглашение не содержит уникальных endpoint-кандидатов"
            }
            candidates.forEach { candidate ->
                require(candidate.kind in 0..2 && candidate.port in 1..65535 && isCandidateAddress(candidate.address)) {
                    "Некорректный endpoint-кандидат в QR-приглашении"
                }
            }
            return QREnrollmentOffer(networkId, hostDeviceId, hostPublicKey, network, prefixLength,
                hostOverlay, clientOverlay, expiresAt, offerId, secret, candidates)
        }

        private fun ipv4(bytes: ByteArray): Inet4Address = InetAddress.getByAddress(bytes) as Inet4Address

        private fun isPrivate(address: Inet4Address): Boolean {
            val b = address.address.map { it.toInt() and 0xff }
            return b[0] == 10 || (b[0] == 172 && b[1] in 16..31) || (b[0] == 192 && b[1] == 168)
        }

        private fun isCanonicalNetwork(address: Inet4Address, prefix: Int): Boolean {
            val value = unsigned(address)
            val mask = (0xffffffffL shl (32 - prefix)) and 0xffffffffL
            return value and mask == value
        }

        private fun isAssignable(address: Inet4Address, network: Inet4Address, prefix: Int): Boolean {
            val base = unsigned(network)
            val value = unsigned(address)
            val size = 1L shl (32 - prefix)
            return isPrivate(address) && value > base && value < base + size - 1
        }

        private fun isCandidateAddress(address: Inet4Address): Boolean {
            val b = address.address.map { it.toInt() and 0xff }
            if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isMulticastAddress || address.isLinkLocalAddress) return false
            if (b[0] == 0 || b[0] >= 240 || b[0] == 255) return false
            if ((b[0] == 192 && b[1] == 0 && b[2] in listOf(0, 2)) ||
                (b[0] == 192 && b[1] == 31 && b[2] == 196) ||
                (b[0] == 192 && b[1] == 52 && b[2] == 193) ||
                (b[0] == 192 && b[1] == 88 && b[2] == 99) ||
                (b[0] == 198 && b[1] in 18..19) ||
                (b[0] == 198 && b[1] == 51 && b[2] == 100) ||
                (b[0] == 203 && b[1] == 0 && b[2] == 113)) return false
            return true
        }

        private fun unsigned(address: Inet4Address): Long =
            ByteBuffer.wrap(address.address).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xffffffffL
    }
}

enum class QREnrollmentState { PENDING, APPROVED, REJECTED, EXPIRED }

data class QREnrollmentResult(val state: QREnrollmentState, val overlayAddress: Inet4Address)

data class VerifiedEnrollmentStatus(val state: QREnrollmentState, val endpoint: EndpointCandidate)

internal class EnrollmentUnreachableException(message: String, cause: Exception?) : IllegalStateException(message, cause)

/** An authenticated decision, even rejection, is final. Only no reply can switch the transport. */
internal fun <T> withEnrollmentRelay(direct: () -> T, relay: (() -> T)?): T = try {
    direct()
} catch (unreachable: EnrollmentUnreachableException) {
    if (relay == null) throw unreachable
    relay()
}

class QREnrollmentClient(private val offer: QREnrollmentOffer, private val deviceId: ByteArray, private val publicKey: ByteArray) {
    fun checkStatusOnce(
        candidates: List<EndpointCandidate> = offer.candidates,
        quickProbe: Boolean = false,
    ): VerifiedEnrollmentStatus {
        require(deviceId.size == 16 && publicKey.size == 32)
        val nonce = newNonce()
        var lastError: Exception? = null
        for (candidate in candidates.sortedBy { when (it.kind) { 1 -> 0; 2 -> 1; else -> 2 } }) {
            try {
                DatagramSocket().use { socket ->
                    socket.soTimeout = if (quickProbe) 650 else 1_500
                    val target = InetSocketAddress(candidate.address, candidate.port)
                    val result = sendAndReceiveWithRetries(socket, target, encodeStatus(nonce), nonce, if (quickProbe) 1 else 3)
                    validateResponse(result)
                    return VerifiedEnrollmentStatus(result.state, candidate)
                }
            } catch (error: Exception) {
                lastError = error
            }
        }
        throw EnrollmentUnreachableException("Windows did not answer the enrollment request", lastError)
    }

    fun awaitApproval(
        onPending: () -> Unit,
        shouldContinue: () -> Boolean,
        candidates: List<EndpointCandidate> = offer.candidates,
        quickProbe: Boolean = false,
    ): QREnrollmentResult {
        require(deviceId.size == 16 && publicKey.size == 32)
        val ordered = candidates.sortedBy { when (it.kind) { 1 -> 0; 2 -> 1; else -> 2 } }
        var lastError: Exception? = null
        for (candidate in ordered) {
            if (!shouldContinue()) throw InterruptedException("Регистрация отменена")
            try {
                DatagramSocket().use { socket ->
                    socket.soTimeout = if (quickProbe) 650 else 1_500
                    val target = InetSocketAddress(candidate.address, candidate.port)
                    var nonce = newNonce()
                    val register = encodeRegister(nonce)
                    var state = sendAndReceiveWithRetries(socket, target, register, nonce, if (quickProbe) 1 else 3)
                    validateResponse(state)
                    socket.soTimeout = 1_500
                    nonce++
                    while (state.state == QREnrollmentState.PENDING && shouldContinue()) {
                        onPending()
                        if (System.currentTimeMillis() / 1000L >= offer.expiresAt) {
                            return QREnrollmentResult(QREnrollmentState.EXPIRED, offer.clientOverlay)
                        }
                        TimeUnit.SECONDS.sleep(1)
                        val requestNonce = nonce++
                        state = sendAndReceiveWithRetries(socket, target, encodeStatus(requestNonce), expectedNonce = requestNonce)
                        validateResponse(state)
                    }
                    if (!shouldContinue()) throw InterruptedException("Регистрация отменена")
                    return state
                }
            } catch (error: InterruptedException) {
                throw error
            } catch (error: Exception) {
                lastError = error
            }
        }
        throw EnrollmentUnreachableException("Windows did not answer the enrollment request", lastError)
    }

    private fun sendAndReceive(socket: DatagramSocket, target: InetSocketAddress, request: ByteArray, expectedNonce: Long): QREnrollmentResult {
        socket.send(DatagramPacket(request, request.size, target))
        val buffer = ByteArray(256)
        val response = DatagramPacket(buffer, buffer.size)
        socket.receive(response)
        require(response.address == target.address && response.port == target.port) {
            "Ответ регистрации пришёл не от выбранного endpoint Windows"
        }
        return decodeResponse(response.data.copyOf(response.length), expectedNonce)
    }

    private fun sendAndReceiveWithRetries(
        socket: DatagramSocket,
        target: InetSocketAddress,
        request: ByteArray,
        expectedNonce: Long,
        attempts: Int = 3,
    ): QREnrollmentResult {
        var lastError: Exception? = null
        repeat(attempts) { attempt ->
            try {
                return sendAndReceive(socket, target, request, expectedNonce)
            } catch (error: InterruptedException) {
                throw error
            } catch (error: Exception) {
                lastError = error
                if (attempt + 1 < attempts) TimeUnit.MILLISECONDS.sleep(200L shl attempt)
            }
        }
        throw IllegalStateException("Windows не ответила на запрос регистрации после трёх попыток", lastError)
    }

    private fun validateResponse(response: QREnrollmentResult) {
        require(response.overlayAddress == offer.clientOverlay) { "Windows вернула другой overlay-адрес" }
    }

    internal fun encodeRegister(nonce: Long): ByteArray {
        require(nonce > 0)
        val packet = ByteBuffer.allocate(78).order(ByteOrder.BIG_ENDIAN)
            .put(byteArrayOf(76, 78, 69, 82)).put(1).put(1)
            .put(offer.offerId).put(deviceId).put(publicKey).putLong(nonce).array()
        return packet + mac("localnet-register-v1\u0000", packet)
    }

    internal fun encodeStatus(nonce: Long): ByteArray {
        require(nonce > 0)
        val packet = ByteBuffer.allocate(46).order(ByteOrder.BIG_ENDIAN)
            .put(byteArrayOf(76, 78, 69, 82)).put(1).put(2)
            .put(offer.offerId).put(deviceId).putLong(nonce).array()
        return packet + mac("localnet-status-v1\u0000", packet)
    }

    internal fun decodeResponse(packet: ByteArray, expectedNonce: Long): QREnrollmentResult {
        require(packet.size == 114 && packet.copyOfRange(0, 4).contentEquals(byteArrayOf(76, 78, 69, 83)) &&
            packet[4].toInt() == 1) { "Некорректный ответ Windows на регистрацию" }
        val expected = mac("localnet-response-v1\u0000", packet.copyOfRange(0, 82))
        require(MessageDigest.isEqual(expected, packet.copyOfRange(82, 114))) { "Ответ Windows не прошёл проверку подлинности" }
        require(packet.copyOfRange(6, 22).contentEquals(offer.offerId) && packet.copyOfRange(22, 38).contentEquals(deviceId)) {
            "Ответ Windows относится к другому запросу регистрации"
        }
        require(packet.copyOfRange(42, 74).contentEquals(offer.hostPublicKey)) { "Публичный ключ Windows не совпадает с QR-приглашением" }
        val responseNonce = ByteBuffer.wrap(packet, 74, 8).order(ByteOrder.BIG_ENDIAN).long
        require(responseNonce == expectedNonce) { "Ответ Windows относится к устаревшему запросу регистрации" }
        val address = InetAddress.getByAddress(packet.copyOfRange(38, 42)) as Inet4Address
        val state = when (packet[5].toInt() and 0xff) {
            1 -> QREnrollmentState.PENDING
            2 -> QREnrollmentState.APPROVED
            3 -> QREnrollmentState.REJECTED
            4 -> QREnrollmentState.EXPIRED
            else -> throw IllegalArgumentException("Неизвестное состояние регистрации")
        }
        return QREnrollmentResult(state, address)
    }

    private fun mac(domain: String, message: ByteArray): ByteArray {
        val hmac = Mac.getInstance("HmacSHA256")
        hmac.init(SecretKeySpec(offer.secret, "HmacSHA256"))
        hmac.update(domain.toByteArray(Charsets.UTF_8))
        return hmac.doFinal(message)
    }

    private fun newNonce(): Long =
        (SecureRandom().nextLong() and 0x0000_ffff_ffff_ffffL).coerceAtLeast(1L)
}
