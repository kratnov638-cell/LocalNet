package net.localnet.android.core

import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom

data class EndpointCandidate(
    val kind: Int,
    val address: Inet4Address,
    val port: Int,
)

data class PairingInvitation(
    val networkId: ByteArray,
    val deviceId: ByteArray,
    val publicKey: ByteArray,
    val overlayNetwork: Inet4Address,
    val prefixLength: Int,
    val overlayAddress: Inet4Address,
    val expiresAt: Long,
    val invitationId: ByteArray,
    val candidates: List<EndpointCandidate>,
) {
    fun shareCode(): String = SHARE_PREFIX + encode().joinToString("") { "%02x".format(it) }

    fun encode(): ByteArray {
        validate()
        val buffer = ByteBuffer.allocate(HEADER_SIZE + candidates.size * CANDIDATE_SIZE)
            .order(ByteOrder.BIG_ENDIAN)
        buffer.put(INVITATION_MAGIC)
        buffer.put(INVITATION_VERSION.toByte())
        buffer.put(networkId)
        buffer.put(deviceId)
        buffer.put(publicKey)
        buffer.put(overlayNetwork.address)
        buffer.put(prefixLength.toByte())
        buffer.put(overlayAddress.address)
        buffer.putLong(expiresAt)
        buffer.put(invitationId)
        buffer.put(candidates.size.toByte())
        candidates.forEach { candidate ->
            buffer.put(candidate.kind.toByte())
            buffer.put(candidate.address.address)
            buffer.putShort(candidate.port.toShort())
        }
        return buffer.array()
    }

    fun validateTime(nowSeconds: Long = System.currentTimeMillis() / 1000L) {
        require(expiresAt > nowSeconds) { "Приглашение истекло" }
        require(expiresAt - nowSeconds <= MAX_INVITATION_LIFETIME_SECONDS) {
            "Срок действия приглашения превышает 24 часа"
        }
    }

    private fun validate() {
        require(networkId.size == 16 && networkId.any { it.toInt() != 0 }) { "Некорректный ID сети" }
        require(deviceId.size == 16 && deviceId.any { it.toInt() != 0 }) { "Некорректный ID устройства" }
        require(publicKey.size == 32 && publicKey.any { it.toInt() != 0 }) { "Некорректный публичный ключ" }
        require(invitationId.size == 16 && invitationId.any { it.toInt() != 0 }) { "Некорректный ID приглашения" }
        require(prefixLength in 8..30) { "Неподдерживаемая IPv4-подсеть" }
        require(isPrivateIpv4(overlayNetwork) && isCanonicalNetwork(overlayNetwork, prefixLength)) {
            "Некорректный адрес сети"
        }
        require(isUsableAddress(overlayAddress, overlayNetwork, prefixLength)) {
            "IPv4-адрес устройства находится вне подсети или зарезервирован"
        }
        require(candidates.size <= MAX_CANDIDATES) { "Слишком много endpoint-кандидатов" }
        require(candidates.distinctBy { "${it.address.hostAddress}:${it.port}" }.size == candidates.size) {
            "Приглашение содержит повторяющиеся endpoint-кандидаты"
        }
        candidates.forEach { candidate ->
            require(candidate.kind in 0..2) { "Неизвестный тип endpoint-кандидата" }
            require(candidate.port in 1..65535 && isValidCandidateAddress(candidate.address)) {
                "Некорректный endpoint-кандидат"
            }
        }
    }

    companion object {
        const val SHARE_PREFIX = "localnet-invite-v2:"
        const val MAX_INVITATION_LIFETIME_SECONDS = 24 * 60 * 60L
        private const val HEADER_SIZE = 103
        private const val CANDIDATE_SIZE = 7
        private const val MAX_CANDIDATES = 8
        private val INVITATION_MAGIC = byteArrayOf('L'.code.toByte(), 'N'.code.toByte(), 'P'.code.toByte(), 'I'.code.toByte())
        private const val INVITATION_VERSION = 2

        fun parseShareCode(
            value: String,
            nowSeconds: Long = System.currentTimeMillis() / 1000L,
            validateExpiry: Boolean = true,
        ): PairingInvitation {
            require(value.startsWith(SHARE_PREFIX)) { "Неверный формат приглашения LocalNet" }
            val hex = value.substring(SHARE_PREFIX.length)
            require(hex.length % 2 == 0 && hex.length in (HEADER_SIZE * 2)..((HEADER_SIZE + MAX_CANDIDATES * CANDIDATE_SIZE) * 2)) {
                "Неверная длина приглашения"
            }
            require(hex.all { it in '0'..'9' || it in 'a'..'f' }) { "Приглашение должно содержать строчные hex-символы" }
            val bytes = ByteArray(hex.length / 2) { index -> hex.substring(index * 2, index * 2 + 2).toInt(16).toByte() }
            require(bytes.copyOfRange(0, 4).contentEquals(INVITATION_MAGIC)) { "Неверная сигнатура приглашения" }
            require(bytes[4].toInt() and 0xff == INVITATION_VERSION) { "Версия приглашения не поддерживается" }
            val count = bytes[102].toInt() and 0xff
            require(count <= MAX_CANDIDATES && bytes.size == HEADER_SIZE + count * CANDIDATE_SIZE) {
                "Количество endpoint-кандидатов не соответствует размеру приглашения"
            }
            val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
            buffer.position(5)
            val networkId = ByteArray(16).also(buffer::get)
            val deviceId = ByteArray(16).also(buffer::get)
            val publicKey = ByteArray(32).also(buffer::get)
            val network = ipv4(ByteArray(4).also(buffer::get))
            val prefixLength = buffer.get().toInt() and 0xff
            val overlayAddress = ipv4(ByteArray(4).also(buffer::get))
            val expiresAt = buffer.long
            val invitationId = ByteArray(16).also(buffer::get)
            buffer.get() // Candidate count was already checked above.
            val candidates = List(count) {
                val kind = buffer.get().toInt() and 0xff
                val address = ipv4(ByteArray(4).also(buffer::get))
                val port = buffer.short.toInt() and 0xffff
                EndpointCandidate(kind, address, port)
            }
            val invitation = PairingInvitation(
                networkId, deviceId, publicKey, network, prefixLength,
                overlayAddress, expiresAt, invitationId, candidates,
            )
            invitation.validate()
            if (validateExpiry) invitation.validateTime(nowSeconds)
            return invitation
        }

        fun createLocal(
            host: PairingInvitation,
            localDeviceId: ByteArray,
            localPublicKey: ByteArray,
            localAddress: Inet4Address,
            candidates: List<EndpointCandidate>,
            nowSeconds: Long = System.currentTimeMillis() / 1000L,
        ): PairingInvitation {
            val invitationId = ByteArray(16).also(SecureRandom()::nextBytes)
            return PairingInvitation(
                host.networkId.copyOf(), localDeviceId.copyOf(), localPublicKey.copyOf(),
                host.overlayNetwork, host.prefixLength, localAddress,
                nowSeconds + 15 * 60L, invitationId, candidates.take(MAX_CANDIDATES),
            ).also { it.validate() }
        }

        fun allocateLocalAddress(host: PairingInvitation): Inet4Address {
            val network = toUnsignedInt(host.overlayNetwork)
            val hostAddress = toUnsignedInt(host.overlayAddress)
            val hostCount = 1L shl (32 - host.prefixLength)
            val broadcast = network + hostCount - 1
            for (candidate in (network + 1) until broadcast) {
                if (candidate != hostAddress) return fromUnsignedInt(candidate)
            }
            throw IllegalArgumentException("В подсети не осталось свободных IPv4-адресов")
        }

        fun localCandidates(port: Int = 51820): List<EndpointCandidate> {
            val addresses = mutableListOf<EndpointCandidate>()
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return emptyList()
            while (interfaces.hasMoreElements() && addresses.size < MAX_CANDIDATES) {
                val networkInterface = interfaces.nextElement()
                if (!networkInterface.isUp || networkInterface.isLoopback || networkInterface.isVirtual) continue
                val inetAddresses = networkInterface.inetAddresses
                while (inetAddresses.hasMoreElements() && addresses.size < MAX_CANDIDATES) {
                    val address = inetAddresses.nextElement()
                    if (address is Inet4Address && isValidCandidateAddress(address)) {
                        if (addresses.none { it.address == address }) addresses += EndpointCandidate(0, address, port)
                    }
                }
            }
            return addresses
        }

        fun fingerprint(publicKey: ByteArray): String = MessageDigest.getInstance("SHA-256")
            .digest(publicKey).take(16).joinToString("") { "%02x".format(it) }

        private fun ipv4(bytes: ByteArray): Inet4Address = InetAddress.getByAddress(bytes) as Inet4Address

        private fun isPrivateIpv4(address: Inet4Address): Boolean {
            val b = address.address.map { it.toInt() and 0xff }
            return b[0] == 10 || (b[0] == 172 && b[1] in 16..31) || (b[0] == 192 && b[1] == 168)
        }

        private fun isValidCandidateAddress(address: Inet4Address): Boolean {
            val b = address.address.map { it.toInt() and 0xff }
            if (address.isAnyLocalAddress || address.isLoopbackAddress || address.isMulticastAddress || address.isLinkLocalAddress) return false
            if (b[0] == 0 || b[0] >= 240 || b[0] == 255) return false
            if ((b[0] == 192 && b[1] == 0 && (b[2] == 0 || b[2] == 2)) ||
                (b[0] == 192 && b[1] == 31 && b[2] == 196) ||
                (b[0] == 192 && b[1] == 52 && b[2] == 193) ||
                (b[0] == 192 && b[1] == 88 && b[2] == 99) ||
                (b[0] == 198 && b[1] in 18..19) ||
                (b[0] == 198 && b[1] == 51 && b[2] == 100) ||
                (b[0] == 203 && b[1] == 0 && b[2] == 113)) return false
            return true
        }

        private fun isCanonicalNetwork(address: Inet4Address, prefixLength: Int): Boolean {
            val mask = (0xffffffffL shl (32 - prefixLength)) and 0xffffffffL
            return (toUnsignedInt(address) and mask) == toUnsignedInt(address)
        }

        private fun isUsableAddress(address: Inet4Address, network: Inet4Address, prefixLength: Int): Boolean {
            val base = toUnsignedInt(network)
            val value = toUnsignedInt(address)
            val size = 1L shl (32 - prefixLength)
            return isPrivateIpv4(address) && value > base && value < base + size - 1
        }

        private fun toUnsignedInt(address: Inet4Address): Long =
            ByteBuffer.wrap(address.address).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xffffffffL

        private fun fromUnsignedInt(value: Long): Inet4Address = ipv4(
            ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(value.toInt()).array(),
        )
    }
}
