package net.localnet.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import java.util.Base64

class QREnrollmentTest {
    private fun vectors(): Map<String, String> = javaClass.classLoader!!
        .getResourceAsStream("qr-enrollment-v1.golden.txt")!!
        .bufferedReader().useLines { lines ->
            lines.filter { it.isNotBlank() }.associate {
                val parts = it.split('=', limit = 2)
                parts[0] to parts[1]
            }
        }

    @Test
    fun addressRefreshKeepsRegistrationAndRejectsOtherHosts() {
        val old = QREnrollmentOffer.parse(vectors().getValue("qr"), nowSeconds = 1_799_999_900)
        val fresh = old.copy(secret = ByteArray(32), offerId = ByteArray(16),
            clientOverlay = InetAddress.getByName("10.77.0.9") as Inet4Address,
            candidates = listOf(old.candidates.first().copy(port = 44444)))
        val host = fresh.asHostInvitation()
        val updated = old.withHostEndpoints(host)
        assertEquals(old.copy(candidates = fresh.candidates), updated)
        val restored = PairingInvitation.parseShareCode(updated.asHostInvitation().shareCode(), validateExpiry = false)
        assertEquals(updated, old.withHostEndpoints(restored))
        for (invalid in listOf(host.copy(publicKey = ByteArray(32)), host.copy(networkId = ByteArray(16)),
            host.copy(deviceId = ByteArray(16)), host.copy(prefixLength = 16),
            host.copy(overlayAddress = old.clientOverlay), host.copy(candidates = emptyList()))) {
            assertThrows(IllegalArgumentException::class.java) { old.withHostEndpoints(invalid) }
        }
    }

    @Test
    fun parsesGoGoldenOfferAndMatchesRegistrationDatagrams() {
        val vectors = vectors()
        val offer = QREnrollmentOffer.parse(vectors.getValue("qr"), nowSeconds = 1_799_999_900)
        assertEquals("10.77.0.1", offer.hostOverlay.hostAddress)
        assertEquals("10.77.0.2", offer.clientOverlay.hostAddress)
        assertEquals("192.168.1.139", offer.candidates.single().address.hostAddress)
        assertEquals(54815, offer.candidates.single().port)

        val deviceId = ByteArray(16) { (it + 90).toByte() }
        val publicKey = ByteArray(32) { (it + 120).toByte() }
        val client = QREnrollmentClient(offer, deviceId, publicKey)
        assertEquals(vectors.getValue("register"), client.encodeRegister(1).toHex())
        assertEquals(vectors.getValue("status"), client.encodeStatus(2).toHex())
        val response = client.decodeResponse(vectors.getValue("response").hexToBytes(), expectedNonce = 1)
        assertEquals(QREnrollmentState.APPROVED, response.state)
        assertEquals("10.77.0.2", response.overlayAddress.hostAddress)
    }

    @Test
    fun rejectsExpiredTamperedAndOversizedOffers() {
        val code = vectors().getValue("qr")
        assertThrows(IllegalArgumentException::class.java) {
            QREnrollmentOffer.parse(code, nowSeconds = 1_800_000_000)
        }
        assertEquals("10.77.0.2", QREnrollmentOffer.parse(code, nowSeconds = 1_800_000_001, allowExpired = true).clientOverlay.hostAddress)
        val tamperedBytes = Base64.getUrlDecoder().decode(code.removePrefix(QREnrollmentOffer.PREFIX))
            .also { it[0] = (it[0].toInt() xor 1).toByte() }
        val tampered = QREnrollmentOffer.PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(tamperedBytes)
        assertThrows(IllegalArgumentException::class.java) {
            QREnrollmentOffer.parse(tampered, nowSeconds = 1_799_999_900)
        }
        assertThrows(IllegalArgumentException::class.java) {
            QREnrollmentOffer.parse(code + "A".repeat(3_000), nowSeconds = 1_799_999_900)
        }
    }

    @Test
    fun rejectsUnauthenticatedOrMismatchedWindowsResponses() {
        val vectors = vectors()
        val offer = QREnrollmentOffer.parse(vectors.getValue("qr"), nowSeconds = 1_799_999_900)
        val client = QREnrollmentClient(offer, ByteArray(16) { (it + 90).toByte() }, ByteArray(32) { (it + 120).toByte() })
        val tampered = vectors.getValue("response").hexToBytes().also { it[42] = (it[42].toInt() xor 1).toByte() }
        assertThrows(IllegalArgumentException::class.java) { client.decodeResponse(tampered, expectedNonce = 1) }
        assertThrows(IllegalArgumentException::class.java) {
            client.decodeResponse(vectors.getValue("response").hexToBytes(), expectedNonce = 2)
        }
        assertTrue(client.encodeRegister(1).size == 110)
    }

    @Test
    fun udpClientRegistersThenPollsUntilWindowsApproves() {
        val secret = ByteArray(32) { (it + 1).toByte() }
        val offerId = ByteArray(16) { (it + 33).toByte() }
        val hostKey = ByteArray(32) { (it + 65).toByte() }
        val deviceId = ByteArray(16) { (it + 90).toByte() }
        val publicKey = ByteArray(32) { (it + 120).toByte() }
        val hostOverlay = InetAddress.getByName("10.77.0.1") as Inet4Address
        val clientOverlay = InetAddress.getByName("10.77.0.2") as Inet4Address
        val offer = QREnrollmentOffer(
            ByteArray(16) { (it + 1).toByte() }, ByteArray(16) { (it + 17).toByte() }, hostKey,
            InetAddress.getByName("10.77.0.0") as Inet4Address, 24, hostOverlay, clientOverlay,
            System.currentTimeMillis() / 1000L + 300, offerId, secret,
            listOf(EndpointCandidate(0, InetAddress.getByName("127.0.0.1") as Inet4Address, 54815)),
        )
        val server = DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0))
        server.soTimeout = 5_000
        val serverFailure = AtomicReference<Throwable?>()
        val serverDone = CountDownLatch(1)
        val serverPort = server.localPort
        val clientOffer = offer.copy(candidates = listOf(EndpointCandidate(0, InetAddress.getByName("127.0.0.1") as Inet4Address, serverPort)))
        Thread {
            try {
                val registrationPacket = receive(server)
                val registration = registrationPacket.data.copyOf(registrationPacket.length)
                assertEquals(110, registration.size)
                assertTrue(registration.copyOfRange(0, 4).contentEquals(byteArrayOf(76, 78, 69, 82)))
                assertEquals(1, registration[5].toInt())
                assertTrue(MessageDigest.isEqual(
                    hmac(secret, "localnet-register-v1\u0000", registration.copyOfRange(0, 78)),
                    registration.copyOfRange(78, 110),
                ))
                val registrationNonce = ByteBuffer.wrap(registration, 70, 8).order(ByteOrder.BIG_ENDIAN).long
                send(server, registrationPacket, response(offer, deviceId, 1, registrationNonce))

                val statusPacket = receive(server)
                val status = statusPacket.data.copyOf(statusPacket.length)
                assertEquals(78, status.size)
                assertEquals(2, status[5].toInt())
                assertTrue(MessageDigest.isEqual(
                    hmac(secret, "localnet-status-v1\u0000", status.copyOfRange(0, 46)),
                    status.copyOfRange(46, 78),
                ))
                val statusNonce = ByteBuffer.wrap(status, 38, 8).order(ByteOrder.BIG_ENDIAN).long
                send(server, statusPacket, response(offer, deviceId, 2, statusNonce))
                val reconnect = receive(server)
                val nonce = ByteBuffer.wrap(reconnect.data, 38, 8).order(ByteOrder.BIG_ENDIAN).long
                send(server, reconnect, response(offer, deviceId, 2, nonce))
            } catch (error: Throwable) {
                serverFailure.set(error)
            } finally {
                server.close()
                serverDone.countDown()
            }
        }.start()

        var pendingSeen = false
        val result = QREnrollmentClient(clientOffer, deviceId, publicKey).awaitApproval(
            onPending = { pendingSeen = true },
            shouldContinue = { true },
        )
        assertEquals(QREnrollmentState.APPROVED, result.state)
        assertEquals("10.77.0.2", result.overlayAddress.hostAddress)
        assertTrue(pendingSeen)
        // The preferred mapped endpoint returns invalid datagrams. Only the LAN
        // response authenticates, so WireGuard must use the LAN port.
        DatagramSocket(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0)).use { invalid ->
            invalid.soTimeout = 3000
            val responder = Thread {
                repeat(3) { send(invalid, receive(invalid), ByteArray(114)) }
            }
            responder.start()
            val lan = clientOffer.candidates.single()
            val mixed = clientOffer.copy(candidates = listOf(lan.copy(kind = 1, port = invalid.localPort), lan))
            val verified = QREnrollmentClient(mixed, deviceId, publicKey).checkStatusOnce()
            assertEquals(QREnrollmentState.APPROVED, verified.state)
            assertEquals(lan, verified.endpoint)
            responder.join(3000)
        }
        assertTrue("fake Windows UDP server did not finish", serverDone.await(5, TimeUnit.SECONDS))
        serverFailure.get()?.let { throw AssertionError("fake Windows UDP server failed", it) }
    }


    @Test
    fun registrationSwitchesToRelayEndpointWhenDirectIsSilent() {
        val loopback = InetAddress.getByName("127.0.0.1") as Inet4Address
        val offer = QREnrollmentOffer.parse(vectors().getValue("qr"), nowSeconds = 1_799_999_900)
        val device = ByteArray(16) { (it + 90).toByte() }
        val publicKey = ByteArray(32) { (it + 120).toByte() }
        DatagramSocket(InetSocketAddress(loopback, 0)).use { silent ->
            DatagramSocket(InetSocketAddress(loopback, 0)).use { relay ->
                relay.soTimeout = 2_500
                val failure = AtomicReference<Throwable?>()
                val worker = Thread {
                    try {
                        val packet = receive(relay)
                        assertEquals(1, packet.data[5].toInt())
                        val nonce = ByteBuffer.wrap(packet.data, 70, 8).order(ByteOrder.BIG_ENDIAN).long
                        send(relay, packet, response(offer, device, 2, nonce))
                    } catch (error: Throwable) {
                        failure.set(error)
                    }
                }
                worker.isDaemon = true
                worker.start()
                val direct = EndpointCandidate(0, loopback, silent.localPort)
                val loopbackRelay = EndpointCandidate(0, loopback, relay.localPort)
                val client = QREnrollmentClient(offer.copy(candidates = listOf(direct)), device, publicKey)
                val result = withEnrollmentRelay(
                    direct = { client.awaitApproval({}, { true }, quickProbe = true) },
                    relay = { client.awaitApproval({}, { true }, listOf(loopbackRelay)) },
                )
                worker.join(2_500)
                failure.get()?.let { throw AssertionError("loopback relay failed", it) }
                assertEquals(QREnrollmentState.APPROVED, result.state)
            }
        }
    }

    @Test
    fun relayDoesNotOverrideAuthenticatedRejectionOrCancellation() {
        val denied = QREnrollmentState.REJECTED
        assertEquals(denied, withEnrollmentRelay(direct = { denied }, relay = { error("must not use relay") }))
        assertThrows(InterruptedException::class.java) {
            withEnrollmentRelay<Unit>(direct = { throw InterruptedException() }, relay = { error("must not use relay") })
        }
        assertThrows(EnrollmentUnreachableException::class.java) {
            withEnrollmentRelay<Unit>(direct = { throw EnrollmentUnreachableException("unreachable", null) }, relay = null)
        }
    }

    private fun receive(socket: DatagramSocket): DatagramPacket {
        val packet = DatagramPacket(ByteArray(256), 256)
        socket.receive(packet)
        return packet
    }

    private fun send(socket: DatagramSocket, request: DatagramPacket, response: ByteArray) {
        // The reply source must be the same UDP endpoint the Android client contacted.
        socket.send(DatagramPacket(response, response.size, request.address, request.port))
    }

    private fun response(offer: QREnrollmentOffer, deviceId: ByteArray, state: Int, nonce: Long): ByteArray {
        val base = ByteBuffer.allocate(82).order(ByteOrder.BIG_ENDIAN)
            .put(byteArrayOf(76, 78, 69, 83)).put(1).put(state.toByte())
            .put(offer.offerId).put(deviceId).put(offer.clientOverlay.address)
            .put(offer.hostPublicKey).putLong(nonce).array()
        return base + hmac(offer.secret, "localnet-response-v1\u0000", base)
    }

    private fun hmac(secret: ByteArray, domain: String, message: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret, "HmacSHA256"))
        mac.update(domain.toByteArray(Charsets.UTF_8))
        return mac.doFinal(message)
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun String.hexToBytes(): ByteArray = ByteArray(length / 2) { index ->
        substring(index * 2, index * 2 + 2).toInt(16).toByte()
    }
}
