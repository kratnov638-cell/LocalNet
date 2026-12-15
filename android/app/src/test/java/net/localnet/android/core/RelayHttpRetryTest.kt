package net.localnet.android.core

import java.net.SocketTimeoutException
import javax.net.ssl.SSLHandshakeException
import org.junit.Assert.*
import org.junit.Test

class RelayHttpRetryTest {
    @Test fun recoversFromTimeoutAndOverlappingPoll() {
        var calls = 0
        val delays = mutableListOf<Long>()
        val result = withRelayRetries({ true }, { delays.add(it) }) {
            when (++calls) {
                1 -> throw SocketTimeoutException()
                2 -> throw TemporaryRelayResponse(429)
                else -> 42
            }
        }
        assertEquals(42, result)
        assertEquals(listOf(400L, 800L), delays)
    }

    @Test fun boundsRetryAndDoesNotRetryTlsErrors() {
        var calls = 0
        assertThrows(TemporaryRelayResponse::class.java) {
            withRelayRetries({ true }, {}) { calls++; throw TemporaryRelayResponse(503) }
        }
        assertEquals(4, calls)
        calls = 0
        assertThrows(SSLHandshakeException::class.java) {
            withRelayRetries({ true }, {}) { calls++; throw SSLHandshakeException("Untrusted") }
        }
        assertEquals(1, calls)
        assertFalse(isRetryableRelayStatus(401))
        assertFalse(isRetryableRelayStatus(403))
        assertFalse(isRetryableRelayStatus(302))
    }

    @Test fun stopsWhenRelayClosesDuringBackoff() {
        var opened = true
        var calls = 0
        assertThrows(java.io.IOException::class.java) {
            withRelayRetries({ opened }, { opened = false }) { calls++; throw SocketTimeoutException() }
        }
        assertEquals(1, calls)
    }
}
