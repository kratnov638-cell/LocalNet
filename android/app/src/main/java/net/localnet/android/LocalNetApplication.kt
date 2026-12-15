package net.localnet.android

import android.app.Application
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import net.localnet.android.core.RelayBridge
import net.localnet.android.core.TunnelBridge

class LocalNetApplication : Application(), Tunnel {
    val backend: GoBackend by lazy { GoBackend(this) }

    @Volatile
    var tunnelState: Tunnel.State = Tunnel.State.DOWN
        private set

    @Volatile
    private var relayBridge: TunnelBridge? = null

    @Synchronized fun replaceRelayBridge(next: TunnelBridge?) {
        if (relayBridge !== next) relayBridge?.close()
        relayBridge = next
    }

    fun hasRelayBridge(): Boolean = (relayBridge as? RelayBridge)?.isOpen == true
    fun usesWebSocketRelay(): Boolean = (relayBridge as? RelayBridge)?.usesWebSocket == true
    fun relayBridgeFailed(): Boolean = (relayBridge as? RelayBridge)?.isOpen == false
    fun hasDirectBridge(): Boolean = relayBridge?.isRelay == false

    override fun getName(): String = "LocalNet"

    override fun onStateChange(newState: Tunnel.State) {
        tunnelState = newState
        if (newState == Tunnel.State.DOWN) replaceRelayBridge(null)
    }
}
