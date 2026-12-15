package net.localnet.android

import android.app.Activity
import android.annotation.SuppressLint
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.ViewGroup
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import com.wireguard.crypto.Key
import com.wireguard.crypto.KeyPair
import com.google.zxing.integration.android.IntentIntegrator
import net.localnet.android.core.EndpointCandidate
import net.localnet.android.core.CoordinatorAddress
import net.localnet.android.core.CoordinatorClient
import net.localnet.android.core.DirectSignal
import net.localnet.android.core.DirectUdpBridge
import net.localnet.android.core.TunnelBridge
import net.localnet.android.core.EnrollmentUnreachableException
import net.localnet.android.core.PairingInvitation
import net.localnet.android.core.QREnrollmentClient
import net.localnet.android.core.QREnrollmentOffer
import net.localnet.android.core.QREnrollmentState
import net.localnet.android.core.RelayBridge
import net.localnet.android.core.withEnrollmentRelay
import net.localnet.android.security.SecureStore
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.Inet4Address
import java.security.SecureRandom
import java.util.concurrent.Executors

@SuppressLint("SetTextI18n")
class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private val enrollmentWorker = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val pollTunnelState = object : Runnable {
        override fun run() {
            refreshTunnelState()
            mainHandler.postDelayed(this, 3_000)
        }
    }
    private lateinit var store: SecureStore
    private lateinit var app: LocalNetApplication
    private lateinit var statusText: TextView
    private lateinit var connectionText: TextView
    private lateinit var handshakeText: TextView
    private lateinit var trafficText: TextView
    @Volatile private var connectedEndpoint: EndpointCandidate? = null
    @Volatile private var lastConnectError: String? = null
    private lateinit var endpointText: TextView
    private lateinit var registrationText: TextView
    private lateinit var hostText: TextView
    private lateinit var networkText: TextView
    private lateinit var connectButton: Button
    private lateinit var fingerprintCheck: CheckBox
    private lateinit var scanQrButton: Button

    private var hostInvitation: PairingInvitation? = null
    private var qrEnrollmentOffer: QREnrollmentOffer? = null
    private var localAddress: Inet4Address? = null
    private var hostFingerprintConfirmed = false
    private var qrEnrollmentApproved = false
    private var legacyApprovalConfirmed = false
    private var busy = false
    private var pendingVpnPermission = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        app = application as LocalNetApplication
        store = SecureStore(this)
        buildLayout()
        restoreState()
        refreshTunnelState()
    }

    private lateinit var identityPanel: LinearLayout
    private lateinit var relayButton: Button

    private fun buildLayout() {
        val density = resources.displayMetrics.density
        fun dp(value: Int) = (value * density).toInt()
        val white = 0xffeff6ff.toInt()
        val muted = 0xffb7c8dd.toInt()
        val mint = 0xff62e3bc.toInt()
        val page = 0xff0a1220.toInt()
        fun shape(color: Int, radius: Int) = android.graphics.drawable.GradientDrawable().apply {
            setColor(color)
            cornerRadius = dp(radius).toFloat()
        }
        fun label(value: String, size: Float, color: Int = muted) = TextView(this).apply {
            text = value
            textSize = size
            setTextColor(color)
            setLineSpacing(dp(2).toFloat(), 1f)
            if (size >= 18f) setTypeface(typeface, android.graphics.Typeface.BOLD)
        }
        fun action(value: String, primary: Boolean = false) = Button(this).apply {
            text = value
            isAllCaps = false
            textSize = 16f
            minHeight = dp(52)
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setTextColor(if (primary) page else white)
            background = android.graphics.drawable.RippleDrawable(
                android.content.res.ColorStateList.valueOf(0x33000000),
                shape(if (primary) mint else 0xff28415e.toInt(), 14), null
            )
        }
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(20), dp(18), dp(32))
        }
        setContentView(ScrollView(this).apply {
            fitsSystemWindows = true
            setBackgroundColor(page)
            addView(content)
        })
        fun LinearLayout.row(item: android.view.View, gap: Int = 8) {
            addView(item, marginParams(0, dp(gap), 0, 0))
        }
        fun panel(title: String) = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = shape(0xff142237.toInt(), 22)
            setPadding(dp(18), dp(18), dp(18), dp(18))
            row(label(title, 13f, mint).apply {
                letterSpacing = 0.08f
                if (android.os.Build.VERSION.SDK_INT >= 28) isAccessibilityHeading = true
            }, 0)
            content.row(this, 16)
        }
        content.row(LinearLayout(this).apply {
            gravity = android.view.Gravity.CENTER_VERTICAL
            addView(ImageView(this@MainActivity).apply {
                setImageResource(R.drawable.ic_localnet_logo)
                importantForAccessibility = android.view.View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }, LinearLayout.LayoutParams(dp(42), dp(42)))
            addView(label("LocalNet", 25f, white), LinearLayout.LayoutParams(0, -2, 1f).apply {
                marginStart = dp(10)
            })
            addView(label(packageManager.getPackageInfo(packageName, 0).versionName.orEmpty(), 13f))
        }, 0)
        val session = panel("СОЕДИНЕНИЕ")
        connectionText = label("Нет подключения", 22f, white)
        statusText = label("", 14f)
        endpointText = label("", 15f, white)
        connectButton = action("Подключить", true).apply { setOnClickListener { toggleTunnel() } }
        session.row(connectionText)
        session.row(endpointText)
        session.row(statusText)
        session.row(connectButton, 16)

        val pairing = panel("ПОДКЛЮЧЕНИЕ К ПК")
        registrationText = label("Откройте LocalNet на ПК и отсканируйте QR-код регистрации.", 15f, white).apply {
            accessibilityLiveRegion = android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        pairing.row(registrationText)
        scanQrButton = action("Сканировать QR-код").apply {
            setOnClickListener {
                IntentIntegrator(this@MainActivity)
                    .setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
                    .setPrompt("Отсканируй одноразовый QR-код LocalNet на Windows")
                    .setBeepEnabled(false)
                    .setOrientationLocked(true)
                    .initiateScan()
            }
        }
        pairing.row(scanQrButton, 14)
        identityPanel = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        pairing.row(identityPanel, 0)
        hostText = label("", 14f, white)
        networkText = label("", 14f)
        identityPanel.row(hostText, 14)
        identityPanel.row(networkText)
        fingerprintCheck = CheckBox(this).apply {
            text = "Отпечаток ПК совпадает с указанным в Windows"
            setTextColor(0xffd5e5f7.toInt())
            setOnCheckedChangeListener { _, checked ->
                if (hostInvitation != null) {
                    hostFingerprintConfirmed = checked
                    store.putString(KEY_HOST_CONFIRMED, checked.toString())
                    updateActions()
                }
            }
        }
        fingerprintCheck.minimumHeight = dp(48)
        identityPanel.row(fingerprintCheck)
        val metrics = panel("ТРАФИК VPN")
        handshakeText = label("Последнее рукопожатие: —", 14f)
        trafficText = label("Получено: —    Отправлено: —", 15f, white)
        metrics.row(trafficText)
        metrics.row(handshakeText)
        relayButton = action("Настройки подключения").apply {
            setOnClickListener {
                android.app.AlertDialog.Builder(this@MainActivity)
                    .setTitle("Мобильная сеть")
                    .setItems(arrayOf("Реле LocalNet", "Прямой UDP · STUN")) { _, choice ->
                        configureRelay(coordinator = choice == 1)
                    }
                    .setNegativeButton("Отмена", null)
                    .show()
            }
        }
        content.row(relayButton, 16)
        content.row(label("Через VPN идут только данные виртуальной сети. Остальной интернет работает как обычно.", 13f), 12)
    }

    private fun refreshHostEndpoints(updated: QREnrollmentOffer) {
        if (busy || app.tunnelState == Tunnel.State.UP) return
        setBusy(true, "Проверка новых адресов Windows…")
        enrollmentWorker.execute {
            try {
                val id = requireNotNull(store.getBytes(KEY_DEVICE_ID))
                val key = KeyPair(Key.fromBytes(requireNotNull(store.getBytes(KEY_PRIVATE_KEY))))
                val client = QREnrollmentClient(updated, id, key.publicKey.bytes)
                val status = throughEnrollmentPaths(updated.hostOverlay) { endpoint, quickProbe ->
                    if (endpoint == null) client.checkStatusOnce(quickProbe = quickProbe)
                    else client.checkStatusOnce(listOf(endpoint))
                }
                check(status.state == QREnrollmentState.APPROVED) { "Windows не подтвердила действующую регистрацию" }
                val host = updated.asHostInvitation()
                val code = host.shareCode()
                store.putString(KEY_HOST_INVITATION, code)
                runOnUiThread {
                    qrEnrollmentOffer = updated
                    hostInvitation = host
                    hostText.text = "Хост: ${host.overlayAddress.hostAddress}\nОтпечаток ПК: ${PairingInvitation.fingerprint(host.publicKey)}\nАдрес подключения: ${describeEndpoint(host)}"
                    registrationText.text = "Адреса Windows обновлены. Адрес телефона сохранён: ${updated.clientOverlay.hostAddress}"
                    setBusy(false, "Адреса обновлены")
                }
            } catch (error: Exception) {
                runOnUiThread {
                    registrationText.text = "Адреса не обновлены: ${error.message}"
                    setBusy(false, "Сохранены прежние адреса")
                }
            }
        }
    }

    private fun importQREnrollmentOffer(code: String, replace: Boolean = false) {
        if (busy) return
        if (app.tunnelState == Tunnel.State.UP) {
            statusText.text = "Сначала отключи текущий VPN, затем сканируй QR-код"
            return
        }
        val parsed = try {
            QREnrollmentOffer.parse(code)
        } catch (error: Exception) {
            registrationText.text = "Ошибка QR: ${error.message}"
            return
        }
        val existing = qrEnrollmentOffer
        if (!replace && qrEnrollmentApproved && existing != null) {
            val updated = runCatching { existing.withHostEndpoints(parsed.asHostInvitation()) }.getOrNull()
            val dialog = android.app.AlertDialog.Builder(this)
                .setTitle(if (updated != null) "Обновить адреса Windows?" else "Заменить регистрацию?")
                .setMessage(if (updated != null) "Обновление сохранит ключ и адрес телефона. Новая регистрация заменит их и потребует одобрения на ПК."
                    else "QR относится к другой сети или компьютеру. Новая регистрация заменит текущий ключ и адрес телефона.")
                .setNegativeButton("Отмена", null)
                .setNeutralButton("Новая регистрация") { _, _ -> importQREnrollmentOffer(code, replace = true) }
            if (updated != null) dialog.setPositiveButton("Обновить адреса") { _, _ -> refreshHostEndpoints(updated) }
            dialog.show()
            return
        }
        // Cancel any previous pending poll before queuing the new offer.
        store.remove(KEY_ENROLLMENT_SECRET)
        setBusy(true, "Проверка одноразового QR-приглашения…")
        enrollmentWorker.execute {
            try {
                val offer = parsed
                val sameOffer = store.getString(KEY_QR_OFFER) == code
                val privateBytes = if (sameOffer) store.getBytes(KEY_PRIVATE_KEY) else null
                val selectedPrivateBytes = privateBytes ?: ByteArray(32).also { randomBytes(it) }.also {
                    store.putBytes(KEY_PRIVATE_KEY, it)
                }
                val keyPair = KeyPair(Key.fromBytes(selectedPrivateBytes))
                val deviceId = (if (sameOffer) store.getBytes(KEY_DEVICE_ID) else null) ?: ByteArray(16).also { randomBytes(it) }.also {
                    store.putBytes(KEY_DEVICE_ID, it)
                }
                val hostPairingInvitation = offer.asHostInvitation()
                val address = offer.clientOverlay

                store.putString(KEY_QR_OFFER, code)
                store.putBytes(KEY_ENROLLMENT_SECRET, offer.secret)
                store.putString(KEY_HOST_INVITATION, hostPairingInvitation.shareCode())
                store.putString(KEY_LOCAL_ADDRESS, address.hostAddress ?: throw IllegalStateException("Overlay IPv4 недоступен"))
                store.putString(KEY_HOST_CONFIRMED, "false")
                store.putString(KEY_QR_APPROVED, "false")
                store.putString(KEY_LEGACY_APPROVED, "false")
                store.remove(KEY_OWN_INVITATION)

                runOnUiThread {
                    qrEnrollmentOffer = offer
                    this@MainActivity.hostInvitation = hostPairingInvitation
                    localAddress = address
                    hostFingerprintConfirmed = false
                    qrEnrollmentApproved = false
                    legacyApprovalConfirmed = false
                    fingerprintCheck.isChecked = false
                    hostText.text = "Хост: ${offer.hostOverlay.hostAddress}\nОтпечаток ПК: ${PairingInvitation.fingerprint(offer.hostPublicKey)}\nАдрес подключения: ${describeEndpoint(hostPairingInvitation)}"
                    networkText.text = "Сеть: ${offer.overlayNetwork.hostAddress}/${offer.prefixLength}\nАдрес телефона зарезервирован Windows: ${address.hostAddress}\nОтпечаток телефона: ${PairingInvitation.fingerprint(keyPair.publicKey.bytes)}"
                    registrationText.text = "Регистрация устройства: отправка защищённого запроса…"
                    setBusy(false, "QR проверен. Сверь отпечаток хоста с Windows; регистрация ожидает подтверждения владельца.")
                    updateActions()
                }
                awaitQREnrollmentApproval(offer, deviceId, keyPair.publicKey.bytes)
            } catch (error: Exception) {
                runOnUiThread {
                    setBusy(false, "Ошибка QR-регистрации: ${error.message ?: error.javaClass.simpleName}")
                    registrationText.text = "Регистрация устройства: ошибка"
                    updateActions()
                }
            }
        }
    }

    private fun relayDialer(): (() -> RelayBridge)? = RelayBridge.configuredRelay(
        store.getString(KEY_RELAY_SERVER), store.getString(KEY_RELAY_TOKEN),
    )

    private fun alternateDialers(overlayHost: Inet4Address): List<() -> TunnelBridge> {
        val server = store.getString(KEY_COORDINATOR_SERVER)?.let { CoordinatorAddress.parse(it) }
        val credential = store.getString(KEY_COORDINATOR_TOKEN)
        val direct: (() -> TunnelBridge)? = if (server != null && credential != null) {
            {
                val key = CoordinatorClient.token(credential) ?: throw IOException("Некорректный токен UDP-координатора")
                try {
                    DirectUdpBridge.dial(server, key, overlayHost)
                } finally {
                    key.fill(0)
                }
            }
        } else null
        val stun = store.getString(KEY_COORDINATOR_SERVER)?.let(DirectSignal::server)
        val httpsOrigin = store.getString(KEY_RELAY_SERVER)
        val httpsToken = store.getString(KEY_RELAY_TOKEN)
        val assisted: (() -> TunnelBridge)? = if (stun != null && httpsOrigin != null && httpsToken != null) {
            { DirectSignal.dial(httpsOrigin, httpsToken, stun) }
        } else null
        return listOfNotNull(direct, assisted, relayDialer())
    }

    private fun <T> throughEnrollmentPaths(overlayHost: Inet4Address, operation: (EndpointCandidate?, Boolean) -> T): T {
        val dialers = alternateDialers(overlayHost)
        return withEnrollmentRelay(direct = { operation(null, dialers.isNotEmpty()) },
            relay = if (dialers.isEmpty()) null else ({
                var failure: Exception? = null
                for (dial in dialers) {
                    try {
                        return@withEnrollmentRelay dial().use { operation(it.localEndpoint, false) }
                    } catch (error: EnrollmentUnreachableException) {
                        failure = error
                    } catch (error: IOException) {
                        failure = error
                    }
                }
                throw requireNotNull(failure)
            }),
        )
    }

    private fun awaitQREnrollmentApproval(offer: QREnrollmentOffer, deviceId: ByteArray, publicKey: ByteArray) {
        val client = QREnrollmentClient(offer, deviceId, publicKey)
        try {
            val result = throughEnrollmentPaths(offer.hostOverlay) { endpoint, quickProbe ->
                client.awaitApproval(
                    onPending = {
                        runOnUiThread {
                            registrationText.text = "Регистрация устройства: ожидает подтверждения в Windows"
                            registrationText.setTextColor(0xffffcc80.toInt())
                        }
                    },
                    shouldContinue = {
                        !isFinishing && !isDestroyed && store.getString(KEY_QR_OFFER) != null &&
                            store.getBytes(KEY_ENROLLMENT_SECRET)?.contentEquals(offer.secret) == true
                    },
                    candidates = endpoint?.let(::listOf) ?: offer.candidates,
                    quickProbe = quickProbe,
                )
            }
            when (result.state) {
                QREnrollmentState.APPROVED -> {
                    store.putString(KEY_QR_APPROVED, "true")
                    runOnUiThread {
                        qrEnrollmentApproved = true
                        registrationText.text = "Регистрация подтверждена Windows. Теперь можно подключать VPN."
                        registrationText.setTextColor(0xff81c784.toInt())
                        statusText.text = "Устройство одобрено. Сверь отпечаток и нажми «Подключить»."
                        updateActions()
                    }
                }
                QREnrollmentState.REJECTED -> {
                    store.putString(KEY_QR_APPROVED, "false")
                    store.remove(KEY_ENROLLMENT_SECRET)
                    runOnUiThread {
                        qrEnrollmentApproved = false
                        registrationText.text = "Запрос регистрации отклонён в Windows. Создай новый QR для повторной попытки."
                        registrationText.setTextColor(0xffef9a9a.toInt())
                        updateActions()
                    }
                }
                QREnrollmentState.EXPIRED -> {
                    store.putString(KEY_QR_APPROVED, "false")
                    store.remove(KEY_ENROLLMENT_SECRET)
                    runOnUiThread {
                        qrEnrollmentApproved = false
                        registrationText.text = "QR-приглашение истекло. Создай новый QR в Windows."
                        registrationText.setTextColor(0xffef9a9a.toInt())
                        updateActions()
                    }
                }
                QREnrollmentState.PENDING -> Unit
            }
        } catch (error: Exception) {
            if (!isFinishing && !isDestroyed && store.getBytes(KEY_ENROLLMENT_SECRET)?.contentEquals(offer.secret) == true) runOnUiThread {
                registrationText.text = "Регистрация не завершена: ${error.message ?: error.javaClass.simpleName}"
                registrationText.setTextColor(0xffef9a9a.toInt())
                statusText.text = "Проверь, что LocalNet запущен на ПК и доступно собственное реле"
                updateActions()
            }
        }
    }

    private fun restoreState() {
        val code = store.getString(KEY_HOST_INVITATION) ?: return updateActions()
        try {
            val approved = store.getString(KEY_QR_APPROVED) == "true"
            val legacyApproved = store.getString(KEY_LEGACY_APPROVED) == "true"
            val qrCode = store.getString(KEY_QR_OFFER)
            val pendingSecret = store.getBytes(KEY_ENROLLMENT_SECRET)
            val invitation = PairingInvitation.parseShareCode(code, validateExpiry = !(approved || legacyApproved || pendingSecret != null))
            hostInvitation = invitation
            localAddress = store.getString(KEY_LOCAL_ADDRESS)?.let { java.net.InetAddress.getByName(it) as? Inet4Address }
            hostFingerprintConfirmed = store.getString(KEY_HOST_CONFIRMED) == "true"
            legacyApprovalConfirmed = legacyApproved
            qrEnrollmentApproved = approved
            qrEnrollmentOffer = if (qrCode != null && pendingSecret != null) {
                try { QREnrollmentOffer.parse(qrCode, allowExpired = approved).takeIf { it.secret.contentEquals(pendingSecret) }?.withHostEndpoints(invitation) } catch (_: Exception) { null }
            } else null
            if (qrCode != null && pendingSecret != null && qrEnrollmentOffer == null) {
                store.remove(KEY_ENROLLMENT_SECRET)
            }
            fingerprintCheck.isChecked = hostFingerprintConfirmed
            hostText.text = "Хост: ${invitation.overlayAddress.hostAddress}\nОтпечаток ПК: ${PairingInvitation.fingerprint(invitation.publicKey)}\nАдрес подключения: ${describeEndpoint(invitation)}"
            val phoneFingerprint = store.getBytes(KEY_PRIVATE_KEY)?.let { privateBytes ->
                PairingInvitation.fingerprint(KeyPair(Key.fromBytes(privateBytes)).publicKey.bytes)
            }
            networkText.text = "Сеть: ${invitation.overlayNetwork.hostAddress}/${invitation.prefixLength}\nАдрес телефона: ${localAddress?.hostAddress ?: "не назначен"}" +
                if (qrEnrollmentOffer != null && phoneFingerprint != null) "\nОтпечаток телефона: $phoneFingerprint" else ""
            registrationText.text = when {
                approved && qrEnrollmentOffer != null -> "Регистрация устройства: подтверждена Windows"
                approved -> "Одобрение сохранено, но токен проверки отсутствует — отсканируй QR снова"
                qrEnrollmentOffer != null -> "Регистрация устройства: ожидает подтверждения в Windows"
                qrCode != null -> "QR-приглашение истекло или ожидает повторного сканирования"
                else -> "Для регистрации отсканируйте QR-код Windows"
            }
            if (!approved && qrEnrollmentOffer != null && pendingSecret != null) {
                val deviceId = store.getBytes(KEY_DEVICE_ID) ?: throw IllegalStateException("ID телефона не найден")
                val publicKey = KeyPair(Key.fromBytes(store.getBytes(KEY_PRIVATE_KEY)
                    ?: throw IllegalStateException("Ключ телефона не найден"))).publicKey.bytes
                val offer = qrEnrollmentOffer!!
                enrollmentWorker.execute { awaitQREnrollmentApproval(offer, deviceId, publicKey) }
            }
            statusText.text = "Состояние: приглашение загружено"
        } catch (error: Exception) {
            statusText.text = "Состояние: приглашение истекло или повреждено — импортируй новое"
        }
        updateActions()
    }

    private fun toggleTunnel() {
        if (busy) return
        if (app.tunnelState == Tunnel.State.UP) {
            setBusy(true, "Отключение…")
            worker.execute {
                try {
                    app.backend.setState(app, Tunnel.State.DOWN, null)
                    runOnUiThread { setBusy(false, "Туннель отключён"); updateActions() }
                } catch (error: Exception) {
                    runOnUiThread { setBusy(false, "Ошибка отключения: ${error.message}"); updateActions() }
                }
            }
            return
        }
        val invitation = hostInvitation ?: return
        if (!hostFingerprintConfirmed) return
        if (!(qrEnrollmentApproved && qrEnrollmentOffer != null) && !legacyApprovalConfirmed) {
            statusText.text = "Сначала дождись подтверждения устройства в Windows"
            return
        }
        val permission = VpnService.prepare(this)
        if (permission != null) {
            pendingVpnPermission = true
            @Suppress("DEPRECATION")
            startActivityForResult(permission, VPN_PERMISSION_REQUEST)
        } else {
            startTunnel(invitation)
        }
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        val scanResult = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
        if (scanResult != null) {
            if (!scanResult.contents.isNullOrBlank()) {
                val scanned = scanResult.contents.trim()
                if (scanned.startsWith("localnet-relay-v1:")) importRelaySettings(scanned)
                else importQREnrollmentOffer(scanned)
            } else {
                statusText.text = "Сканирование QR отменено"
            }
            return
        }
        if (requestCode == VPN_PERMISSION_REQUEST && pendingVpnPermission) {
            pendingVpnPermission = false
            if (resultCode == RESULT_OK) hostInvitation?.let(::startTunnel)
            else statusText.text = "Состояние: разрешение Android VPN не предоставлено"
        }
    }

    private fun importRelaySettings(scanned: String) {
        if (busy || app.tunnelState == Tunnel.State.UP) {
            statusText.text = "Отключи LocalNet перед обновлением реле"
            return
        }
        val fields = scanned.removePrefix("localnet-relay-v1:").split('|')
        if (fields.size != 2 || fields[0].length > 260 || !RelayBridge.validConfiguration(fields[0], fields[1])) {
            statusText.text = "Некорректный QR реле"
            return
        }
        android.app.AlertDialog.Builder(this)
            .setTitle("Сохранить реле LocalNet?")
            .setMessage(fields[0])
            .setNegativeButton("Отмена", null)
            .setPositiveButton("Сохранить") { _, _ ->
                store.putString(KEY_RELAY_TOKEN, fields[1])
                store.putString(KEY_RELAY_SERVER, fields[0])
                statusText.text = "Адрес и токен реле сохранены"
            }.show()
    }

    private fun configureRelay(coordinator: Boolean = false) {
        if (busy || app.tunnelState == Tunnel.State.UP) {
            android.widget.Toast.makeText(this, "Сначала отключи LocalNet", android.widget.Toast.LENGTH_SHORT).show()
            return
        }
        val serverKey = if (coordinator) KEY_COORDINATOR_SERVER else KEY_RELAY_SERVER
        val tokenKey = if (coordinator) KEY_COORDINATOR_TOKEN else KEY_RELAY_TOKEN
        val fields = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val server = EditText(this).apply {
            hint = if (coordinator) "IPv4:8444 / stun:IPv4:3478" else "https://relay.example.org"
            setSingleLine()
            setText(store.getString(serverKey).orEmpty())
        }
        val credential = EditText(this).apply {
            hint = "Токен телефона (64 hex-символа)"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
            setSingleLine()
        }
        fields.addView(server)
        fields.addView(credential)
        val dialog = android.app.AlertDialog.Builder(this)
            .setTitle(if (coordinator) "Прямой UDP" else "Реле LocalNet")
            .setMessage(if (coordinator) "Для STUN сначала настройте реле. Введите stun:IPv4:порт без токена. Для собственного UDP-координатора укажите IPv4:порт и токен."
                else "Реле помогает установить прямое соединение и передаёт зашифрованные данные, если прямой UDP недоступен.")
            .setView(fields)
            .setNegativeButton("Отмена", null)
            .setNeutralButton("Отключить") { _, _ ->
                store.remove(serverKey)
                store.remove(tokenKey)
            }
            .setPositiveButton("Сохранить", null)
            .create()
        dialog.show()
        dialog.getButton(android.app.AlertDialog.BUTTON_POSITIVE).setOnClickListener {
            val address = server.text.toString().trim()
            val access = credential.text.toString().trim().ifEmpty {
                if (address == store.getString(serverKey)) store.getString(tokenKey).orEmpty() else ""
            }
            val valid = if (coordinator) {
                val parsed = CoordinatorAddress.parse(address)
                val bytes = CoordinatorClient.token(access)
                val assisted = DirectSignal.server(address) != null && RelayBridge.validConfiguration(
                    store.getString(KEY_RELAY_SERVER).orEmpty(), store.getString(KEY_RELAY_TOKEN).orEmpty(),
                )
                val validPair = assisted || (parsed != null && bytes != null)
                bytes?.fill(0)
                validPair
            } else RelayBridge.validConfiguration(address, access)
            if (!valid) {
                if (coordinator && address.startsWith("stun:")) {
                    server.error = "Проверьте адрес STUN и настройки реле"
                } else {
                    credential.error = "Нужны адрес и токен телефона из 64 hex-символов"
                }
                return@setOnClickListener
            }
            if (coordinator && DirectSignal.server(address) != null) store.remove(tokenKey)
            else store.putString(tokenKey, access)
            store.putString(serverKey, address)
            dialog.dismiss()
        }
    }

    private fun startTunnel(invitation: PairingInvitation) {
        if (!hostFingerprintConfirmed || (!(qrEnrollmentApproved && qrEnrollmentOffer != null) && !legacyApprovalConfirmed)) {
            statusText.text = "Подключение запрещено: нет подтверждения Windows или отпечаток не сверён"
            updateActions()
            return
        }
        val privateBytes = try {
            store.getBytes(KEY_PRIVATE_KEY) ?: throw IllegalStateException("Локальный ключ телефона не найден; импортируй приглашение заново")
        } catch (error: Exception) {
            statusText.text = "Ошибка ключа: ${error.message}"
            return
        }
        val address = localAddress ?: return
        val candidate = invitation.candidates.sortedBy { when (it.kind) { 1 -> 0; 2 -> 1; else -> 2 } }.firstOrNull()
        if (candidate == null) {
            statusText.text = "В приглашении нет адреса Windows."
            return
        }
        lastConnectError = null
        setBusy(true, "Проверяю прямое подключение:")
        worker.execute {
            var bridge: TunnelBridge? = null
            try {
                val key = Key.fromBytes(invitation.publicKey)
                val approvalClient = if (qrEnrollmentApproved) {
                    val offer = requireNotNull(qrEnrollmentOffer) { "QR-регистрация не восстановлена" }
                    val secret = requireNotNull(store.getBytes(KEY_ENROLLMENT_SECRET)) { "Ключ регистрации не найден" }
                    check(secret.contentEquals(offer.secret)) { "Ключ регистрации не совпадает с QR" }
                    val deviceId = requireNotNull(store.getBytes(KEY_DEVICE_ID)) { "ID телефона не найден" }
                    val publicKey = KeyPair(Key.fromBytes(privateBytes)).publicKey.bytes
                    QREnrollmentClient(offer, deviceId, publicKey)
                } else null
                val dialers = if (approvalClient != null) alternateDialers(invitation.overlayAddress) else emptyList()

                fun ensureApproved(status: net.localnet.android.core.VerifiedEnrollmentStatus): EndpointCandidate {
                    if (status.state != QREnrollmentState.APPROVED) {
                        store.putString(KEY_QR_APPROVED, "false")
                        runOnUiThread {
                            qrEnrollmentApproved = false
                            registrationText.text = "Windows не подтвердил регистрацию: ${status.state}"
                            updateActions()
                        }
                        throw IllegalStateException("Windows не подтвердил текущую регистрацию (${status.state})")
                    }
                    return status.endpoint
                }

                fun activate(endpoint: EndpointCandidate) {
                    val configText = buildString {
                        appendLine("[Interface]")
                        appendLine("PrivateKey = ${Key.fromBytes(privateBytes).toBase64()}")
                        appendLine("Address = ${address.hostAddress}/32")
                        appendLine("ListenPort = 51820")
                        appendLine("MTU = 1280")
                        appendLine()
                        appendLine("[Peer]")
                        appendLine("PublicKey = ${key.toBase64()}")
                        appendLine("AllowedIPs = ${invitation.overlayAddress.hostAddress}/32")
                        appendLine("Endpoint = ${endpoint.address.hostAddress}:${endpoint.port}")
                        appendLine("PersistentKeepalive = 25")
                    }
                    bridge?.expectWireGuard(51820)
                    val config = Config.parse(ByteArrayInputStream(configText.toByteArray(Charsets.UTF_8)))
                    app.backend.setState(app, Tunnel.State.UP, config)
                    app.replaceRelayBridge(bridge)
                    connectedEndpoint = endpoint
                }

                fun handshakeWithinWindow(): Boolean {
                    val deadline = android.os.SystemClock.elapsedRealtime() + 8_000L
                    do {
                        if ((app.backend.getStatistics(app).peer(key)?.latestHandshakeEpochMillis() ?: 0L) > 0) return true
                        Thread.sleep(250)
                    } while (android.os.SystemClock.elapsedRealtime() < deadline)
                    return false
                }

                var confirmed = false
                var pathFailure: Exception? = null
                val directApproval = try {
                    approvalClient?.checkStatusOnce(quickProbe = dialers.isNotEmpty())
                } catch (error: EnrollmentUnreachableException) {
                    if (dialers.isEmpty()) throw error
                    pathFailure = error
                    null
                }
                if (approvalClient == null || directApproval != null) {
                    activate(directApproval?.let(::ensureApproved) ?: candidate)
                    confirmed = handshakeWithinWindow()
                }
                for (dialPath in dialers) {
                    if (confirmed) break
                    if (app.tunnelState == Tunnel.State.UP) app.backend.setState(app, Tunnel.State.DOWN, null)
                    bridge?.close()
                    bridge = null
                    connectedEndpoint = null
                    val selected = try {
                        dialPath()
                    } catch (error: IOException) {
                        pathFailure = error
                        continue
                    }
                    bridge = selected
                    val approval = try {
                        requireNotNull(approvalClient).checkStatusOnce(listOf(selected.localEndpoint))
                    } catch (error: EnrollmentUnreachableException) {
                        pathFailure = error
                        selected.close()
                        bridge = null
                        continue
                    }
                    activate(ensureApproved(approval))
                    confirmed = handshakeWithinWindow()
                    if (!confirmed) pathFailure = null
                }
                if (!confirmed) throw pathFailure ?: IllegalStateException("Нет подтверждённого рукопожатия WireGuard")
                val connectedLabel = when (bridge?.isRelay) {
                    true -> "Подключено через реле LocalNet"
                    false -> "Прямое UDP-подключение через NAT подтверждено"
                    null -> "Прямое подключение подтверждено"
                }
                runOnUiThread { setBusy(false, connectedLabel); updateActions() }
            } catch (error: Exception) {
                if (app.tunnelState == Tunnel.State.UP) runCatching { app.backend.setState(app, Tunnel.State.DOWN, null) }
                app.replaceRelayBridge(null)
                bridge?.close()
                connectedEndpoint = null
                lastConnectError = "Подключение не установлено: ${error.message ?: error.javaClass.simpleName}"
                runOnUiThread { setBusy(false, lastConnectError.orEmpty()); updateActions() }
            } finally {
                privateBytes.fill(0)
            }
        }
    }

    private fun refreshTunnelState() {
        worker.execute {
            try {
                val state = app.backend.getState(app)
                val statistics = if (state == Tunnel.State.UP) app.backend.getStatistics(app) else null
                val hostKey = hostInvitation?.let { Key.fromBytes(it.publicKey) }
                val peerStatistics = if (statistics != null && hostKey != null) statistics.peer(hostKey) else null
                val handshakeMillis = peerStatistics?.latestHandshakeEpochMillis() ?: 0L
                val handshakeAgeMillis = if (handshakeMillis > 0) {
                    (System.currentTimeMillis() - handshakeMillis).coerceAtLeast(0)
                } else null
                val handshakeLabel = handshakeAgeMillis?.let(::formatHandshakeAge) ?: "ещё не было"
                val relayFailed = state == Tunnel.State.UP && app.relayBridgeFailed()
                val connectionLabel = when {
                    relayFailed -> "Реле LocalNet: связь потеряна. Переподключите VPN."
                    state != Tunnel.State.UP -> "Нет подключения"
                    handshakeAgeMillis == null -> "Ожидаем ответ ПК…"
                    handshakeAgeMillis <= HANDSHAKE_FRESHNESS_MILLIS -> "Связь с ПК подтверждена"
                    else -> "ПК давно не отвечал"
                }
                val connectionColor = when {
                    relayFailed -> 0xffffcc80.toInt()
                    state != Tunnel.State.UP -> 0xffaeb9c8.toInt()
                    handshakeAgeMillis != null && handshakeAgeMillis <= HANDSHAKE_FRESHNESS_MILLIS -> 0xff81c784.toInt()
                    else -> 0xffffcc80.toInt()
                }
                val received = statistics?.totalRx()?.let { android.text.format.Formatter.formatShortFileSize(this, it) } ?: "—"
                val sent = statistics?.totalTx()?.let { android.text.format.Formatter.formatShortFileSize(this, it) } ?: "—"
                val viaRelay = state == Tunnel.State.UP && app.hasRelayBridge()
                val viaCoordinator = state == Tunnel.State.UP && app.hasDirectBridge()
                val active = connectedEndpoint?.takeIf { state == Tunnel.State.UP }
                val endpoint = active?.let { "${it.address.hostAddress}:${it.port}" }
                    ?: hostInvitation?.let(::selectedEndpointLabel) ?: "—"
                runOnUiThread {
                    if (!busy) statusText.text = if (state == Tunnel.State.UP) "VPN включён" else "VPN выключен"
                    connectionText.text = if (state != Tunnel.State.UP) lastConnectError ?: connectionLabel else connectionLabel
                    connectionText.setTextColor(connectionColor)
                    handshakeText.text = "Последнее рукопожатие: $handshakeLabel"
                    trafficText.text = "Получено: $received    Отправлено: $sent"
                    endpointText.text = when {
                        viaRelay && app.usesWebSocketRelay() -> "Маршрут: реле LocalNet (WSS)"
                        viaRelay -> "Маршрут: реле LocalNet"
                        viaCoordinator -> "Маршрут: прямой UDP через NAT"
                        active != null -> "Маршрут: напрямую ($endpoint)"
                        else -> "ПК: " + (hostInvitation?.overlayAddress?.hostAddress ?: "не выбран")
                    }
                    updateActions()
                }
            } catch (_: Exception) {
                runOnUiThread {
                    if (app.tunnelState != Tunnel.State.UP) {
                        statusText.text = "VPN выключен"
                        connectionText.text = "Нет подключения"
                        handshakeText.text = "Последнее рукопожатие: —"
                    } else {
                        connectionText.text = "Связь с Windows: не удалось прочитать статистику"
                    }
                    trafficText.text = "Получено: —    Отправлено: —"
                    updateActions()
                }
            }
        }
    }

    private fun updateActions() {
        val imported = hostInvitation != null && localAddress != null
        val hasEndpoint = hostInvitation?.candidates?.isNotEmpty() == true
        val peerApproved = (qrEnrollmentApproved && qrEnrollmentOffer != null) || legacyApprovalConfirmed
        scanQrButton.isEnabled = !busy && app.tunnelState != Tunnel.State.UP
        val active = app.tunnelState == Tunnel.State.UP
        identityPanel.visibility = if (imported) android.view.View.VISIBLE else android.view.View.GONE
        relayButton.isEnabled = scanQrButton.isEnabled
        fingerprintCheck.isEnabled = imported && !busy && !active
        connectButton.visibility = if (imported || active) android.view.View.VISIBLE else android.view.View.GONE
        connectButton.isEnabled = !busy && (app.tunnelState == Tunnel.State.UP || (imported && hostFingerprintConfirmed && hasEndpoint && peerApproved))
        for (button in listOf(scanQrButton, connectButton, relayButton)) {
            button.alpha = if (button.isEnabled) 1f else 0.52f
        }
        connectButton.text = if (app.tunnelState == Tunnel.State.UP) "Отключить" else "Подключить"
    }

    private fun setBusy(value: Boolean, message: String) {
        busy = value
        statusText.text = "Состояние: $message"
        updateActions()
    }

    private fun describeEndpoint(invitation: PairingInvitation): String =
        invitation.candidates.joinToString { "${it.address.hostAddress}:${it.port} (тип ${it.kind})" }
            .ifBlank { "не указан" }

    private fun selectedEndpointLabel(invitation: PairingInvitation): String {
        val candidate = invitation.candidates.sortedBy { when (it.kind) { 1 -> 0; 2 -> 1; else -> 2 } }.firstOrNull()
        return candidate?.let { "${it.address.hostAddress}:${it.port}" } ?: "не указан"
    }

    private fun formatHandshakeAge(ageMillis: Long): String {
        val seconds = ageMillis / 1_000
        return when {
            seconds < 60 -> "$seconds с назад"
            seconds < 3_600 -> "${seconds / 60} мин ${seconds % 60} с назад"
            else -> "${seconds / 3_600} ч ${(seconds % 3_600) / 60} мин назад"
        }
    }

    private fun randomBytes(target: ByteArray) = SecureRandom().nextBytes(target)

    override fun onResume() {
        super.onResume()
        mainHandler.removeCallbacks(pollTunnelState)
        mainHandler.post(pollTunnelState)
    }

    override fun onPause() {
        mainHandler.removeCallbacks(pollTunnelState)
        super.onPause()
    }

    private fun marginParams(left: Int, top: Int, right: Int, bottom: Int) =
        LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
            setMargins(left, top, right, bottom)
        }

    override fun onDestroy() {
        mainHandler.removeCallbacks(pollTunnelState)
        worker.shutdown()
        enrollmentWorker.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private const val VPN_PERMISSION_REQUEST = 701
        private const val HANDSHAKE_FRESHNESS_MILLIS = 120_000L
        private const val KEY_PRIVATE_KEY = "identity.private"
        private const val KEY_DEVICE_ID = "identity.device_id"
        private const val KEY_HOST_INVITATION = "network.host_invitation"
        private const val KEY_LOCAL_ADDRESS = "network.local_address"
        private const val KEY_HOST_CONFIRMED = "network.host_confirmed"
        private const val KEY_OWN_INVITATION = "network.own_invitation"
        private const val KEY_QR_OFFER = "network.qr_offer"
        private const val KEY_ENROLLMENT_SECRET = "network.enrollment_secret"
        private const val KEY_COORDINATOR_SERVER = "coordinator.server"
        private const val KEY_COORDINATOR_TOKEN = "coordinator.token"
        private const val KEY_RELAY_SERVER = "relay.server"
        private const val KEY_RELAY_TOKEN = "relay.token"
        private const val KEY_QR_APPROVED = "network.qr_approved"
        private const val KEY_LEGACY_APPROVED = "network.legacy_approval_confirmed"
    }
}
