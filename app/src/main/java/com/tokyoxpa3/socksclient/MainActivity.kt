package com.tokyoxpa3.socksclient

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.ScrollView
import android.view.View
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import android.widget.AdapterView
import android.os.PowerManager
import android.net.Uri
import android.annotation.SuppressLint
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

class MainActivity : Activity() {

    companion object {
        private const val REQ_VPN_PERMISSION = 100
        private const val REQ_NOTIFICATION_PERMISSION = 200
        const val EXTRA_AUTO_START = "auto_start_from_tile"
    }

    private lateinit var etHost: EditText
    private lateinit var btnUseGateway: Button
    private lateinit var cbAutoGateway: CheckBox
    private lateinit var etPort: EditText
    private lateinit var etUser: EditText
    private lateinit var etPass: EditText
    private lateinit var etDns1: EditText
    private lateinit var etDns2: EditText
    private lateinit var etProfileName: EditText
    private lateinit var cbUdpInTcp: CheckBox
    private lateinit var cbRemoteDns: CheckBox
    private lateinit var cbAutoStart: CheckBox
    private lateinit var modeGroup: RadioGroup
    private lateinit var btnToggle: Button
    private lateinit var btnSelectApps: Button
    private lateinit var btnSaveProfile: Button
    private lateinit var btnDeleteProfile: Button
    private lateinit var btnExportProfiles: Button
    private lateinit var btnImportProfiles: Button
    private lateinit var spinnerProfile: Spinner
    private lateinit var tvStatus: TextView
    private lateinit var tvKillSwitch: TextView
    private lateinit var btnKillSwitch: Button
    private lateinit var btnBattery: Button
    private lateinit var cbCoexist: CheckBox
    private lateinit var tvCoexist: TextView

    private var pendingAutoStart = false
    private var autoFinishPending = false
    private val profileNames = mutableListOf<String>()

    /** 由程式同步 cbCoexist 時抑制其監聽器，避免「同步 → 觸發 → 再寫入」的回圈。 */
    private var suppressCoexistWrite = false

    private var networkCallbackRegistered = false

    // 網路變化（例如換熱點）時，若勾了「自動代入 Wi-Fi 閘道 IP」就更新伺服器欄位。
    private val gatewayNetworkCallback = object : android.net.ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: android.net.Network) {
            runOnUiThread { autoFillGatewayIfEnabled(notify = false) }
        }

        override fun onLinkPropertiesChanged(
            network: android.net.Network,
            linkProperties: android.net.LinkProperties
        ) {
            runOnUiThread { autoFillGatewayIfEnabled(notify = false) }
        }
    }

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == TunSocksService.ACTION_STATUS) {
                updateStatus(intent.getStringExtra("status"))
                // 開機自動啟動的「閃一下」：隧道建立成功後自動關閉
                if (autoFinishPending && TunSocksService.isRunning) {
                    autoFinishPending = false
                    finish()
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        DebugLog.init(this)
        // 螢幕旋轉等設定變更會重建 Activity。重建時不可重跑「開啟即連線」或「閃一下啟動」，
        // 否則使用者按了停止之後，只要轉一下螢幕隧道就會自己起來。
        val isRecreation = savedInstanceState != null
        pendingAutoStart = !isRecreation &&
            (intent?.getBooleanExtra(EXTRA_AUTO_START, false) ?: false)
        buildUi()
        // 開啟 App 即自動連線（像 sockstun）：非「閃一下」啟動、隧道未在跑、有已存設定 → 自動建立 VPN
        if (!isRecreation && !pendingAutoStart && !TunSocksService.isRunning &&
            !(Config.prefs(this).getString(Config.KEY_HOST, "") ?: "").isBlank()
        ) {
            attemptStart()
        }
        if (savedInstanceState == null) {
            DebugLog.getLastCrash()?.let { crash ->
                tvStatus.text = getString(R.string.last_crash_prefix, crash)
            } ?: DebugLog.getLastError()?.let { err ->
                tvStatus.text = getString(R.string.last_error_prefix, err)
            }
        }
        requestNotificationPermissionIfNeeded()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        pendingAutoStart = intent.getBooleanExtra(EXTRA_AUTO_START, false)
    }

    override fun onResume() {
        super.onResume()
        // Android 14+ (targetSdk 34)：context-registered receiver 必須指定 export flag，
        // 否則 SecurityException 直接崩潰（小米 Pad Mini / Android 15 上閃退的主因）。
        // ContextCompat.registerReceiver 於 API < 33 忽略 flag、API ≥ 33 套用 NOT_EXPORTED，
        // 單一呼叫涵蓋全版本，避免三參數 overload（API 33+）在舊裝置 NoSuchMethodError。
        ContextCompat.registerReceiver(
            this,
            statusReceiver,
            IntentFilter(TunSocksService.ACTION_STATUS),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        updateStatus(TunSocksService.lastStatus)
        refreshKillSwitch()
        // 從 App 清單頁回來後，勾選清單可能已變動（例如取消了 Pro）→ 重算開關狀態。
        // 也一併重探 Pro 是否已安裝／被解除安裝。
        syncCoexistSwitch()
        // [自動閘道] 回到前景時跟隨目前 Wi-Fi 閘道（熱點可能已換網段）
        autoFillGatewayIfEnabled(notify = false)
        registerGatewayCallback()

        // 開機「閃一下」：若在背景停留期間隧道已連上，回到前台時立即關閉
        if (autoFinishPending && TunSocksService.isRunning) {
            autoFinishPending = false
            finish()
            return
        }

        if (pendingAutoStart) {
            pendingAutoStart = false
            if (!TunSocksService.isRunning) {
                Toast.makeText(this, R.string.toast_starting, Toast.LENGTH_SHORT).show()
                attemptStart()
                autoFinishPending = true
            }
        }
    }

    override fun onPause() {
        super.onPause()
        unregisterReceiver(statusReceiver)
        unregisterGatewayCallback()
    }

    private fun registerGatewayCallback() {
        if (networkCallbackRegistered) return
        try {
            val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return
            cm.registerDefaultNetworkCallback(gatewayNetworkCallback)
            networkCallbackRegistered = true
        } catch (e: Exception) {
            android.util.Log.w("MainActivity", "registerDefaultNetworkCallback failed: ${e.message}")
        }
    }

    private fun unregisterGatewayCallback() {
        if (!networkCallbackRegistered) return
        networkCallbackRegistered = false
        try {
            getSystemService(android.net.ConnectivityManager::class.java)
                ?.unregisterNetworkCallback(gatewayNetworkCallback)
        } catch (e: Exception) {
            android.util.Log.w("MainActivity", "unregisterNetworkCallback failed: ${e.message}")
        }
    }

    /** 勾選自動閘道時，把伺服器欄位換成目前 Wi-Fi 預設閘道 IP（找不到則保留現值）。 */
    private fun autoFillGatewayIfEnabled(notify: Boolean) {
        if (!::cbAutoGateway.isInitialized || !cbAutoGateway.isChecked) return
        if (TunSocksService.isRunning) return
        val gw = WifiGateway.current(this) ?: return
        if (etHost.text.toString().trim() == gw) return
        etHost.setText(gw)
        prefs().edit().putString(Config.KEY_HOST, gw).apply()
        if (notify) {
            Toast.makeText(this, getString(R.string.toast_gateway_filled, gw), Toast.LENGTH_SHORT).show()
        }
    }

    /** 「代入閘道 IP」按鈕：手動抓一次目前 Wi-Fi 閘道，失敗時明確提示。 */
    private fun fillGatewayHostFromButton() {
        val gw = WifiGateway.current(this)
        if (gw == null) {
            Toast.makeText(this, R.string.toast_gateway_not_found, Toast.LENGTH_LONG).show()
            return
        }
        etHost.setText(gw)
        prefs().edit().putString(Config.KEY_HOST, gw).apply()
        Toast.makeText(this, getString(R.string.toast_gateway_filled, gw), Toast.LENGTH_SHORT).show()
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 32, 48, 48)
        }

        fun label(text: String) = TextView(this).apply {
            this.text = text
            textSize = 15f
            setPadding(0, 20, 0, 6)
        }

        etHost = EditText(this).apply { hint = getString(R.string.hint_host) }
        // [自動閘道] 手機熱點就是 Wi-Fi 預設閘道：一鍵代入或勾選自動跟隨
        btnUseGateway = Button(this).apply {
            text = getString(R.string.btn_use_gateway)
            setOnClickListener { fillGatewayHostFromButton() }
        }
        cbAutoGateway = CheckBox(this).apply {
            text = getString(R.string.label_auto_gateway)
            setPadding(0, 8, 0, 0)
        }
        val hostRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        hostRow.addView(etHost, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        hostRow.addView(btnUseGateway, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
        ))
        etPort = EditText(this).apply {
            hint = getString(R.string.hint_port)
            inputType = android.text.InputType.TYPE_CLASS_NUMBER
        }
        etDns1 = EditText(this).apply { hint = getString(R.string.hint_dns1) }
        etDns2 = EditText(this).apply { hint = getString(R.string.hint_dns2) }
        etUser = EditText(this).apply { hint = getString(R.string.hint_user) }
        etPass = EditText(this).apply {
            hint = getString(R.string.hint_pass)
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        etProfileName = EditText(this).apply { hint = getString(R.string.hint_profile_name) }

        btnToggle = Button(this).apply {
            text = getString(R.string.btn_start_tunnel)
            setOnClickListener {
                if (TunSocksService.isRunning) {
                    startService(Config.stopIntent(this@MainActivity))
                } else {
                    attemptStart()
                }
            }
        }
        btnSelectApps = Button(this).apply {
            text = getString(R.string.btn_select_apps)
            setOnClickListener {
                startActivity(Intent(this@MainActivity, AppListActivity::class.java))
            }
        }
        tvStatus = TextView(this).apply {
            textSize = 14f
            setPadding(0, 24, 0, 0)
        }

        cbUdpInTcp = CheckBox(this).apply {
            text = getString(R.string.label_udp_in_tcp)
            setPadding(0, 8, 0, 0)
        }
        cbRemoteDns = CheckBox(this).apply {
            text = getString(R.string.label_remote_dns)
            setPadding(0, 8, 0, 0)
        }
        cbAutoStart = CheckBox(this).apply {
            text = getString(R.string.label_auto_start)
            setPadding(0, 8, 0, 0)
        }
        tvKillSwitch = TextView(this).apply {
            textSize = 14f
            setPadding(0, 8, 0, 0)
        }
        btnKillSwitch = Button(this).apply {
            text = getString(R.string.btn_vpn_settings)
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
            }
        }
        btnBattery = Button(this).apply {
            text = getString(R.string.btn_battery_optimization)
            setOnClickListener { onBatteryClick() }
        }

        // 隧道模式
        modeGroup = RadioGroup(this).apply { orientation = RadioGroup.VERTICAL }
        fun modeBtn(text: String, id: Int) = RadioButton(this).apply {
            this.text = text
            id.let { setId(it) }
        }
        modeGroup.addView(modeBtn(getString(R.string.label_mode_global), Config.MODE_GLOBAL))
        modeGroup.addView(modeBtn(getString(R.string.label_mode_allowlist), Config.MODE_ALLOWLIST))
        modeGroup.addView(modeBtn(getString(R.string.label_mode_exclude), Config.MODE_EXCLUDE))

        // 同機共存開關（僅在偵測到 5G Proxy Pro 時顯示）。
        // 它是 (隧道模式, 勾選清單) 的衍生值 —— 開＝排除模式且已勾選 Pro，不持有自己的狀態。
        // 因此把它打開會連帶把模式切到「排除勾選的 App」：電台按鈕會同步跳過去，是可見行為。
        cbCoexist = CheckBox(this).apply {
            text = getString(R.string.label_coexist)
            setPadding(0, 12, 0, 0)
        }
        tvCoexist = TextView(this).apply {
            textSize = 12f
            alpha = 0.75f
            setPadding(0, 0, 0, 4)
        }

        // 設定檔
        spinnerProfile = Spinner(this)
        btnSaveProfile = Button(this).apply { text = getString(R.string.btn_save_profile) }
        btnDeleteProfile = Button(this).apply { text = getString(R.string.btn_delete_profile) }
        val profileRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        profileRow.addView(btnSaveProfile, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        profileRow.addView(btnDeleteProfile, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        // 匯出 / 匯入（剪貼簿 JSON 往返，方便跨裝置搬移設定）
        btnExportProfiles = Button(this).apply { text = getString(R.string.btn_export_profiles) }
        btnImportProfiles = Button(this).apply { text = getString(R.string.btn_import_profiles) }
        val ioRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        ioRow.addView(btnExportProfiles, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        ioRow.addView(btnImportProfiles, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))

        root.addView(label(getString(R.string.label_server)))
        root.addView(hostRow)
        root.addView(cbAutoGateway)
        root.addView(etPort)
        root.addView(label(getString(R.string.label_dns)))
        root.addView(etDns1)
        root.addView(etDns2)
        root.addView(label(getString(R.string.label_auth)))
        root.addView(etUser)
        root.addView(etPass)
        root.addView(label(getString(R.string.label_mode)))
        root.addView(modeGroup)
        root.addView(cbCoexist)
        root.addView(tvCoexist)
        // App 按鈕貼近「僅排除以下 App」選項
        root.addView(btnSelectApps)
        root.addView(btnToggle)
        root.addView(label(getString(R.string.label_other)))
        root.addView(cbUdpInTcp)
        root.addView(cbRemoteDns)
        root.addView(cbAutoStart)
        root.addView(tvKillSwitch)
        root.addView(btnKillSwitch)
        root.addView(btnBattery)
        root.addView(label(getString(R.string.label_profiles)))
        root.addView(etProfileName)
        root.addView(spinnerProfile)
        root.addView(profileRow)
        root.addView(ioRow)
        root.addView(tvStatus)

        val scroll = ScrollView(this).apply {
            isFillViewport = true
            addView(root)
        }
        setContentView(scroll)

        // targetSdk 35 強制 edge-to-edge，把系統列 insets 加進 ScrollView padding，避免內容被狀態列/導覽列遮住
        ViewCompat.setOnApplyWindowInsetsListener(scroll) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        val prefs = Config.prefs(this)
        etHost.setText(prefs.getString(Config.KEY_HOST, ""))
        etPort.setText(prefs.getString(Config.KEY_PORT, Config.DEFAULT_PORT.toString()))
        etUser.setText(Config.getSecret(this, Config.KEY_USER))
        etPass.setText(Config.getSecret(this, Config.KEY_PASS))
        etDns1.setText(prefs.getString(Config.KEY_DNS1, Config.DEFAULT_DNS1))
        etDns2.setText(prefs.getString(Config.KEY_DNS2, Config.DEFAULT_DNS2))
        cbUdpInTcp.isChecked = prefs.getBoolean(Config.KEY_UDP_IN_TCP, false)
        cbRemoteDns.isChecked = prefs.getBoolean(Config.KEY_REMOTE_DNS, Config.DEFAULT_REMOTE_DNS)
        cbAutoStart.isChecked = prefs.getBoolean(Config.KEY_AUTO_START, false)
        // 勾選/取消當下立即存檔，確保重開機使用最新設定（不必等到按下「啟動」）
        cbAutoStart.setOnCheckedChangeListener { _, checked ->
            prefs.edit().putBoolean(Config.KEY_AUTO_START, checked).apply()
        }
        cbAutoGateway.isChecked = prefs.getBoolean(Config.KEY_AUTO_GATEWAY, false)
        cbAutoGateway.setOnCheckedChangeListener { _, checked ->
            prefs.edit().putBoolean(Config.KEY_AUTO_GATEWAY, checked).apply()
            if (checked) autoFillGatewayIfEnabled(notify = true)
        }

        // 同機共存預設**不開啟**：不代使用者動模式或勾選清單，開關只反映現況。
        modeGroup.check(prefs.getInt(Config.KEY_MODE, Config.MODE_GLOBAL))

        // 模式一改就立即落地。原本只在按下「啟動」時才寫 KEY_MODE，導致「先改模式、
        // 未按啟動就進 App 清單頁」時，該頁讀到的是舊模式（提示文字與實際不符）。
        modeGroup.setOnCheckedChangeListener { _, id ->
            prefs.edit().putInt(Config.KEY_MODE, id).apply()
            // 切到「指定 App」時把 Pro 擋在白名單外 —— Pro 不得進隧道（見 Coexist.sanitize）
            enforceCoexistInvariant()
            syncCoexistSwitch()
        }

        cbCoexist.setOnCheckedChangeListener { _, checked ->
            if (suppressCoexistWrite) return@setOnCheckedChangeListener
            val cur = prefs.getInt(Config.KEY_MODE, Config.MODE_GLOBAL)
            val sel = currentSelectedApps()
            val next = if (checked) Coexist.turnOn(cur, sel) else Coexist.turnOff(cur, sel)
            applyCoexistState(next)
            // 模式可能被 turnOn 改成排除 → 電台按鈕同步跳過去（可見，不是隱藏行為）
            if (modeGroup.checkedRadioButtonId != next.mode) modeGroup.check(next.mode)
            syncCoexistSwitch()
        }

        syncCoexistSwitch()

        setupProfileUi()

        refreshProfileSpinner()
    }

    private fun currentSelectedApps(): Set<String> =
        prefs().getStringSet(AppListActivity.KEY_APPS, emptySet()) ?: emptySet()

    /** 模式與勾選清單必須同時寫入，否則中途讀取會看到「新模式 + 舊清單」的不一致組合。 */
    private fun applyCoexistState(state: Coexist.State) {
        prefs().edit()
            .putInt(Config.KEY_MODE, state.mode)
            .putStringSet(AppListActivity.KEY_APPS, state.selected)
            .apply()
    }

    /** 5G Proxy Pro 是否已安裝（本 App 具備 QUERY_ALL_PACKAGES，看得到）。 */
    private fun isProInstalled(): Boolean = try {
        packageManager.getPackageInfo(Coexist.PRO_PACKAGE, 0)
        true
    } catch (e: Exception) {
        false
    }

    /**
     * 把「同機共存」開關與其說明同步成 (隧道模式, 勾選清單) 的衍生結果。
     *
     * 開關只反映狀態、不持有狀態：在 App 清單頁把 Pro 取消勾選、或在此切換模式，
     * 下一次同步就會反映出來 —— 所以不存在「開關說開了、清單卻沒勾」的不一致。
     * Pro 未安裝時整個區塊隱藏（這個概念不適用）。
     */
    /** 把「Pro 不得進隧道」的不變式套用到勾選清單（只有指定 App 模式會實際變動）。 */
    private fun enforceCoexistInvariant() {
        val mode = prefs().getInt(Config.KEY_MODE, Config.MODE_GLOBAL)
        val cur = currentSelectedApps()
        val fixed = Coexist.sanitize(mode, cur)
        if (fixed != cur) prefs().edit().putStringSet(AppListActivity.KEY_APPS, fixed).apply()
    }

    /** 同機共存開關可否操作：隧道未執行（設定已凍結），且該模式允許關閉。 */
    private fun coexistSwitchEnabled(): Boolean =
        !TunSocksService.isRunning &&
            !Coexist.isLocked(prefs().getInt(Config.KEY_MODE, Config.MODE_GLOBAL))

    private fun syncCoexistSwitch() {
        if (!::cbCoexist.isInitialized) return
        val installed = isProInstalled()
        cbCoexist.visibility = if (installed) View.VISIBLE else View.GONE
        tvCoexist.visibility = cbCoexist.visibility
        if (!installed) return

        val mode = prefs().getInt(Config.KEY_MODE, Config.MODE_GLOBAL)
        val on = Coexist.isOn(mode, currentSelectedApps())
        cbCoexist.isEnabled = coexistSwitchEnabled()
        if (cbCoexist.isChecked != on) {
            suppressCoexistWrite = true
            cbCoexist.isChecked = on
            suppressCoexistWrite = false
        }
        tvCoexist.text = getString(
            when {
                // 指定 App 模式下共存自動成立且不可關閉 → 顯示為已鎖定
                on && Coexist.isLocked(mode) -> R.string.coexist_locked
                on -> R.string.coexist_on
                mode == Config.MODE_EXCLUDE -> R.string.coexist_off_exclude
                else -> R.string.coexist_off_other_mode
            }
        )
    }

    private fun attemptStart() {
        try {
            // [自動閘道] 啟動前再抓一次目前 Wi-Fi 閘道，避免開著 App 期間熱點已換網段
            if (cbAutoGateway.isChecked) {
                WifiGateway.current(this)?.let { gw ->
                    if (etHost.text.toString().trim() != gw) {
                        etHost.setText(gw)
                        prefs().edit().putString(Config.KEY_HOST, gw).apply()
                    }
                }
            }
            val host = etHost.text.toString().trim()
            val port = etPort.text.toString().trim().toIntOrNull()
            // 保留 port == null 判斷以觸發智慧轉型；isServerValid 為分離函式，無法 smart-cast port 為非空
            if (port == null || !ConfigValidator.isServerValid(host, port)) {
                Toast.makeText(this, getString(R.string.toast_invalid_input), Toast.LENGTH_SHORT).show()
                return
            }
            val dns1 = etDns1.text.toString().trim()
            val dns2 = etDns2.text.toString().trim()
            if (!ConfigValidator.isDnsValid(dns1)) {
                Toast.makeText(this, getString(R.string.err_invalid_dns, dns1), Toast.LENGTH_LONG).show()
                return
            }
            if (!ConfigValidator.isDnsValid(dns2)) {
                Toast.makeText(this, getString(R.string.err_invalid_dns, dns2), Toast.LENGTH_LONG).show()
                return
            }

            prefs().edit()
                .putString(Config.KEY_HOST, host)
                .putString(Config.KEY_PORT, etPort.text.toString().trim())
                .putString(Config.KEY_DNS1, dns1)
                .putString(Config.KEY_DNS2, dns2)
                .putBoolean(Config.KEY_UDP_IN_TCP, cbUdpInTcp.isChecked)
                .putBoolean(Config.KEY_REMOTE_DNS, cbRemoteDns.isChecked)
                .putBoolean(Config.KEY_AUTO_START, cbAutoStart.isChecked)
                .putBoolean(Config.KEY_AUTO_GATEWAY, cbAutoGateway.isChecked)
                .putInt(Config.KEY_MODE, modeGroup.checkedRadioButtonId)
                .apply()
            Config.putSecret(this, Config.KEY_USER, etUser.text.toString().trim())
            Config.putSecret(this, Config.KEY_PASS, etPass.text.toString().trim())

            // 僅允許模式尚未勾選任何 App 時直接擋下，避免啟動後隧道不涵蓋任何 App
            val selectedApps =
                Config.prefs(this).getStringSet(AppListActivity.KEY_APPS, emptySet()) ?: emptySet()
            if (PerAppMode.isEmptyAllowlist(Config.mode(this), selectedApps)) {
                Toast.makeText(this, R.string.toast_allowlist_empty, Toast.LENGTH_LONG).show()
                return
            }

            Toast.makeText(this, getString(R.string.toast_starting), Toast.LENGTH_SHORT).show()
            android.util.Log.i("MainActivity", "Start button pressed, preparing VPN")

            val vpnIntent = VpnService.prepare(this)
            if (vpnIntent != null) {
                Toast.makeText(this, getString(R.string.toast_allow_vpn), Toast.LENGTH_LONG).show()
                startActivityForResult(vpnIntent, REQ_VPN_PERMISSION)
            } else {
                startTunnel(host, port)
            }
        } catch (e: Exception) {
            android.util.Log.e("MainActivity", "Start click error", e)
            DebugLog.recordError("點擊啟動時錯誤：${e.message}")
            Toast.makeText(this, getString(R.string.toast_start_failed, e.message), Toast.LENGTH_LONG).show()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PERMISSION) {
            if (resultCode == RESULT_OK) {
                val port = etPort.text.toString().trim().toIntOrNull() ?: Config.DEFAULT_PORT
                startTunnel(etHost.text.toString().trim(), port)
            } else {
                Toast.makeText(this, getString(R.string.toast_vpn_denied), Toast.LENGTH_SHORT).show()
            }
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_NOTIFICATION_PERMISSION) {
            val granted = grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                Toast.makeText(this, R.string.toast_notification_permission, Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun startTunnel(host: String, port: Int) {
        val intent = Intent(this, TunSocksService::class.java).apply {
            action = TunSocksService.ACTION_START
            putExtra(TunSocksService.EXTRA_HOST, host)
            putExtra(TunSocksService.EXTRA_PORT, port)
            putExtra(TunSocksService.EXTRA_USER, etUser.text.toString().trim())
            putExtra(TunSocksService.EXTRA_PASS, etPass.text.toString().trim())
            putExtra(TunSocksService.EXTRA_UDP_IN_TCP, cbUdpInTcp.isChecked)
            putExtra(TunSocksService.EXTRA_REMOTE_DNS, cbRemoteDns.isChecked)
        }
        try {
            startForegroundService(intent)
        } catch (e: Exception) {
            android.util.Log.e("MainActivity", "startForegroundService error", e)
            DebugLog.recordError(getString(R.string.toast_service_start_failed, e.message))
            Toast.makeText(this, getString(R.string.toast_service_start_failed, e.message), Toast.LENGTH_LONG).show()
        }
    }

    private fun setupProfileUi() {
        spinnerProfile.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: android.view.View?, position: Int, id: Long) {
                if (position == 0) return  // 佔位項目（載入設定檔…）
                val name = profileNames.getOrNull(position - 1) ?: return
                Profiles.find(this@MainActivity, name)?.let { p ->
                    etHost.setText(p.host)
                    etPort.setText(p.port)
                    etUser.setText(p.user)
                    etPass.setText(p.pass)
                    etDns1.setText(p.dns1)
                    etDns2.setText(p.dns2)
                    cbUdpInTcp.isChecked = p.udpInTcp
                    cbRemoteDns.isChecked = p.remoteDns
                    modeGroup.check(p.mode)
                    etProfileName.setText(p.name)
                    // 把此設定檔的 per-app 選擇與模式寫回 prefs，使下次啟動反映完整設定
                    Config.prefs(this@MainActivity).edit()
                        .putStringSet(AppListActivity.KEY_APPS, p.apps)
                        .putInt(Config.KEY_MODE, p.mode)
                        .apply()
                    // 設定檔可能把模式與勾選清單一起換掉 → 先套用不變式，再重算開關
                    enforceCoexistInvariant()
                    syncCoexistSwitch()
                }
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        btnSaveProfile.setOnClickListener {
            val name = etProfileName.text.toString().trim()
            if (name.isEmpty()) {
                Toast.makeText(this, R.string.toast_profile_name_empty, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            Profiles.save(this, currentProfile(name))
            Toast.makeText(this, R.string.toast_profile_saved, Toast.LENGTH_SHORT).show()
            refreshProfileSpinner()
        }

        btnDeleteProfile.setOnClickListener {
            val name = etProfileName.text.toString().trim()
            if (name.isEmpty()) {
                Toast.makeText(this, R.string.toast_profile_name_empty, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            Profiles.delete(this, name)
            Toast.makeText(this, R.string.toast_profile_deleted, Toast.LENGTH_SHORT).show()
            refreshProfileSpinner()
        }

        btnExportProfiles.setOnClickListener {
            val list = Profiles.load(this)
            if (list.isEmpty()) {
                Toast.makeText(this, R.string.toast_no_profiles, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val arr = org.json.JSONArray()
            list.forEach { arr.put(it.toExportJson()) }
            val cm = getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager
            cm.setPrimaryClip(android.content.ClipData.newPlainText("profiles", arr.toString()))
            Toast.makeText(this, R.string.toast_profiles_exported_no_secrets, Toast.LENGTH_SHORT).show()
        }

        btnImportProfiles.setOnClickListener {
            val cm = getSystemService(CLIPBOARD_SERVICE) as android.content.ClipboardManager
            val text = try {
                cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
            } catch (e: Exception) {
                null
            }
            if (text.isNullOrBlank()) {
                Toast.makeText(this, R.string.toast_profiles_invalid, Toast.LENGTH_LONG).show()
                return@setOnClickListener
            }
            var imported = 0
            try {
                if (text.startsWith("[")) {
                    val arr = org.json.JSONArray(text)
                    for (i in 0 until arr.length()) {
                        try {
                            Profiles.save(this, Profile.fromJson(arr.getJSONObject(i)))
                            imported++
                        } catch (e: Exception) {
                            android.util.Log.w("MainActivity", "import profile[$i] failed: ${e.message}")
                        }
                    }
                } else if (text.startsWith("{")) {
                    Profiles.save(this, Profile.fromJson(org.json.JSONObject(text)))
                    imported++
                }
            } catch (e: Exception) {
                android.util.Log.w("MainActivity", "import profiles parse failed: ${e.message}")
            }
            if (imported > 0) {
                refreshProfileSpinner()
                Toast.makeText(this, getString(R.string.toast_profiles_imported, imported), Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(this, R.string.toast_profiles_invalid, Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun currentProfile(name: String): Profile = Profile(
        name = name,
        host = etHost.text.toString().trim(),
        port = etPort.text.toString().trim(),
        user = etUser.text.toString().trim(),
        pass = etPass.text.toString().trim(),
        udpInTcp = cbUdpInTcp.isChecked,
        remoteDns = cbRemoteDns.isChecked,
        dns1 = etDns1.text.toString().trim(),
        dns2 = etDns2.text.toString().trim(),
        mode = modeGroup.checkedRadioButtonId,
        apps = Config.prefs(this).getStringSet(AppListActivity.KEY_APPS, emptySet()) ?: emptySet()
    )

    private fun refreshProfileSpinner() {
        profileNames.clear()
        profileNames.addAll(Profiles.names(this))
        val display = mutableListOf(getString(R.string.btn_load_profile))
        display.addAll(profileNames)
        val adapter = ArrayAdapter(this, android.R.layout.simple_spinner_item, display).apply {
            setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        }
        spinnerProfile.adapter = adapter
        spinnerProfile.setSelection(0)
    }

    private fun prefs() = Config.prefs(this)

    // 讀取系統 Always-on VPN / 封鎖無 VPN 設定，顯示斷線保護三態。
    // Android 12+ 起 always_on_vpn_app / always_on_vpn_lockdown 為 @hide 設定鍵，
    // 第三方 App 直接讀取會拋 SecurityException；隧道執行中改用服務端以 VpnService
    // 公開 API（isAlwaysOn / isLockdownEnabled）快取的值，未執行時才退回讀系統設定。
    private fun refreshKillSwitch() {
        val statusRes = if (TunSocksService.isRunning) {
            when (KillSwitch.statusFromServiceFlags(TunSocksService.lastLockdown, TunSocksService.lastAlwaysOn)) {
                KillSwitchStatus.NONE -> R.string.ks_status_none
                KillSwitchStatus.ALWAYS_ON -> R.string.ks_status_always_on
                KillSwitchStatus.LOCKDOWN -> R.string.ks_status_locked
            }
        } else {
            try {
                val pkg = Settings.Secure.getString(contentResolver, "always_on_vpn_app")
                val locked = Settings.Secure.getString(contentResolver, "always_on_vpn_lockdown") == "1"
                when (KillSwitch.status(packageName, pkg, locked)) {
                    KillSwitchStatus.NONE -> R.string.ks_status_none
                    KillSwitchStatus.ALWAYS_ON -> R.string.ks_status_always_on
                    KillSwitchStatus.LOCKDOWN -> R.string.ks_status_locked
                }
            } catch (e: Exception) {
                R.string.ks_status_unreadable
            }
        }
        tvKillSwitch.text = getString(R.string.label_kill_switch_status, getString(statusRes))
    }

    // 引導使用者將本 App 加入電池最佳化白名單，降低常駐 VPN 前台服務被 OEM 省電機制
    // 在背景悄悄終止的風險。此 App 以 F-Droid 發布，不受 Google Play 電池權限審核限制，
    // 故刻意使用 REQUEST_IGNORE_BATTERY_OPTIMIZATIONS（lint 的 BatteryLife 警告在此情境適用）。
    @SuppressLint("BatteryLife")
    private fun onBatteryClick() {
        val pm = getSystemService(PowerManager::class.java)
        if (pm.isIgnoringBatteryOptimizations(packageName)) {
            Toast.makeText(this, R.string.toast_battery_already, Toast.LENGTH_SHORT).show()
            return
        }
        try {
            startActivity(
                Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
                    .setData(Uri.parse("package:$packageName"))
            )
        } catch (e: Exception) {
            android.util.Log.e("MainActivity", "request ignore battery optimizations failed", e)
            Toast.makeText(this, getString(R.string.toast_battery_failed, e.message), Toast.LENGTH_LONG).show()
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIFICATION_PERMISSION)
        }
    }

    private fun updateStatus(text: String?) {
        tvStatus.text = text ?: ""
        // 啟動/停止共用單一按鈕：執行中顯示「停止隧道」，停止時顯示「啟動隧道」
        val running = TunSocksService.isRunning
        btnToggle.text = getString(if (running) R.string.btn_stop_tunnel else R.string.btn_start_tunnel)
        setConfigFieldsEnabled(!running)
    }

    // 隧道執行中鎖定組態欄位（伺服器/DNS/驗證/模式/App 選擇/連線選項/設定檔）：
    // 這些值在 VpnService.Builder.establish() 時就已固定、改動須等下次啟動才生效，
    // 禁止編輯可避免「改了卻沒用」的困惑。僅保留啟動/停止按鈕與開機自啟可操作。
    private fun setConfigFieldsEnabled(enabled: Boolean) {
        etHost.isEnabled = enabled
        btnUseGateway.isEnabled = enabled
        cbAutoGateway.isEnabled = enabled
        etPort.isEnabled = enabled
        etUser.isEnabled = enabled
        etPass.isEnabled = enabled
        etDns1.isEnabled = enabled
        etDns2.isEnabled = enabled
        cbUdpInTcp.isEnabled = enabled
        cbRemoteDns.isEnabled = enabled
        btnSelectApps.isEnabled = enabled
        // 同機共存開關改的是「模式 + 勾選清單」，同樣在 establish() 時就固定 → 一併鎖住。
        // 指定 App 模式下共存強制成立、不可關閉，那裡也維持鎖定（見 Coexist.isLocked）。
        cbCoexist.isEnabled = coexistSwitchEnabled()
        // RadioGroup 的 isEnabled 不會停用子 RadioButton，需逐一設定
        for (i in 0 until modeGroup.childCount) {
            modeGroup.getChildAt(i).isEnabled = enabled
        }
        etProfileName.isEnabled = enabled
        spinnerProfile.isEnabled = enabled
        btnSaveProfile.isEnabled = enabled
        btnDeleteProfile.isEnabled = enabled
        btnExportProfiles.isEnabled = enabled
        btnImportProfiles.isEnabled = enabled
    }
}