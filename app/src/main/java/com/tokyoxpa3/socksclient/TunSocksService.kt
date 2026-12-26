package com.tokyoxpa3.socksclient

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.provider.Settings
import android.util.Log
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

class TunSocksService : VpnService() {

    companion object {
        const val TAG = "TunSocksService"
        const val NOTIFICATION_ID = 2001
        const val CHANNEL_ID = "tun_socks_channel_v2"
        const val FLASH_CHANNEL_ID = "tun_socks_flash_channel_v2"

        const val ACTION_START = "com.tokyoxpa3.socksclient.START"
        const val ACTION_STOP = "com.tokyoxpa3.socksclient.STOP"
        const val ACTION_RESTART = "com.tokyoxpa3.socksclient.RESTART"
        const val ACTION_STATUS = "com.tokyoxpa3.socksclient.STATUS"

        // 5G 高頻寬×高延遲（BDP 常 >1MB），relay socket buffer 太小會卡住吞吐量。
        // 在 connect 前設定，讓 kernel 直接以較大 window 協商。
        const val SOCKET_BUFFER_SIZE = 1 * 1024 * 1024

        const val EXTRA_HOST = "TUNNEL_HOST"
        const val EXTRA_PORT = "TUNNEL_PORT"
        const val EXTRA_USER = "TUNNEL_USER"
        const val EXTRA_PASS = "TUNNEL_PASS"
        const val EXTRA_UDP_IN_TCP = "TUNNEL_UDP_IN_TCP"
        const val EXTRA_REMOTE_DNS = "TUNNEL_REMOTE_DNS"
        const val EXTRA_BOOT_START = "TUNNEL_BOOT_START"

        private const val BACKGROUND_RETRY_DELAY_MS = 10_000L
        private const val MAX_BACKGROUND_RETRIES = 30

        // 自動重連看門狗：60 秒內 ≥3 次網路層連線失敗 → 判定伺服器斷線，
        // 以遞增延遲（10s×次數，上限 5 分鐘）自動重啟隧道；任一次成功即重置。
        private const val SERVER_FAIL_WINDOW_MS = 60_000L
        private const val SERVER_FAIL_THRESHOLD = 3
        private const val AUTO_RESTART_BASE_DELAY_MS = 10_000L
        private const val AUTO_RESTART_MAX_DELAY_MS = 300_000L

        // 常駐通知流量統計更新間隔
        private const val STATS_UPDATE_INTERVAL_MS = 3_000L
        // Samsung 開機後 establish() 需要該 App 至少一次在前台成功建立 VPN 才會放行背景呼叫；
        // 背景重試失敗幾次後，自動開啟 MainActivity（前台建立）再自動關閉
        private const val BOOT_FLASH_AFTER_RETRIES = 3

        // 軟重連解析伺服器主機名時，取用「底層網路」DNS 的傳輸型別優先序
        // （與 Android 選擇預設網路的偏好一致：Ethernet > Wi-Fi > Cellular）。
        private val UNDERLYING_TRANSPORTS = intArrayOf(
            NetworkCapabilities.TRANSPORT_ETHERNET,
            NetworkCapabilities.TRANSPORT_WIFI,
            NetworkCapabilities.TRANSPORT_CELLULAR
        )

        @Volatile
        var isRunning = false

        @Volatile
        var lastStatus = ""

        // 系統 Always-on VPN / lockdown 狀態（由 VpnService 公開 API 讀取，供 UI 顯示 Kill Switch 三態；
        // 相較讀 Settings.Secure 的 @hide 鍵，公開 API 在 Android 12+ 仍可正確取得）
        @Volatile
        var lastAlwaysOn = false

        @Volatile
        var lastLockdown = false
    }

    private val activeSockets = ConcurrentHashMap<Int, Any>()
    private val serviceScope = kotlinx.coroutines.CoroutineScope(
        kotlinx.coroutines.Dispatchers.IO + kotlinx.coroutines.SupervisorJob()
    )
    private val mainHandler = Handler(Looper.getMainLooper())

    // 供 underlyingDnsServers()（軟重連取底層網路 DNS）與 logNetworkContext() 使用。
    private val connectivityManager: ConnectivityManager?
        get() = try { getSystemService(ConnectivityManager::class.java) } catch (e: Exception) { null }

    // 開機自啟 / 磁貼 / START_STICKY 重建等背景啟動：網路與 DNS 在開機當下可能尚未就緒，
    // 失敗後定時重試（有界），避免隧道永遠起不來。
    private val backgroundStartRetry = object : Runnable {
        override fun run() { startTunnel(null) }
    }
    private var bootContext = false

    // 背景啟動重試狀態機（純邏輯，可獨立測試）；副作用留在 backgroundFail 執行
    private val backgroundRetry = BackgroundStartRetry(
        maxRetries = MAX_BACKGROUND_RETRIES,
        flashAfterRetries = BOOT_FLASH_AFTER_RETRIES,
        retryDelayMs = BACKGROUND_RETRY_DELAY_MS
    )

    // 啟動進行中標記：DNS 解析移到背景執行緒後，防止「解析期間按下停止／重啟」
    // 後舊的啟動流程又回頭完成 VPN 建立（stop/restart 會清除此旗標使流程失效）
    @Volatile
    private var startPending = false

    // 自動重連看門狗（純邏輯，可獨立測試）
    private val serverWatchdog = ServerWatchdog(
        clock = { android.os.SystemClock.elapsedRealtime() },
        failWindowMs = SERVER_FAIL_WINDOW_MS,
        failThreshold = SERVER_FAIL_THRESHOLD,
        baseDelayMs = AUTO_RESTART_BASE_DELAY_MS,
        maxDelayMs = AUTO_RESTART_MAX_DELAY_MS
    )
    private val serverEventLock = Any()
    private var autoRestartRunnable: Runnable? = null

    // 自動重啟進行中標記：讓「看門狗觸發的重啟」不重置退避計數（僅使用者/開機的全新啟動才重置）
    @Volatile
    private var autoRestartInProgress = false

    // 常駐通知流量統計更新協程
    private var statsJob: kotlinx.coroutines.Job? = null

    // 上次已顯示的流量摘要：數值未變時略過 notify，避免常駐通知每 3 秒無謂重建
    @Volatile
    private var lastStatsText: String? = null

    // 已浮上 UI 的伺服器錯誤事件碼（EVENT_OK=無錯誤），供去重並在成功後還原狀態字串
    @Volatile
    private var lastSurfacedServerError = NativeEngine.EVENT_OK

    override fun onCreate() {
        super.onCreate()
        isRunning = false
        DebugLog.init(this)
        lastStatus = getString(R.string.status_not_started)
        createNotificationChannel()
        NativeEngine.onSocketClosed = { fd ->
            val socket = activeSockets.remove(fd)
            if (socket is AutoCloseable) {
                try {
                    socket.close()
                } catch (e: Exception) {
                    Log.w(TAG, "close socket failed: ${e.message}")
                }
            }
        }
        NativeEngine.onServerEvent = { code -> onServerEvent(code) }
        // 引擎意外退出（epoll 錯誤等非停止路徑）→ 清除假運行狀態，讓 UI 回到可再次啟動。
        // 此回呼由原生引擎執行緒呼叫，轉派到 main thread 處理。
        NativeEngine.onEngineStopped = { unexpected -> mainHandler.post { handleEngineStopped(unexpected) } }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // [開機自啟] 先記下「使用者最後的意圖」，供 BootReceiver 判斷開機要不要還原。
        // 只有明確的 ACTION_STOP 才算「不要跑」；onRevoke（系統撤銷 VPN）與引擎意外停止
        // 走的是 stopTunnel() 而非這裡，旗標保持 true —— 那些不是使用者的意思，
        // 下次開機仍應還原。
        val prefs = Config.prefs(this)
        when (intent?.action) {
            ACTION_STOP -> {
                prefs.edit().putBoolean(Config.KEY_WAS_RUNNING, false).apply()
                stopTunnel()
            }
            ACTION_RESTART -> {
                prefs.edit().putBoolean(Config.KEY_WAS_RUNNING, true).apply()
                restartTunnel()
            }
            // ACTION_START、null（START_STICKY 被系統重建）→ 啟動（無 extras 時讀取已儲存設定）
            else -> {
                prefs.edit().putBoolean(Config.KEY_WAS_RUNNING, true).apply()
                startTunnel(intent)
            }
        }
        return START_STICKY
    }

    override fun onRevoke() {
        super.onRevoke()
        Log.w(TAG, "VPN revoked by system")
        mainHandler.removeCallbacks(backgroundStartRetry)
        // 斷線保護自癒：使用者已開啟 Always-on VPN 或 lockdown 時，系統撤銷 VPN
        // 不直接停服務，而是有界重試自動重連（復用開機自啟的 backgroundFail 退避與
        // Samsung full-screen intent 前台重新建立機制，避免斷網後無人接管）。
        if (lastAlwaysOn || lastLockdown) {
            Log.w(TAG, "Kill switch active — auto-recovering tunnel")
            bootContext = true
            backgroundRetry.reset()
            restartTunnel()
            return
        }
        backgroundRetry.reset()
        stopTunnel()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun startTunnel(intent: Intent?) {
        if (isRunning) {
            Log.i(TAG, "already running, ignore start")
            return
        }
        // 只在明確的開機 intent 更新 bootContext；重試（null intent）時保留原值
        if (intent?.hasExtra(EXTRA_BOOT_START) == true) {
            bootContext = intent.getBooleanExtra(EXTRA_BOOT_START, false)
        }
        val backgroundStart = intent == null || !intent.hasExtra(EXTRA_HOST)
        val prefs = Config.prefs(this)
        // 優先取 extras；無 extras（開機自啟 / 磁貼 / START_STICKY 重建）→ 讀取已儲存設定
        var host = intent?.getStringExtra(EXTRA_HOST)?.trim().orEmpty()
        var port = intent?.getIntExtra(EXTRA_PORT, Config.DEFAULT_PORT) ?: Config.DEFAULT_PORT
        var user = intent?.getStringExtra(EXTRA_USER)?.trim().orEmpty()
        var pass = intent?.getStringExtra(EXTRA_PASS)?.trim().orEmpty()
        var udpInTcp = intent?.getBooleanExtra(EXTRA_UDP_IN_TCP, false) ?: false
        var remoteDns = intent?.getBooleanExtra(EXTRA_REMOTE_DNS, Config.DEFAULT_REMOTE_DNS) ?: Config.DEFAULT_REMOTE_DNS
        if (host.isEmpty()) {
            host = prefs.getString(Config.KEY_HOST, "") ?: ""
            port = prefs.getString(Config.KEY_PORT, Config.DEFAULT_PORT.toString())?.toIntOrNull() ?: Config.DEFAULT_PORT
            user = Config.getSecret(this, Config.KEY_USER)
            pass = Config.getSecret(this, Config.KEY_PASS)
            udpInTcp = prefs.getBoolean(Config.KEY_UDP_IN_TCP, false)
            remoteDns = prefs.getBoolean(Config.KEY_REMOTE_DNS, Config.DEFAULT_REMOTE_DNS)
            // [自動閘道] 開機自啟／磁貼／START_STICKY 沒有 extras：勾選自動代入時，
            // 以目前 Wi-Fi 閘道覆蓋已存的舊 IP（手機熱點重開後網段會變）。
            if (prefs.getBoolean(Config.KEY_AUTO_GATEWAY, false)) {
                WifiGateway.current(this)?.let { gw ->
                    if (gw != host) {
                        Log.i(TAG, "Auto gateway: replacing saved host $host with $gw")
                        host = gw
                    }
                }
            }
            Log.i(TAG, "Using saved config: host=$host port=$port")
        }
        if (!ConfigValidator.isServerValid(host, port)) {
            fail(getString(R.string.err_bad_params))
            return
        }

        // 回寫有效設定，確保開機自啟 / 磁貼使用最新設定
        prefs.edit()
            .putString(Config.KEY_HOST, host)
            .putString(Config.KEY_PORT, port.toString())
            .putBoolean(Config.KEY_UDP_IN_TCP, udpInTcp)
            .putBoolean(Config.KEY_REMOTE_DNS, remoteDns)
            .apply()
        Config.putSecret(this, Config.KEY_USER, user)
        Config.putSecret(this, Config.KEY_PASS, pass)

        Log.i(TAG, "startTunnel: host=$host port=$port user=$user udpInTcp=$udpInTcp remoteDns=$remoteDns")

        try {
            // 一進服務就進入前台，避免 startForegroundService 5 秒限制。
            // 三參數 startForeground(id, notif, type) 為 API 29+，且 specialUse 型別僅 API 34+
            // 才有意義；因此 26–33 一律用兩參數版本（26–28 根本沒有三參數可呼叫，
            // 29–33 傳 specialUse 也無效）。既避免 26–28 NoSuchMethodError，也消除 API 34 常數誤用。
            val connectingNotif = createNotification(getString(R.string.notification_connecting))
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    connectingNotif,
                    android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NOTIFICATION_ID, connectingNotif)
            }

            publishStatus(getString(R.string.status_resolving))
            // 必須在 VPN 建立前解析，避免自己的 DNS 查詢被隧道捕捉。
            // DNS 解析是網路操作，移到 IO 執行緒避免主執行緒 ANR；完成後回主執行緒續建
            startPending = true
            serviceScope.launch(kotlinx.coroutines.Dispatchers.IO) {
                var resolved: String? = null
                var resolveErrMsg: String? = null
                try {
                    resolved = InetAddress.getByName(host).hostAddress
                } catch (e: Exception) {
                    resolveErrMsg = e.message
                }
                mainHandler.post { continueStartTunnel(resolved, resolveErrMsg, backgroundStart) }
            }
        } catch (e: Exception) {
            startPending = false
            Log.e(TAG, "startTunnel failed", e)
            val msg = getString(R.string.err_start, e.message)
            DebugLog.recordError(msg)
            if (backgroundStart) backgroundFail(msg) else fail(msg)
        }
    }

    // DNS 解析完成後於主執行緒接手：建立 TUN、套用 per-App、啟動原生引擎。
    // 有效設定已回寫 prefs，此處統一從 prefs 讀取。
    private fun continueStartTunnel(serverIp: String?, resolveErr: String?, backgroundStart: Boolean) {
        if (!startPending) return   // 解析期間已停止／重啟 → 放棄本次啟動
        val prefs = Config.prefs(this)
        val host = prefs.getString(Config.KEY_HOST, "") ?: ""
        val port = prefs.getString(Config.KEY_PORT, Config.DEFAULT_PORT.toString())?.toIntOrNull() ?: Config.DEFAULT_PORT
        val user = Config.getSecret(this, Config.KEY_USER)
        val pass = Config.getSecret(this, Config.KEY_PASS)
        val udpInTcp = prefs.getBoolean(Config.KEY_UDP_IN_TCP, false)
        val remoteDns = prefs.getBoolean(Config.KEY_REMOTE_DNS, Config.DEFAULT_REMOTE_DNS)
        try {
            if (serverIp == null) {
                startPending = false
                val msg = getString(R.string.err_resolve_host, resolveErr ?: host)
                if (backgroundStart) backgroundFail(msg) else fail(msg)
                return
            }
            Log.d(TAG, "Server resolved to $serverIp")
            logNetworkContext(host, serverIp)

            val builder = Builder()
            builder.setSession(getString(R.string.app_name))
            builder.setMtu(Config.TUN_MTU)
            builder.addAddress(Config.TUN_ADDR_V4, 32)
            builder.addAddress(Config.TUN_ADDR_V6, 128)
            // 只把公網單播導進隧道；私網／link-local／loopback／multicast 走本機直連，
            // 讓區網裝置（NAS、印表機、其他電腦）與 adb over WiFi 可正常連線。
            LanRoutes.v4().forEach { (addr, prefix) -> builder.addRoute(addr, prefix) }
            LanRoutes.v6().forEach { (addr, prefix) -> builder.addRoute(addr, prefix) }

            // DNS 伺服器（使用者可自訂；先驗數字 IP 格式，避免對 hostname 觸發 DNS 查詢）
            val dnsList = Config.dnsServers(this)
            if (dnsList.isEmpty()) {
                builder.addDnsServer(Config.DEFAULT_DNS1)
                builder.addDnsServer(Config.DEFAULT_DNS2)
            } else {
                dnsList.forEach { dns ->
                    try {
                        if (Config.isLiteralIp(dns) && InetAddress.getByName(dns).hostAddress != null) {
                            builder.addDnsServer(dns)
                            Log.d(TAG, "DNS server added: $dns")
                        }
                    } catch (e: Exception) {
                        Log.w(TAG, "Invalid DNS $dns: ${e.message}")
                    }
                }
            }

            applyPerAppMode(builder, prefs)

            val tunFd = builder.establish()
            if (tunFd == null) {
                startPending = false
                if (backgroundStart) {
                    backgroundFail(getString(R.string.err_vpn_establish))
                } else {
                    fail(getString(R.string.err_vpn_establish))
                }
                return
            }

            // 明確宣告「底層網路 = 系統預設網路」，讓系統在換網時自行更新本 VPN 的
            // underlying network；不呼叫的話它會停在 establish() 當下的那個網路。
            try {
                setUnderlyingNetworks(null)
            } catch (e: Exception) {
                Log.w(TAG, "setUnderlyingNetworks failed: ${e.message}")
            }

            // native lib 載入失敗（如 16KB page 裝置未對齊）時，直接報錯而不是崩潰
            if (!NativeEngine.isLibraryLoaded()) {
                startPending = false
                if (backgroundStart) {
                    backgroundFail(getString(R.string.err_native_lib))
                } else {
                    fail(getString(R.string.err_native_lib))
                }
                return
            }

            NativeEngine.socketProvider = { h, p, isUdp -> createProtectedSocket(h, p, isUdp) }
            NativeEngine.registerInstance()
            Log.d(TAG, "Calling native startTunnel")
            val result = NativeEngine.startTunnel(
                tunFd.detachFd(), serverIp, port, user, pass, udpInTcp, remoteDns,
                privateDnsPassthroughHost()
            )
            Log.d(TAG, "native startTunnel result: $result")

            startPending = false
            isRunning = true
            // 快取系統 Always-on VPN / lockdown 狀態，供 UI 顯示 Kill Switch 三態
            // isAlwaysOn / isLockdownEnabled 為 API 29+，minSdk 26 需防護
            lastAlwaysOn = Build.VERSION.SDK_INT >= 29 && isAlwaysOn
            lastLockdown = Build.VERSION.SDK_INT >= 29 && isLockdownEnabled
            backgroundRetry.reset()
            val wasAutoRestart = synchronized(serverEventLock) {
                val w = autoRestartInProgress
                autoRestartInProgress = false
                w
            }
            if (!wasAutoRestart) {
                // 使用者／開機／磁貼的全新啟動成功：自動重連退避歸零。
                // 看門狗自己的重啟不重置，否則退避永遠停在最小延遲。
                synchronized(serverEventLock) { serverWatchdog.reset() }
            }
            publishStatus(getString(R.string.status_tunnel_active, host, port))
            val nm = getSystemService(NotificationManager::class.java)
            nm.notify(NOTIFICATION_ID, createNotification(getString(R.string.notification_running)))

            // 流量統計：每 3 秒更新常駐通知（↑ App→伺服器、↓ 伺服器→App • session 數）
            statsJob?.cancel()
            lastStatsText = null
            statsJob = serviceScope.launch {
                while (isRunning) {
                    try {
                        val st = NativeEngine.getStats()
                        val text = statsText(st)
                        if (text != lastStatsText) {
                            lastStatsText = text
                            getSystemService(NotificationManager::class.java)?.notify(
                                NOTIFICATION_ID,
                                createNotification(text)
                            )
                        }
                    } catch (e: Exception) {
                        Log.w(TAG, "stats update failed: ${e.message}")
                    }
                    kotlinx.coroutines.delay(STATS_UPDATE_INTERVAL_MS)
                }
            }
        } catch (e: Exception) {
            startPending = false
            Log.e(TAG, "startTunnel failed", e)
            val msg = getString(R.string.err_start, e.message)
            DebugLog.recordError(msg)
            if (backgroundStart) backgroundFail(msg) else fail(msg)
        }
    }

    /**
     * Per-App 模式：
     *  - GLOBAL   ：所有 App 走隧道
     *  - ALLOWLIST：只有勾選的 App 走隧道（其餘走本機網路）
     *  - EXCLUDE  ：勾選的 App 走本機網路（其餘走隧道）
     */
    private fun applyPerAppMode(builder: Builder, prefs: android.content.SharedPreferences) {
        val mode = prefs.getInt(Config.KEY_MODE, Config.MODE_GLOBAL)
        val selected = (prefs.getStringSet(AppListActivity.KEY_APPS, emptySet())
            ?: emptySet()).filter { it.isNotBlank() }.toSet()

        // 僅 ALLOWLIST + API<30 需要完整已安裝清單（把未勾選者全部設為繞過隧道）
        val installed: Collection<String> =
            if (mode == Config.MODE_ALLOWLIST && Build.VERSION.SDK_INT < PerAppMode.API_ADD_ALLOWED) {
                packageManager.getInstalledApplications(0).map { it.packageName }
            } else {
                emptyList()
            }

        val plan = PerAppMode.compute(mode, selected, installed, Build.VERSION.SDK_INT)

        plan.disallowed.forEach { pkg ->
            try {
                builder.addDisallowedApplication(pkg)
                Log.d(TAG, "Excluding app from tunnel: $pkg")
            } catch (e: Exception) {
                Log.w(TAG, "addDisallowedApplication($pkg) failed: ${e.message}")
            }
        }
        plan.allowed.forEach { pkg ->
            try {
                builder.addAllowedApplication(pkg)
                Log.d(TAG, "Allowlisted app: $pkg")
            } catch (e: Exception) {
                Log.w(TAG, "addAllowedApplication($pkg) failed: ${e.message}")
            }
        }
    }

    private fun fail(msg: String) {
        DebugLog.recordError(msg)
        publishStatus(msg)
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (e: Exception) { Log.w(TAG, "stopForeground failed: ${e.message}") }
        stopSelf()
    }

    private fun backgroundFail(msg: String) {
        when (val d = backgroundRetry.onStartFailure(bootContext)) {
            is BackgroundStartRetry.Decision.Fail -> {
                Log.e(TAG, "Background start retries exhausted: $msg")
                fail(getString(R.string.err_start_retry_exhausted))
            }
            is BackgroundStartRetry.Decision.Retry -> {
                Log.i(TAG, "Background start failed ($msg), retry ${d.retryCount}/$MAX_BACKGROUND_RETRIES")
                publishStatus(getString(R.string.status_start_retrying, d.retryCount))
                if (d.launchFlash) launchAutoStartActivity()
                mainHandler.postDelayed(backgroundStartRetry, d.delayMs)
            }
        }
    }

    /**
     * Samsung 開機後背景 establish() 會被拒絕（需該 App 至少一次前台成功建立 VPN），
     * 且直接 startActivity 會被背景啟動限制（BAL）擋下，即使有前台服務。
     * 改用 full-screen intent 通知：螢幕關閉時系統直接開啟 Activity（前台建立），
     * 建立成功後 Activity 會自動關閉。
     */
    private fun launchAutoStartActivity() {
        Log.i(TAG, "Boot start still failing, launching MainActivity via full-screen intent")
        try {
            val i = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                putExtra(MainActivity.EXTRA_AUTO_START, true)
            }
            val pi = PendingIntent.getActivity(
                this, 3, i,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val nm = getSystemService(NotificationManager::class.java)
            nm.notify(
                NOTIFICATION_ID + 1,
                Notification.Builder(this, FLASH_CHANNEL_ID)
                    .setContentTitle(getString(R.string.app_name))
                    .setContentText(getString(R.string.notification_connecting))
                    .setSmallIcon(android.R.drawable.ic_dialog_info)
                    .setFullScreenIntent(pi, true)
                    .setAutoCancel(true)
                    .build()
            )
        } catch (e: Exception) {
            Log.e(TAG, "launchAutoStartActivity failed: ${e.message}")
            try {
                startActivity(
                    Intent(this, MainActivity::class.java).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        putExtra(MainActivity.EXTRA_AUTO_START, true)
                    }
                )
            } catch (e2: Exception) {
                Log.e(TAG, "launchAutoStartActivity fallback failed: ${e2.message}")
            }
        }
    }

    private fun stopTunnel() {
        mainHandler.removeCallbacks(backgroundStartRetry)
        backgroundRetry.reset()
        bootContext = false
        startPending = false   // 使仍在途中的啟動流程（背景 DNS 解析）失效
        // 使用者明確停止：自動重連退避一併歸零
        autoRestartInProgress = false
        synchronized(serverEventLock) { serverWatchdog.reset() }
        // 同步移除已排程的自動重啟 Runnable，避免「停止仍在途、isRunning 尚未歸零」的
        // 時間窗內觸發多餘的 softRestart() → reconnect()，與後續 stopTunnel 競爭。
        resetServerWatchdog()
        publishStatus(getString(R.string.status_stopping))
        serviceScope.launch {
            stopEngineSync()
            publishStatus(getString(R.string.status_stopped))
            try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (e: Exception) { Log.w(TAG, "stopForeground failed: ${e.message}") }
            stopSelf()
        }
    }

    // ---------- 診斷 ----------

    // ⚠️ 只給 logNetworkContext 當診斷值用。對 VPN App 而言這個值是「自己的 VPN 網路」，
    // **不可**拿它當「換網」的判準（歷史教訓：拿它判換網會造成無限重啟迴圈）。
    private fun activeNetworkId(): Any? =
        try { connectivityManager?.activeNetwork } catch (e: Exception) { null }

    // 啟動時把「伺服器位址 / 本機介面位址 / 目前預設網路」記成一行。
    // 換網後需要重建時，這一行能直接區分兩種完全不同的原因：
    //   ① 伺服器位址已不在本機任何介面上（同機共存 + Wi-Fi 換 IP → 位址真的失效）
    //   ② 位址沒變、壞在隧道狀態（→ 重建即可）
    // 沒有這一行，兩者只能靠猜。
    private fun logNetworkContext(host: String, serverIp: String) {
        val localAddrs = try {
            java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { nif -> nif.inetAddresses.toList().map { nif.name + "=" + it.hostAddress } }
                .joinToString(", ")
        } catch (e: Exception) {
            "unavailable: ${e.message}"
        }
        Log.i(TAG, "network context: server=$host -> $serverIp, default=${activeNetworkId()}, local=[$localAddrs]")
        // 軟重連解析伺服器主機名時會依序問這些 DNS（底層網路優先、設定值為後備，見 DnsCandidates）。
        // 有這一行，「主機名到底送給誰」就不必靠推論；底層網路換了 DNS 也看得出來。
        val dnsPlan = DnsCandidates.plan(underlyingDnsServers(), Config.dnsServers(this))
        Log.i(TAG, "soft-reconnect DNS order: " + dnsPlan.joinToString(" -> ") {
            if (it.fallback) "${it.server}(fallback)" else it.server
        })
    }

    /**
     * Android「私人 DNS」若為 hostname 模式（DoT），系統必須先把該主機名解析成**真實 IP**。
     * 那個解析走 VPN 網路自己宣告的 DNS，會被本引擎的 fake DNS 攔截成 198.18.x.x
     * → VPN 的 DoT 端點變成 fake IP → 表一被清（換網重建）就「私人 DNS 無法解析」，
     * 整台機的 DNS 跟著卡死，只能手動重建隧道（2026-09-28 實機完整驗證）。
     *
     * 回傳該主機名讓原生端放行（不 fake、交由伺服器端用真實 DNS 解析）。
     * 非 hostname 模式、或名稱不合法時回傳空字串（＝維持原行為）。
     */
    private fun privateDnsPassthroughHost(): String {
        return try {
            val cr = contentResolver
            // 用字串常數而非 Settings.Global.PRIVATE_DNS_MODE：後者是 API 28+，minSdk 26 會觸發 NewApi
            if (Settings.Global.getString(cr, "private_dns_mode") != "hostname") return ""
            val host = Settings.Global.getString(cr, "private_dns_specifier")?.trim().orEmpty()
            // 只接受看起來像主機名的值，避免把奇怪的設定值餵進原生端
            if (host.length !in 4..253 || !host.contains('.')) return ""
            if (!host.all { it.isLetterOrDigit() || it == '.' || it == '-' || it == '_' }) return ""
            host
        } catch (e: Exception) {
            Log.w(TAG, "read private_dns_specifier failed: ${e.message}")
            ""
        }
    }

    private fun restartTunnel() {
        publishStatus(getString(R.string.status_restarting))
        serviceScope.launch {
            stopEngineSync()
            mainHandler.post {
                startPending = false   // 使仍在途中的舊啟動流程失效，再以最新設定重啟
                startTunnel(null)
            }
        }
    }

    // 在 VPN 隧道開啟期間，以 protect() 過的 UDP socket 直接向 DNS 伺服器查詢，
    // 繞過隧道取伺服器 hostname 的真實 IP（避免被 Remote DNS 攔截成 fake IP）。
    // 供軟重連在 DDNS／IP 變動後重新解析伺服器位址；失敗回傳 null（沿用舊 IP）。
    private fun resolveHostOutsideTunnel(host: String): String? {
        if (Config.isLiteralIp(host)) return host
        val targets = underlyingDnsTargets()
        val netByServer = underlyingNetworkByServer(targets)
        val plan = DnsCandidates.plan(targets.map { it.server }, Config.dnsServers(this))
        for (c in plan) {
            val ip = queryDns(c.server, host, netByServer[c.server]) ?: continue
            if (c.fallback) {
                // 只有底層網路的解析器答不出來才會走到這裡 —— 這是「主機名被送給設定值
                // （預設 8.8.8.8 / 1.1.1.1）那個第三方」的唯一情況，所以不靜默。
                Log.w(TAG, "soft reconnect: underlying DNS gave no answer for $host, resolved via configured DNS ${c.server} -> $ip")
            } else {
                Log.d(TAG, "soft reconnect: resolved $host via underlying DNS ${c.server} -> $ip")
            }
            return ip
        }
        Log.w(TAG, "soft reconnect: cannot resolve $host outside tunnel (tried ${plan.size} DNS servers), keeping current IP")
        return null
    }

    /**
     * 一個底層網路 DNS 候選：伺服器位址 + **它所屬的網路**。
     *
     * 為什麼要帶上網路：候選是從「所有」非 VPN 網路彙整來的，但查詢 socket 若不綁回
     * 該 DNS 所屬的網路，封包會走系統預設路由 —— Wi-Fi 與行動網路同時存在且 DNS 不同時，
     * 排在後面的那台根本查不到（白等一個 3 秒逾時才落到設定值）。
     */
    private data class UnderlyingDns(val network: Network, val server: String)

    /**
     * 真正承載隧道的「底層網路」（非 VPN）之 DNS 伺服器，依 Android 預設網路的偏好排序
     * （Ethernet > Wi-Fi > Cellular）。查詢一律經 protect() 過的 socket（見 queryDns），
     * 不會被自己的隧道 fake DNS 攔截。
     *
     * 為什麼底層優先：這條網路本來就承載整個隧道流量，查它不會多洩漏主機名給第三方；
     * 設定值（預設 8.8.8.8 / 1.1.1.1）是外部第三方，只能當後備（見 DnsCandidates）。
     *
     * ⚠️ 不能用 `ConnectivityManager.activeNetwork`：對 VPN App 而言那是「自己的 VPN 網路」
     * （見 activeNetworkId 的註解），其 `LinkProperties.dnsServers` 就是本 App 自己
     * `addDnsServer()` 進去的設定值 —— 拿它當「DHCP DNS」等於原地打轉。舊版正是這樣寫的，
     * 那一格因此從來沒生效過，永遠只查得到設定值。必須從 `allNetworks` 篩掉 VPN。
     */
    private fun underlyingDnsTargets(): List<UnderlyingDns> {
        val cm = connectivityManager ?: return emptyList()
        val targets = ArrayList<UnderlyingDns>()
        val seen = HashSet<String>()
        try {
            // allNetworks 在 API 31 起 deprecated（官方建議改非同步的 registerNetworkCallback），
            // 但這裡要的是「此刻」的同步快照，而軟重連是即時路徑 —— 回呼模型不適合，故沿用。
            @Suppress("DEPRECATION")
            val networks = cm.allNetworks.toList()
            for (transport in UNDERLYING_TRANSPORTS) {
                for (net in networks) {
                    val caps = cm.getNetworkCapabilities(net) ?: continue
                    if (!caps.hasTransport(transport)) continue
                    // VPN 網路要排除：它的 DNS 是我們自己宣告的，不是底層網路的 DHCP DNS
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
                    if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                    cm.getLinkProperties(net)?.dnsServers?.forEach { addr ->
                        // 去 zone id（fe80::1%wlan0）與格式檢查由 DnsCandidates.normalize 統一處理
                        val host = addr.hostAddress ?: return@forEach
                        if (seen.add(host)) targets.add(UnderlyingDns(net, host))
                    }
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "collect underlying DNS servers failed: ${e.message}")
        }
        return targets
    }

    /** 只要位址（給 log 用）；實際查詢走 underlyingDnsTargets，才會保留網路歸屬。 */
    private fun underlyingDnsServers(): List<String> = underlyingDnsTargets().map { it.server }

    /**
     * 正規化後的伺服器位址 → 它所屬的底層網路。
     * 正規化用 `DnsCandidates.normalize`，與 `plan()` 內部同一套，key 才對得上。
     * 設定值（fallback）不在這張表裡 —— 它們是公開解析器，走預設路由即可，不綁網路。
     */
    private fun underlyingNetworkByServer(targets: List<UnderlyingDns>): Map<String, Network> {
        val map = HashMap<String, Network>()
        targets.forEach { t ->
            DnsCandidates.normalizeOne(t.server)?.let { map.putIfAbsent(it, t.network) }
        }
        return map
    }

    // 對單一 DNS 伺服器發 A/AAAA 查詢並解析第一個位址；逾時／失敗回傳 null。
    // `network` 非 null 時把 socket 綁回該 DNS 所屬的底層網路（見 underlyingDnsTargets）。
    private fun queryDns(server: String, hostname: String, network: Network?): String? {
        if (!Config.isLiteralIp(server)) return null   // 只允許數字 IP，避免遞迴 DNS 查詢
        val ds = DatagramSocket()
        return try {
            ds.soTimeout = 3000
            val ok = protect(ds)
            if (!ok) return null
            // 候選是跨網路彙整的，不綁的話封包一律走系統預設路由：Wi-Fi 與行動網路同時存在
            // 且 DNS 不同時，排在後面的那台會查不到（白等一個 3 秒逾時）。
            // 綁定失敗不致命 —— 記 warning 後照舊走預設路由（＝未綁定的舊行為），不靜默。
            var bound = "default route"
            if (network != null) {
                try {
                    network.bindSocket(ds)
                    bound = network.toString()
                } catch (e: Exception) {
                    Log.w(TAG, "queryDns: bind $server to network failed, using default route: ${e.message}")
                }
            }
            val target = InetAddress.getByName(server)
            // 觀測點：connect() 會依 socket 的 fwmark 做一次路由查詢，之後 localAddress 就是
            // 封包實際的來源位址 —— 「到底從哪張網卡出去」唯一可靠的證據。若它是 tun 位址
            // （10.8.0.2），代表查詢被自己的隧道吃掉（會被 fake DNS 換成假 IP）；若是底層網卡
            // 位址，才代表真的繞過了隧道、且綁對了網路。綁定若因鍵值對不上而整個被略過
            // （network==null），這裡也會看得出來，不會靜默。
            val egress = try {
                ds.connect(target, 53)
                ds.localAddress?.hostAddress
            } catch (e: Exception) {
                Log.w(TAG, "queryDns: probe route to $server failed: ${e.message}")
                null
            }
            val egressText = egress ?: "?"
            Log.d(TAG, "queryDns: $hostname @ $server egress=$egressText ($bound)")
            val id = java.util.Random().nextInt(0x10000)
            val query = DnsClient.buildQuery(hostname, id)
            ds.send(DatagramPacket(query, query.size, target, 53))
            val buf = ByteArray(512)
            val pkt = DatagramPacket(buf, buf.size)
            ds.receive(pkt)
            // 比對回應 id，丟棄遲到的上一個查詢封包（DnsClient.parseFirstAddress 不校驗 id）
            val respId = ((buf[0].toInt() and 0xFF) shl 8) or (buf[1].toInt() and 0xFF)
            if (respId != id) return null
            DnsClient.parseFirstAddress(buf.copyOf(pkt.length))
        } catch (e: Exception) {
            Log.w(TAG, "queryDns($server, $hostname) failed: ${e.message}")
            null
        } finally {
            try { ds.close() } catch (e: Exception) { Log.w(TAG, "close DNS socket failed: ${e.message}") }
        }
    }

    // 軟重連：不拆 TUN / VPN 介面，只重置引擎連線狀態。
    // 在 IO 執行緒重新解析 hostname（DDNS／IP 變動後取最新位址），解析成功則把新 IP
    // 傳給原生更新 g.srv_host 再重置；失敗傳 null（沿用舊 IP）。
    // 不呼叫 stopEngineSync()、不清 activeSockets、isRunning 維持 true——
    // 被關閉的 session fd 由原生經 notifySocketClosed 回呼逐一從 activeSockets 移除。
    private fun softRestart() {
        val host = Config.prefs(this).getString(Config.KEY_HOST, "") ?: ""
        serviceScope.launch(kotlinx.coroutines.Dispatchers.IO) {
            val newIp = if (host.isBlank()) null else resolveHostOutsideTunnel(host)
            try {
                val err = NativeEngine.reconnect(newIp)
                if (err != null) Log.w(TAG, "soft reconnect failed: $err")
            } catch (e: Exception) {
                Log.w(TAG, "soft reconnect error", e)
            }
            synchronized(serverEventLock) { autoRestartInProgress = false }
        }
    }

    // 引擎意外退出（非正常停止）：原生已自行清理 session fd，此處只需清除 Java 側的
    // 假運行狀態，讓 UI 正確回到「已停止」並可再次啟動。
    private fun handleEngineStopped(unexpected: Boolean) {
        if (!isRunning) return
        Log.w(TAG, "Native engine stopped unexpectedly=$unexpected, clearing running state")
        isRunning = false
        startPending = false
        autoRestartInProgress = false
        resetServerWatchdog()
        // 防禦性關閉可能殘留的 protected socket（正常情況引擎已 release 完畢）
        activeSockets.values.forEach {
            if (it is AutoCloseable) {
                try { it.close() } catch (e: Exception) { Log.w(TAG, "close socket failed: ${e.message}") }
            }
        }
        activeSockets.clear()
        statsJob?.cancel()
        statsJob = null
        publishStatus(getString(R.string.status_stopped))
        try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (e: Exception) { Log.w(TAG, "stopForeground failed: ${e.message}") }
        stopSelf()
    }

    // 同步停止原生引擎並釋放 socket（在 IO 執行緒呼叫）
    private fun stopEngineSync() {
        statsJob?.cancel()
        statsJob = null
        resetServerWatchdog()
        try {
            NativeEngine.stopTunnel()
        } catch (e: Exception) {
            Log.e(TAG, "stopTunnel error", e)
        }
        activeSockets.values.forEach {
            if (it is AutoCloseable) {
                try {
                    it.close()
                } catch (e: Exception) {
                    Log.w(TAG, "close socket failed: ${e.message}")
                }
            }
        }
        activeSockets.clear()
        isRunning = false
    }

    /**
     * 來自原生引擎的伺服器連線事件（背景 handshake 線程呼叫）：
     *  - EVENT_OK          ：任一 CONNECT/ASSOCIATE 成功 → 清除失敗/退避與已浮上的錯誤
     *  - EVENT_NETWORK_FAIL：網路層失敗（socket 建立逾時等）→ ServerWatchdog 滑動窗口累計，
     *                        達門檻即排程自動重啟（遞增延遲，避免對已下線伺服器瘋狂重試）
     *  - EVENT_AUTH_FAIL   ：認證被拒（帳號/密碼錯誤）→ 不重連，提示使用者改正設定
     *  - EVENT_PROTOCOL_FAIL：協定層錯誤（非 SOCKS5 / REP≠0 / 未知回應）→ 同上
     */
    private fun onServerEvent(code: Int) {
        if (!isRunning) return
        when (code) {
            NativeEngine.EVENT_OK -> {
                synchronized(serverEventLock) { serverWatchdog.onSuccess() }
                clearSurfacedServerError()
            }
            NativeEngine.EVENT_NETWORK_FAIL -> {
                val decision = synchronized(serverEventLock) { serverWatchdog.onNetworkFailure() }
                val r = decision as? ServerWatchdog.Decision.Restart ?: return
                Log.w(TAG, "Server unreachable, auto-restart in ${r.delayMs}ms")
                publishStatus(getString(R.string.status_auto_reconnect, r.delayMs / 1000))
                val runnable = Runnable {
                    autoRestartRunnable = null
                    synchronized(serverEventLock) { serverWatchdog.onRestartFired() }
                    if (isRunning && !startPending) {
                        autoRestartInProgress = true
                        softRestart()
                    }
                }
                autoRestartRunnable = runnable
                mainHandler.postDelayed(runnable, r.delayMs)
            }
            NativeEngine.EVENT_AUTH_FAIL ->
                surfaceServerError(NativeEngine.EVENT_AUTH_FAIL, R.string.status_auth_failed)
            NativeEngine.EVENT_PROTOCOL_FAIL ->
                surfaceServerError(NativeEngine.EVENT_PROTOCOL_FAIL, R.string.status_protocol_failed)
        }
    }

    // 浮上「不觸發自動重連」的錯誤提示；同類錯誤只廣播一次，避免每個連線失敗都洗版
    private fun surfaceServerError(code: Int, msgRes: Int) {
        if (lastSurfacedServerError == code) return
        lastSurfacedServerError = code
        publishStatus(getString(msgRes))
    }

    // 連線成功後，把先前浮上的錯誤提示還原成「隧道已啟用」狀態字串
    private fun clearSurfacedServerError() {
        if (lastSurfacedServerError == NativeEngine.EVENT_OK) return
        lastSurfacedServerError = NativeEngine.EVENT_OK
        val p = Config.prefs(this)
        val host = p.getString(Config.KEY_HOST, "") ?: ""
        val port = p.getString(Config.KEY_PORT, Config.DEFAULT_PORT.toString())?.toIntOrNull() ?: Config.DEFAULT_PORT
        publishStatus(getString(R.string.status_tunnel_active, host, port))
    }

    private fun resetServerWatchdog() {
        autoRestartRunnable?.let { mainHandler.removeCallbacks(it) }
        autoRestartRunnable = null
        synchronized(serverEventLock) {
            // 只清失敗與排程，保留退避計數（restartTunnel 內部也會呼叫本函式，
            // 若連計數一起清，自動重啟會永遠停在最小延遲）
            serverWatchdog.clearFailures()
        }
    }

    private fun statsText(st: LongArray): String =
        getString(R.string.notification_running) + " • " + TrafficStats.summary(st)

    /**
     * 建立通往 SOCKS5 伺服器的 socket，並以 protect() 繞過 VPN 隧道，
     * 避免自己的控制流量被 TUN 捕捉造成迴圈。
     *
     * 注意：new Socket() 在 Android 上不會立即建立底層 fd，直接 protect(Socket)
     * 會因為拿不到 fd 而靜默失敗；因此先 bind(0) 強制建立 fd 再 protect。
     */
    private fun createProtectedSocket(host: String, port: Int, isUdp: Boolean): Int {
        // 例外路徑（connect 逾時、ParcelFileDescriptor.fromSocket 失敗…）必須關閉
        // 已建立的 socket；否則每次失敗都洩漏一個 fd（曾觀察到累積數百個）。
        var pending: AutoCloseable? = null
        return try {
            if (isUdp) {
                val ds = DatagramSocket()
                pending = ds
                ds.receiveBufferSize = SOCKET_BUFFER_SIZE
                ds.sendBufferSize = SOCKET_BUFFER_SIZE
                if (!protect(ds)) {
                    Log.e(TAG, "protect(DatagramSocket) 失敗")
                    ds.close()
                    return -1
                }
                val pfd = ParcelFileDescriptor.fromDatagramSocket(ds)
                val fd = pfd.detachFd()
                activeSockets[fd] = ds
                pending = null   // fd 已交出，生命週期改由 activeSockets 管理
                fd
            } else {
                val socket = Socket()
                pending = socket
                socket.setReceiveBufferSize(SOCKET_BUFFER_SIZE)
                socket.setSendBufferSize(SOCKET_BUFFER_SIZE)
                socket.bind(InetSocketAddress(0)) // 強制建立 fd（綁定暫存埠）
                if (!protect(socket)) {
                    Log.e(TAG, "protect(Socket) 失敗")
                    socket.close()
                    return -1
                }
                socket.tcpNoDelay = true
                socket.connect(InetSocketAddress(host, port), 5000)
                val pfd = ParcelFileDescriptor.fromSocket(socket)
                val fd = pfd.detachFd()
                activeSockets[fd] = socket
                pending = null   // fd 已交出，生命週期改由 activeSockets 管理
                fd
            }
        } catch (e: Exception) {
            Log.e(TAG, "createProtectedSocket failed ($host:$port udp=$isUdp): ${e.message}")
            try {
                pending?.close()
            } catch (e2: Exception) {
                Log.w(TAG, "close leaked socket failed: ${e2.message}")
            }
            -1
        }
    }

    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW
        )
        // 常駐隧道通知不顯示桌面角標數字（Samsung 桌面會把通知數當作待辦數字）
        channel.setShowBadge(false)
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(channel)
        // 開機「閃一下」用高重要性 channel：Samsung 對低重要性通知不會啟動 full-screen intent
        val flashChannel = NotificationChannel(
            FLASH_CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_HIGH
        )
        flashChannel.setSound(null, null)
        flashChannel.setVibrationPattern(LongArray(0))
        flashChannel.setShowBadge(false)
        nm.createNotificationChannel(flashChannel)
    }

    private fun createNotification(text: String): Notification {
        val intent = Intent(this, MainActivity::class.java)
        val pi = PendingIntent.getActivity(
            this, 0, intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopPi = PendingIntent.getService(
            this, 1, Config.stopIntent(this),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val restartPi = PendingIntent.getService(
            this, 2, Config.startIntent(this, restart = true),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentIntent(pi)
            .setOngoing(true)
            .addAction(0, getString(R.string.notification_action_restart), restartPi)
            .addAction(0, getString(R.string.notification_action_stop), stopPi)
            .build()
    }

    private fun publishStatus(text: String) {
        lastStatus = text
        Log.i(TAG, "Status: $text")
        // RECEIVER_NOT_EXPORTED 的 receiver 只收「顯式（setPackage）intent」，
        // 不加 package 在 Android 14+ 收不到
        sendBroadcast(
            Intent(ACTION_STATUS).setPackage(packageName).putExtra("status", text)
        )
    }

    override fun onDestroy() {
        serviceScope.cancel()
        statsJob = null
        resetServerWatchdog()
        startPending = false
        isRunning = false
        super.onDestroy()
    }
}