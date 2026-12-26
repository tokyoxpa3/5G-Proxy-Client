package com.tokyoxpa3.socksclient

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities

/**
 * 取得目前 Wi-Fi 連線的 IPv4 預設閘道位址。
 *
 * 手機熱點（Android 9+）每次重開會換一組隨機網段，手機上的 5G Proxy Pro
 * 位址也跟著變；熱點手機本身就是客戶端的預設閘道，所以直接取 Wi-Fi 介面的
 * 預設閘道即可，不必等任何廣播或手動設定。
 *
 * 篩選規則：只認 Wi-Fi 傳輸（排除 VPN / 行動網路 / 虛擬網卡）、只看預設路由、
 * 只取合法 IPv4（排除 0.0.0.0、169.254.x.x 與 IPv6）。
 * 純邏輯抽成 [pickIpv4] 以便在 JVM 單元測試驗證。
 */
data class GatewayRoute(
    val isDefault: Boolean,
    val hasGateway: Boolean,
    val gatewayHost: String?
)

object WifiGateway {

    fun isUsableIpv4(host: String?): Boolean {
        val h = host ?: return false
        if (h.isEmpty() || h.contains(':')) return false
        if (!Config.isLiteralIp(h)) return false
        if (h == "0.0.0.0") return false
        if (h.startsWith("169.254.")) return false
        return true
    }

    /** 從路由清單挑出預設路由的 IPv4 閘道；找不到回傳 null。 */
    fun pickIpv4(routes: List<GatewayRoute>): String? {
        for (r in routes) {
            if (!r.isDefault || !r.hasGateway) continue
            val gw = r.gatewayHost?.trim()
            if (isUsableIpv4(gw)) return gw
        }
        return null
    }

    /**
     * 查詢目前 Wi-Fi 網路的預設閘道 IPv4。
     * 先看 activeNetwork（通常就是 Wi-Fi），再掃所有 Wi-Fi 網路（active 可能是 VPN）。
     */
    fun current(context: Context): String? {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val networks = ArrayList<Network>()
        try {
            cm.activeNetwork?.let { networks.add(it) }
        } catch (_: Exception) {
        }
        try {
            for (n in cm.allNetworks) {
                if (networks.none { it == n }) networks.add(n)
            }
        } catch (_: Exception) {
        }
        for (net in networks) {
            val caps = try {
                cm.getNetworkCapabilities(net)
            } catch (_: Exception) {
                null
            } ?: continue
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue
            val lp = try {
                cm.getLinkProperties(net)
            } catch (_: Exception) {
                null
            } ?: continue
            val routes = lp.routes.map { ri ->
                // RouteInfo.hasGateway() 是 API 29+；minSdk 26 改用 gateway != null（等價）
                val gw = ri.gateway?.hostAddress
                GatewayRoute(
                    isDefault = ri.isDefaultRoute,
                    hasGateway = gw != null,
                    gatewayHost = gw
                )
            }
            pickIpv4(routes)?.let { return it }
        }
        return null
    }
}
