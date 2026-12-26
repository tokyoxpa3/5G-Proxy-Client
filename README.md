# Android SOCKS5 TUN Tunnel Client

[<img src="assets/f-droid-badge.png" alt="Get it on F-Droid" height="80">](https://f-droid.org/packages/com.tokyoxpa3.socksclient/)
[<img src="assets/github-badge.png" alt="Get it on GitHub" height="80">](https://github.com/tokyoxpa3/5G-Proxy-Client/releases/latest)

把整台裝置的網路流量透過 TUN 虛擬網卡導向遠端 SOCKS5 伺服器的 Android 客戶端。

- **TCP**：內建完整的 TCP 狀態機（於使用者空間實作），透過 SOCKS5 **CONNECT** 轉發
- **UDP / DNS / QUIC**：透過 SOCKS5 **UDP ASSOCIATE** relay，讓 DNS 與 HTTP/3（QUIC）都能穿透
  - 預設 **UDP-in-UDP**（RFC 1928），可切換 **UDP-in-TCP**（自訂擴充指令 0x04，relay 走同一條 TCP，不受 UDP 優先權/壅塞影響）
- **Remote DNS（fakedns）**：攔截 DNS 查詢並回覆保留網段（198.18.0.0/15）的 fake IP，TCP/UDP 皆以網域（ATYP=0x03）向伺服器撥號、由伺服器端解析——伺服器不需要實作 UDP relay 也能解析網域（需 SOCKS5 伺服器支援 domain 目標）
  - AAAA 查詢回覆 **fake IPv6**（`fd00::5e00:x`，僅 TUN 內路由），雙棧 App 直接以 v6 連線；HTTPS（type 65）查詢回空答強制退回 A/AAAA
- **自動重連**：60 秒內 ≥3 次網路層連線失敗即判定伺服器斷線，以遞增延遲（10s→上限 5 分鐘）自動重啟隧道；任一連線成功即重置（認證被拒等協定層錯誤不觸發）。自動重連採**軟重連**：不拆 TUN，僅重置引擎連線狀態避免洩漏真實 IP；並在重連前經 protect() 過的 UDP socket 繞過隧道重新解析伺服器 hostname（DDNS／IP 變動可自動追蹤）
- **流量統計**：常駐通知即時顯示 ↑/↓ bytes 與 TCP/UDP session 數（每 3 秒更新）
- **IPv4 + IPv6 雙棧**：TUN 同時配置 `10.8.0.2/32` 與 `fd00::2/128`，UDP/TCP 皆支援 v6
- **Per-App 模式**：三種模式任選
  - 🌐 全局（所有流量走隧道）
  - 🎯 白名單（僅勾選的 App 走隧道，其餘走本機網路）
  - 🚫 排除（勾選的 App 走本機網路，其餘走隧道）
  - App 清單內建**搜尋框**、可切換**顯示系統 App**、列內附套件名
- **自訂 DNS**：可指定主要/次要 DNS 伺服器（預設 8.8.8.8 / 1.1.1.1）
- **開機自啟**：勾選「開機自動啟動隧道」後，開機即自動以最後設定拉起隧道。**只在「關機前隧道仍在執行」時才會還原** —— 按過停止就不會再被拉起來（停止是你的意思，不該被推翻）
- **Quick Settings 磁貼**：快速面板一鍵開關隧道
- **自動代入 Wi-Fi 閘道 IP（手機熱點）**：伺服器位址旁「📡 代入閘道 IP」一鍵填入目前 Wi-Fi 閘道；勾選自動代入後，開 App、網路變化、啟動隧道前，以及開機自啟／快速設定磁貼啟動時都會自動代入 —— Client 連 Server 手機的熱點時，熱點每次重開都會換網段，不必再手動改（同機 Wi-Fi 情境不要勾，閘道是路由器不是 Pro；詳見 `TUTORIAL.md` 4.1.1）
- **多組設定檔**：可儲存 / 載入 / 刪除多組伺服器設定，並支援**匯出 / 匯入**（剪貼簿 JSON 往返）
- **通知操作**：通知列附「重啟」「停止」快捷按鈕
- **本機 ICMP Echo 回應**：隧道內也能直接 ping 通（IPv4 / IPv6）
- 原生 C（epoll）引擎 + JNI + Kotlin UI + 前台 VpnService

---

## 📖 圖文教學

完整圖文操作教學（實機截圖 + 架構圖 + 驗證步驟，含 5G-Proxy-Pro 伺服器端設定）：

👉 [**TUTORIAL.md**](TUTORIAL.md)

---

## 架構

```
[App] --TUN(10.8.0.2 / fd00::2)--> [C 引擎: tun_socks.c] --SOCKS5--> [遠端 SOCKS5 伺服器] --> [目標網站]
                                    │
                                    └── 以 VpnService.protect() 建立通往伺服器的 socket
```

- `VpnService` 建立 TUN（`10.8.0.2/32` + `fd00::2/128`、MTU 4096、路由全走隧道、DNS 8.8.8.8/1.1.1.1）
- 原生引擎為單一 epoll 執行緒，直接讀寫 TUN fd 與 relay socket（`request_java_socket` 由 JNI 呼叫 Java 建立 **protected** socket，繞過隧道避免迴圈）
- TCP 於使用者空間實作：SYN/SYN-ACK、序號追蹤、**Window Scale（WS=10）**、依 App 通告 window 的**流量控制**、緩衝滿時**回壓**、handshake 期間**首包緩衝**（避免等 App 重傳造成 10 秒級延遲）
- UDP relay 為 **Fullcone 語意**：session 以（來源 IP, 來源 port）為鍵，單一映射對所有目標；伺服器端任何來源的回覆皆會送回 App 並保留原始來源位址

### 關鍵檔案

| 檔案 | 說明 |
|---|---|
| `app/src/main/cpp/tun_socks.c` | 核心引擎：TUN 讀寫、TCP/UDP 狀態機、SOCKS5 協定、流量控制、UDP-in-TCP frame 串流 |
| `app/src/main/cpp/jni_bridge.c` | JNI 橋接（socket 取得、引擎生命週期） |
| `app/src/main/java/.../TunSocksService.kt` | VpnService + 前台服務 + `protect()` + per-App 排除套用 |
| `app/src/main/java/.../NativeEngine.kt` | 原生引擎的 JNI 宣告 |
| `app/src/main/java/.../MainActivity.kt` | 設定頁面（伺服器 / 連接埠 / 認證 / UDP-in-TCP / Remote DNS 開關） |
| `app/src/main/java/.../AppListActivity.kt` | 排除 App 選擇器（勾選 = 走本機網路） |

---

## 使用方式

1. 準備一個 **SOCKS5 伺服器**（任何標準 SOCKS5 伺服器皆可；開啟「UDP relay 走 TCP」時建議搭配配套的 5G-Proxy-Pro 伺服器，該專案支援擴充指令 0x04）
2. 安裝 APK 並開啟 App
3. 填入伺服器 IP 與連接埠（預設 `1080`），認證可留空；需要時勾選「UDP relay 走 TCP（UDP-in-TCP）」或「Remote DNS（由伺服器端解析網域）」
   - 連的是 Server 手機開的**熱點**時，按伺服器欄位旁的 **「📡 代入閘道 IP」** 一鍵填入熱點閘道（或勾「自動代入 Wi-Fi 閘道 IP（手機熱點）」）
4. 點「🚀 啟動隧道」並允許 VPN 權限
5. 裝置的所有流量即透過 SOCKS5 伺服器對外

> 伺服器位址會在建立 VPN 前解析，避免自己的 DNS 查詢被隧道捕捉。

---

## 建置

需求：

- Android SDK（`local.properties` 指定 `sdk.dir`）
- NDK `26.3.11579264`
- JDK 17

```bash
export JAVA_HOME=<JDK 17 路徑>
./gradlew assembleDebug
# 產出: app/build/outputs/apk/debug/app-debug.apk
```

- 支援 ABI：`arm64-v8a`、`armeabi-v7a`、`x86_64`
- 原生碼以 `-O3` 編譯
- 正式簽名：於專案根目錄建立 `keystore.properties`（`storeFile`/`storePassword`/`keyAlias`/`keyPassword`）後即可 `assembleRelease`；未提供時 release 不簽名，供第三方自行簽署

---

## 流量路徑與機制

### TCP（SOCKS5 CONNECT）

- App 發出 SYN → 引擎建立 session、回 SYN-ACK（含 MSS + WS=10），背景執行緒向伺服器做 SOCKS5 CONNECT
- handshake 期間的 App 資料先緩衝，connect 完成後立即轉發（不需等 App 重傳）
- srv→App 依 App 通告的 window（含 WS 縮放）限制送出；緩衝滿時暫停讀取 relay，靠 relay 的 TCP 回壓反壓，不直接斷連

### UDP（SOCKS5 UDP ASSOCIATE）

- 每個（來源 IP, 來源 port）建立獨立 UDP session（**Fullcone 語意**：映射不隨目的地變化，任何來源的回覆皆可送達），與伺服器交換 relay 位址後互轉
- 首次封包於 handshake 期間緩衝，完成後立即送出——避免 DNS / QUIC Initial 被丟棄後等 App 指數退避重傳
- session 閒置 330 秒回收（比伺服器端 300 秒長，由伺服器先斷、客戶端被動收尾）

### UDP-in-TCP（可選，MainActivity 勾選）

- 握手改用自訂 SOCKS5 擴充指令 `0x04`；伺服器回覆成功後，**同一條 TCP 連線**以 frame 承載 UDP datagram
- frame 格式：`[2-byte 長度 (network order)] + [SOCKS5 UDP datagram]`，datagram = `RSV(2)=0 + FRAG(1)=0 + ATYP + ADDR + PORT(2) + DATA`（ATYP 0x01 → 表頭 10B；0x03 網域 → 可變長；0x04 → 22B）
- **Remote DNS 開啟時 frame 用 ATYP=0x03（網域）**：客戶端只知道 fake IP，真名要由伺服器以自身出口解析（RFC 1928 §7 明文允許 UDP header 帶網域）。伺服器若只認 0x01/0x04，這類 frame 會被丟棄，QUIC 等 UDP 全滅
- 伺服器回覆 REP≠0（不支援 0x04，或暫時拒絕如額度耗盡）時，客戶端會**重新建立一條連線**再退回標準 UDP ASSOCIATE（0x03）。
  不可續用原連線：依 RFC 1928，REP≠0 後伺服器通常已直接關閉它（5G-Proxy-Pro 就是如此），續用只會拿到 EOF
- 退回過程的失敗一律歸類為**協定層**（伺服器端拒絕／忙碌），**不觸發自動重連看門狗**；真正的網路斷線由 TCP CONNECT 的網路層失敗照樣偵測
- 完整規格見配套伺服器專案（5G-Proxy-Pro）README

### Per-App 排除

- 「🚫 Excluded Apps」進入 App 選擇器，**勾選的 App 走手機本機網路**（`VpnService.Builder.addDisallowedApplication`），其餘流量仍走隧道
- 需要 `QUERY_ALL_PACKAGES`（Android 11+ 才能列出完整 App 清單），僅供旁載/個人使用

### IPv6

- TUN 同時配置 `fd00::2/128`；IPv6 封包解析、checksum（pseudo-header）、SOCKS5 ATYP=0x04（CONNECT 與 UDP 雙向）皆已支援
- IPv6 Fragment 完整重組：支援巢狀 extension header（Fragment 位於 Hop-by-Hop / Routing / Destination 等 ext header 之後）；ICMP/ICMPv6 仍僅本機回應 echo 與 NDP，不經 SOCKS5 轉發