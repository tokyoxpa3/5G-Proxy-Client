# 5G Proxy Client 完整圖文操作教學

> 把 **Client 手機的所有網路流量**，透過 **Server 手機的 5G 網路** 對外上網的完整設定流程。
> 本教學使用實機截圖（已用 Python 加註細節），環境與截圖完全一致，照著做即可。

---

## 1. 名詞與架構

| 角色 | App | 裝置 | 說明 |
|---|---|---|---|
| **Server 端** | 5G Proxy Pro（`com.tokyoxpa3.androidproxy`） | 小米手機 192.168.1.178 | 鎖定 5G 網路，在 Wi-Fi 內網開 SOCKS5 代理 |
| **Client 端** | 5G Proxy Client（`com.tokyoxpa3.socksclient`） | 三星手機 192.168.1.192 | 建立 TUN 隧道，把全部流量導向 Server 的代理 |

> 只有一支手機時，可以讓同一支手機同時扮演 Server 與 Client（Pro 與 Client 同機共存），見 **第 6 節**。

### 整體架構

![整體架構](docs/figures/fig1_architecture.png)

流量路徑：

```
[Client 所有 App] --TUN 10.8.0.2--> [C 引擎: tun_socks.c] --SOCKS5 (Wi-Fi 內網)--> [Server 手機 192.168.1.178:1080] --5G 介面--> [Internet]
```

- **TCP**：透過 SOCKS5 CONNECT 轉發（使用者空間 TCP 狀態機，含流量控制）
- **UDP / DNS / QUIC**：透過 SOCKS5 UDP ASSOCIATE relay；與 5G Proxy Pro 搭配時建議勾選「UDP relay 走 TCP（UDP-in-TCP）」（自訂擴充指令 0x04），UDP 資料走同一條 TCP，不受 UDP 壅塞影響
- **Remote DNS**：勾選後攔截 DNS 查詢、以網域（ATYP=0x03）向伺服器撥號，由伺服器端解析；伺服器不需要實作 UDP relay 也能解析網域
- **Per-App 排除**：「Excluded Apps」勾選的 App 走手機本機網路（繞過隧道）

---

## 2. 步驟 0：前置準備

1. 兩支手機**連同一個 Wi-Fi**（Server 端同一網段才能被連到）
   - 也可以讓 **Client 連 Server 手機開的 Wi-Fi 熱點**：這時伺服器位址是熱點閘道（每次重開會換網段），用 **「📡 代入閘道 IP」** 一鍵代入即可，見 **4.1.1**
2. **Server 手機必須插 SIM 卡且有 5G/4G 訊號**（5G Proxy Pro 靠鎖定蜂巢式網路運作）
3. 兩支手機都安裝好 APK（編譯方式見附錄）
4. 本教學使用**開放代理**（Server 端帳密兩欄都留空）

---

## 3. 步驟 1：Server 端啟動（5G Proxy Pro）

### 3.1 開啟 App，確認連接埠

![Server 初始畫面](docs/shots/server_initial_annotated.png)

1. **代理端口**：設為要對外提供的埠（預設 `1080`；本教學沿用 `1080`）
2. **使用者 / 密碼**：兩欄都留空 = 開放代理；**兩欄都填**才會啟用認證（RFC 1929）
3. 點 **「🚀 一鍵開啟 5G 代理」**

> 1.6.3 版新增 **「📈 流量」即時統計卡片**（上/下傳速率與總量），以及下方的 **「🧪 自我檢測」** 按鈕，可隨時驗證 SOCKS5 服務是否正常。

### 3.2 首次啟動的兩個提醒視窗

> 首次安裝後第一次點「一鍵開啟」會依序跳出兩個視窗；之後就不會再出現（除非重裝）。

**① 電池最佳化提醒（小米/POCO 用戶）**

![電池最佳化提醒](docs/shots/server_battery_annotated.png)

- 點 **「仍然繼續」** 直接啟動（不加入白名單也能跑，但背景較可能被系統切斷）
- 或點 **「前往設定」** → 關閉【5G 智慧省電】、把 App 省電策略設為「無限制」，能更穩定鎖定 5G

**② 通知權限（Android 13+）**

![通知權限](docs/shots/server_notifperm_annotated.png)

- 點 **「允許」**，前景服務通知才能正常顯示。

### 3.3 啟動成功後，取得 Server 的 IP 與 Port

![Server 運行中](docs/shots/server_running_annotated.png)

啟動後畫面會顯示（3 秒後自動刷新）：

- **✅ 5G Proxy Running** → 代理已運行
- **📶 Wi-Fi 代理: `192.168.1.178:1080`** ← **記下這個 IP:Port**（Client 端要輸入的值）
- **📲 5G 行動 IP: `49.215.24.54`** ← 驗證用：所有經代理出去的流量，出口 IP 都應等於它
  - 註：5G 行動 IP 是電信商 NAT 動態分配，隨時可能變動，以你裝置上實際顯示為準。
- **📈 流量**：上/下傳即時速率與累計總量

> 監聽器只綁定 Wi-Fi / 熱點 / USB 分享等 LAN 介面，**不會暴露在行動網路介面上**。

### 3.4 Server 端前景服務通知

![Server 通知](docs/shots/server_notification_annotated.png)

通知列會常駐 **「✅ 5G Proxy Running / 已鎖定 5G - 監聽 Port 1080」**，確認代理確實在監聽。

---

## 4. 步驟 2：Client 端設定並啟動（5G Proxy Client）

### 4.1 填入 Server 的 IP 與 Port

![Client 設定畫面](docs/shots/client_filled_annotated.png)

| 欄位 | 填入 | 說明 |
|---|---|---|
| **伺服器 IP** | `192.168.1.178` | Server 端「Wi-Fi 代理」顯示的 IP（連熱點時用「📡 代入閘道 IP」，見 4.1.1） |
| **連接埠** | `1080` | Server 端「Wi-Fi 代理」顯示的 Port |
| 使用者名稱 / 密碼 | （留空） | 只有 Server 端有設帳密才需要填 |
| **UDP relay 走 TCP** | 勾選 | 建議勾選（與 5G Proxy Pro 搭配，DNS/QUIC 更穩） |
| **Remote DNS** | 勾選 | 由伺服器端解析網域（預設已勾） |

> 1.5.1 版新增：**DNS（可選）**、**隧道模式**（全局 / 指定 App / 排除 App 三選）、**Remote DNS**、**斷線保護（Kill Switch）**。
> 伺服器位址會在建立 VPN **之前**解析，避免自己的 DNS 查詢被隧道捕捉。

### 4.1.1 連的是手機熱點？用「📡 代入閘道 IP」（1.7.0）

Client 連的是 **Server 手機開的 Wi-Fi 熱點**時，Server 的位址就是這台熱點的**閘道**（常見 `192.168.43.1`，依機型可能是別的）。Android 每次重開熱點都會換一組網段，手動填很容易過期。

![代入閘道 IP](docs/shots/client_gateway_ip_annotated.png)

- **📡 代入閘道 IP**：按一下，把目前 Wi-Fi 的預設閘道填進伺服器欄位。只採用 Wi-Fi 的預設路由（忽略 VPN、行動網路、虛擬網卡與 `169.254.x.x`，IPv6 閘道也會跳過）。
- **自動代入 Wi-Fi 閘道 IP（手機熱點）**：勾選後，**開 App、網路變化、啟動隧道前**，以及**開機自啟／快速設定磁貼啟動**時都會自動代入 —— 熱點重開換網段也不用再改。
- 圖中填出的 `192.168.1.2` 是拍攝時同機 Wi-Fi 環境的閘道（路由器）；連手機熱點時填出來的就是那台 Server 手機。
- ⚠️ **同機 Wi-Fi 情境（第 6 節）不要勾自動代入**：那裡閘道是路由器，不是 Pro，要填本機 Wi-Fi IP。

### 4.2 點「🚀 啟動隧道」→ 允許通知與 VPN

**① 通知權限（Android 13+）**

![Client 通知權限](docs/shots/client_notifperm_annotated.png)

點 **「允許」**。

**② VPN 連線要求**

![VPN 授權](docs/shots/client_vpn_annotated.png)

第一次啟動會出現系統 **「連線要求」** 對話框：

> **5G Proxy Client 要求設定 VPN 連線，允許此要求即開放該來源監控網路流量。除非你信任該來源，否則請勿任意接受要求。**

點 **「確定」** 允許。拒絕的話隧道無法建立（之後可到系統設定 → VPN 重新允許）。

### 4.3 啟動成功

![Client 運行中](docs/shots/client_running_annotated.png)

- 按鈕變為 **「🛑 停止隧道」**、設定欄位鎖定 → 隧道已啟用
- 狀態列出現 **鑰匙圖示**（VPN 作用中）

> 註：1.5.1 版不再顯示「✅ 隧道已啟用」那行文字，改以「停止隧道」按鈕 + 欄位鎖定表示運行中。
> 前景服務通知改用低重要性的「隧道狀態」頻道，即時顯示 ↑/↓ bytes 與 TCP/UDP session 數；在部分機型（如三星）可能被折疊進「背景執行」區，展開通知列即可看到。

> 停止方式：回到 App 點「🛑 停止隧道」，或從系統設定撤銷 VPN。

---

## 5. 步驟 3：驗證流量真的走 5G

驗證原理：Server 端「5G 行動 IP」= 49.215.24.54，任何**經代理出去的流量**，出口 IP 都應等於它。

### 方法 A：PC 上透過代理存取（本教學實測）

```powershell
curl.exe -s --proxy socks5h://192.168.1.178:1080 https://api.ipify.org
```

本教學實際執行結果：

```text
49.215.24.54        <- 與 Server 端「5G 行動 IP」完全一致（成功）
```

### 方法 B：Client 手機本機驗證（隧道內流量）

在 Client 手機（透過 adb）執行：

```bash
adb -s 192.168.1.192:45643 shell "curl -s https://api.ipify.org"
```

本教學實際執行結果：

```text
49.215.24.54        <- Client 手機的出口 IP = Server 的 5G IP，證明流量全部走隧道（成功）
```

### 方法 C：其他驗證

| 驗證 | 做法 | 預期結果 |
|---|---|---|
| **測速** | `curl.exe -o NUL --proxy socks5h://192.168.1.178:1080 https://speed.cloudflare.com/__down?bytes=100000000` | 有吞吐量即代表 CONNECT 轉發正常 |
| **DNS 穿透** | 代理為 `socks5h`（H 代表 DNS 由代理解析） | 任何網域都可解析 |
| **UDP/QUIC** | Client 手機用 Chrome（支援 QUIC）開 YouTube | 能播放 = UDP relay（UDP-in-TCP）正常 |
| **排除 App** | Client 端「🚫 Excluded Apps」勾選某 App | 該 App 出口 IP 為 Wi-Fi 線路，其餘仍走 5G |

---

## 6. 進階：同一支手機同時跑 Pro 與 Client（同機共存）

前面 1–5 節是「兩支手機」的標準拓撲。若你只有一支手機、但想讓**這支手機自己的流量**也走 5G（而不是走它連著的那條 Wi-Fi），可以在同一支手機上同時跑 Pro 與 Client。

```
[手機自身所有 App] --TUN 10.8.0.2--> [Client 引擎] --SOCKS5（同機 Wi-Fi IP:1080）--> [Pro] --5G 介面--> [Internet]
                                                        ▲
                                         例外：Pro 本身被排除在隧道外
```

### 6.1 為什麼一定要「排除 Pro」

Client 的 TUN 會接管**所有** App 的路由，包含 Pro。而 Pro 必須把 Socket 綁定到蜂巢式出口（`Network.bindSocket`）才能走 5G —— 一旦被隧道接管，這一步會被系統以 `EPERM` 拒絕，Pro 就起不來。

Pro 現在不再「偵測到 VPN 就拒絕啟動」，改成**實際 bind 一次蜂巢式出口**，bind 成功才啟動。所以只要把 Pro 排除在 Client 的隧道之外，兩者就能同時運作。

### 6.2 設定步驟

1. **先啟動 Pro**（照第 3 節），記下它顯示的 **「📶 Wi-Fi 代理」`IP:Port`**。
2. **Client 的伺服器位址填「同一支手機的 Wi-Fi IP」**（例：`192.168.1.178` / `1080`）。
   - ℹ️ 填 `127.0.0.1` 在 Pro 1.9.x 也能通（Pro 有 loopback 監聽供自我檢測／健康檢查，實測 Client 可經 loopback 連上）；但填 Wi-Fi IP 最直覺，舊版 Pro 也只接受這個。
   - ⚠️ 同機情境**不要按「📡 代入閘道 IP」、也不要勾自動代入**：Wi-Fi 的閘道是路由器，不是 Pro（見 4.1.1）。
3. **開啟主頁的「🔗 同機共存（5G Proxy Pro）」開關**（就在隧道模式下方）。**預設不開啟。**
   共存的判準是「**Pro 不在隧道裡**」，而同一個勾選動作在排除模式與指定 App 模式語意相反，
   所以開關做的事也跟著模式不同：
   - 🚫 **排除勾選的 App**：勾選 = 走本機網路 → 開關會**勾選** Pro。
   - 🎯 **指定 App**：勾選 = 走隧道 → 開關不改模式，只把 Pro **移出**清單（不勾）。
   - 🌐 **全局**：所有 App 都進隧道、清單不生效 → 開關會**連帶切到排除模式**並勾選 Pro
     （電台按鈕同步跳過去，是可見行為）。
   - 只在**偵測到已安裝 5G Proxy Pro** 時出現；開關與清單裡的 Pro 是同一狀態的兩種呈現，
     不會各說各話。
   - **指定 App 模式下共存自動成立、無法關閉** —— 唯一能「關掉」的動作是把 Pro 勾進白名單，
     而那正是要避免的事。因此該模式下開關與 Pro 那一列都**鎖住**（列會淡化、按了沒反應），
     切到該模式時 Pro 也會自動被移出清單。
   - 想手動做也行：排除模式點「📱 App」勾選「5G Proxy Pro」；指定 App 模式只要不勾它即可。
4. 點「🚀 啟動隧道」並允許 VPN 權限。
5. **驗證**：`adb shell curl -s https://api.ipify.org` 的結果應等於 Pro 顯示的「📲 5G 行動 IP」。

![同機共存：Client 主頁設定](docs/shots/client_coexist_main_annotated.png)

排除模式下的主頁：伺服器位址填本機 Wi-Fi IP、隧道模式選「排除勾選的 App」、開啟「同機共存」開關（步驟 3 的預設動作就是幫你勾好 Pro）。

指定 App（白名單）模式則不需要那個開關 —— 只要 Pro 不被勾進清單，共存就自動成立，開關與 Pro 那一列都會被鎖住：

![同機共存：指定 App 模式](docs/shots/client_coexist_allowlist_annotated.png)

> 建議順序是先 Pro 後 Client。反過來也可以（Pro 的啟動檢查是實測 bind，不是看有沒有 VPN），但若 Pro 先失敗，畫面會提示「本 App 可能已被納入 VPN 隧道」。

### 6.3 同機共存常見症狀

| 症狀 | 原因 | 解決 |
|---|---|---|
| Pro 顯示「❌ 偵測到 VPN 正在運作…」 | Pro 沒被排除在 Client 隧道外 | 開主頁的「🔗 同機共存」開關，或回 Client 的「📱 App」勾選「5G Proxy Pro」 |
| Pro 狀態顯示 `BLOCKED_BY_VPN` 且不自動重建 | 同上。這是設定問題，重建無用，Pro 刻意不重建 | 同上 |
| Client 一直「正在解析伺服器位址…」 | 伺服器位址／埠填錯，或 Pro 還沒啟動 | 改填手機的 Wi-Fi IP（或 Pro 顯示的位址） |
| 其他裝置透過 Pro 正常、但本機手機上不了網 | Client 隧道沒建立起來 | 檢查 Client 狀態；先停 Client 確認 Pro 本身仍正常 |
| 開關 Wi-Fi／行動數據後跳出「**私人 DNS 無法解析**」、要重建隧道才會通 | 該機的**私人 DNS 設為 hostname 模式**（DoT），且 Client 開了 Remote DNS | 見第 7 節；已修正，升級 Client 即可（與「同機共存」無關） |
| 換網後隧道圖示還在、**網域連不上但 IP 直連正常**（`ping 8.8.8.8` 通、`ping www.google.com` 失敗） | 引擎拆連線時送出的 RST **序號錯誤**（App 依 RFC 5961 直接丟棄），App 要等自己的重傳逾時才重撥 | 見下方〈為什麼「重建隧道才會通」〉；已修正，升級 Client 即可 |

---

## 7. 常見問題

| 症狀 | 原因 | 解決方法 |
|---|---|---|
| Client 一直「正在解析伺服器位址…」 | 伺服器 IP/Port 填錯 | 回 Server 端重新確認「Wi-Fi 代理」顯示的值 |
| 連手機熱點，Client 連不上或一直「正在解析伺服器位址…」 | 熱點重開換了網段，舊的閘道 IP 已失效 | 按「📡 代入閘道 IP」，或勾「自動代入 Wi-Fi 閘道 IP（手機熱點）」（見 4.1.1） |
| 連到 Server 但 SOCKS5 握手無回應 | 填到了 **ADB 埠**（41723/45643）而非代理埠 | 代理埠以 App「Wi-Fi 代理」顯示為準（預設 1080） |
| Server 顯示「❌ Proxy Failed to Start」 | 手機沒有 LAN 介面或 5G 訊號 | 確認 Wi-Fi 已連線、SIM 卡有訊號 |
| Server 的 5G 常掉線 | 電池最佳化把 App 掛在背景 | 依品牌設定加入電池白名單（小米關閉「5G 電池省電模式」等） |
| Client 按啟動沒反應 / Toast 顯示輸入錯誤 | 伺服器位址或埠格式不對 | 確認 IP 格式、Port 在 1~65535 之間 |
| VPN 對話框按了拒絕 | 使用者拒絕授權 | 到 系統設定 → VPN（或 App 資訊 → 更多設定）重新允許 |
| 有 VPN 鑰匙但無法上網 | Server 沒啟動、或 Server 換了 Wi-Fi IP | 檢查 Server 端狀態與「Wi-Fi 代理」IP 是否仍相同 |
| Pro 端顯示「偵測到 VPN 正在運作…」或狀態為 `BLOCKED_BY_VPN` | 同機共存時，Pro 沒有被排除在 Client 的隧道外 | Client 隧道模式選「🚫 排除勾選的 App」並勾選「5G Proxy Pro」（見第 6 節） |
| 開 Wi-Fi／行動數據後跳出「**私人 DNS 無法解析**」，之後整台機 DNS 全掛、要重建隧道才恢復 | Remote DNS 的 fake IP 污染了系統的 DoT 端點 | 見下方〈為什麼「私人 DNS」和 Remote DNS 會打架〉；已修正，升級 Client 即可 |

### 為什麼「私人 DNS」和 Remote DNS 會打架（已修正）

Android 的「私人 DNS」若設成 **hostname 模式**（例：`dns.adguard-dns.com`，走 DoT），系統必須先把這個主機名**解析成真實 IP** 才能建立 TLS 連線。而這個解析用的是 VPN 網路自己宣告的 DNS（Client 填的 `8.8.8.8` / `1.1.1.1`），封包會進隧道 → 被 Remote DNS 的 fake DNS 攔截 → 拿到 `198.18.x.x`。

於是 **VPN 的 DoT 端點變成一個 fake IP**，它的可用性就綁在引擎的 fake 對照表上：表一被清（換網、隧道重建）DoT 立刻斷，系統判定「私人 DNS 無法解析」，**整台機的 DNS 跟著卡死**，只能手動重建隧道 —— 而重建會產生新的 VPN 網路並重新解析，所以看起來「重建就好了」。

- 症狀只出現在**開了 hostname 模式私人 DNS 的那台裝置**上，**與「是否同機跑 Pro」無關**。
  實測：同一條隧道、只切換系統的私人 DNS 模式，就能重現與消除。
- 為什麼「**沒勾 Remote DNS 就沒事**」：fake DNS 攔截只在 Remote DNS 開啟時作用。關閉時 DNS 查詢直接
  走隧道送到真實 DNS，DoT 端點本來就是真實 IP，換網自然不受影響 —— **這個缺陷只存在於 Remote DNS 模式**。
- 修正後 Client 會讀取系統的私人 DNS 設定，把該主機名**排除在 fake DNS 之外**，讓它解析回真實 IP
  （查詢改由 Server 端用真實 DNS 解析，僅涉及該公開 DoT 服務的主機名）。
- 暫時的替代做法：系統設定 → 網路與網際網路 → 私人 DNS → 改成「**自動**」或「**關閉**」。

### 為什麼「重建隧道才會通」——引擎拆連線時 App 收不到通知（已修正）

換網（Wi-Fi／行動數據開關）後，引擎會把受影響的連線拆掉（soft reset，以及上游 socket 出錯時），並對 App 送 **RST** 告知「這條連線斷了」。

舊版有兩個缺陷疊在一起，結果是 **App 完全收不到通知**：

1. soft reset 只是把連線標記關閉後直接釋放，**連 RST 都沒送**。
2. 就算送了 RST，它的 **seq 寫死 0** —— 而 App 的 TCP 依 **RFC 5961** 只對「seq 等於自己預期序號」的 RST 重置連線，其餘一律回 challenge ACK 後丟棄。於是那些 RST **等於沒送**。

結果：**App 的 TCP 堆疊仍以為連線還活著**。最明顯的受害者是系統的私人 DNS（DoT）長連線 —— 它會繼續把查詢送進一條早已被引擎丟棄的連線，要等自己的 TCP 重傳逾時（實測 **3 分 38 秒**）才會重撥。在那段時間內**整台機的 DNS 全掛**（`ping www.google.com` 立刻失敗），而**直接用 IP 連線卻正常** —— 這就是「隧道圖示還在、但只有網域名稱連不上」的由來。

為什麼「重建隧道」看起來有效：重建會**換掉 tun 介面**，App 立刻察覺介面消失而重新撥號；soft reset 保留了 tun，所以 App 察覺不到。

- 修正：soft reset 改走會**送 RST** 的路徑，且 RST 的 **seq 改用正確序號**（與引擎送 FIN／ACK 時一致），App 立刻收到連線重置並重新撥號。
- 症狀判別：換網後**只有網域解析失敗、IP 直連正常** ⇒ 就是這個缺陷，不是伺服器或 5G 的問題。

---

## 8. 附錄

### 7.1 用 ADB 遠端操作兩支手機（本教學使用）

```powershell
# Server 手機（小米）
adb connect 192.168.1.178:41723
adb -s 192.168.1.178:41723 shell am start -n com.tokyoxpa3.androidproxy/.DebugActivity

# Client 手機（三星）
adb connect 192.168.1.192:45643
adb -s 192.168.1.192:45643 shell am start -n com.tokyoxpa3.socksclient/.MainActivity

# 截圖
adb -s <serial> shell screencap -p /sdcard/s.png
adb -s <serial> pull /sdcard/s.png
```

### 7.2 自行編譯 APK

- **5G Proxy Pro**：`cd 5G-Proxy-Pro; .\gradlew.bat assembleDebug` → `app/build/outputs/apk/debug/app-debug.apk`（需求 JDK 17、SDK Platform 34、NDK 26.3.11579264、CMake 3.22.1）
- **5G Proxy Client**：`cd 5G-Proxy-Client; .\gradlew.bat assembleDebug` → `app/build/outputs/apk/debug/app-debug.apk`（需求 SDK + NDK 26.3.11579264，支援 arm64-v8a / armeabi-v7a）

### 7.3 安全注意事項

- 未設帳密時為**開放代理**：任何連得到 Server Wi-Fi IP 的裝置都能用，請只在信任的區域網路使用，或設定帳密保護
- Server 端代理只綁定 LAN 介面，不會暴露在行動網路介面上
- 本專案僅供個人/旁載使用（Client 端需要 `QUERY_ALL_PACKAGES` 權限才能列出完整 App 清單）

---

## 9. 本教學的圖檔來源

| 檔案 | 說明 |
|---|---|
| `docs/shots/*.png` | 實機截圖（未加註版） |
| `docs/shots/*_annotated.png` | 實機截圖 + Python（PIL）加註版，用於本文件 |
| `docs/figures/fig1_architecture.png` | Python（matplotlib）繪製的架構圖 |
| `docs/annotate_shots.py` | 截圖加註工具（執行：`python docs/annotate_shots.py`） |
| `docs/gen_figures.py` | 架構圖產生器（執行：`python docs/gen_figures.py`） |
