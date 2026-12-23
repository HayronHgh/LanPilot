# LanPilot 統一入口與 Windows 無人值守被控端設計

日期：2026-12-19
狀態：已核准（2026-12-19）
基準：public `main` @ `fa6ba31`（含 Windows LAN host preview、Tailscale 位址支援）加上鍵盤狀態修正

## 1. 目的與動機

使用者要兩件事：

1. **介面統一、簡化。** 現在至少有五種不同樣式的入口：
   - 安裝程式（`viewer/setup.cpp`，自繪 Win32）
   - 「Connect to Mac」表單（`packaging/windows/Start-LanPilotTls.ps1`，PowerShell WinForms）
   - Windows LAN 面板（`viewer/windows_lan_ui.cpp`，Win32）
   - 配對視窗（`viewer/pairing_client.cpp`）
   - 遠端畫面本身

   使用者要一個入口、一套風格。
2. **在虛擬區域網路（Tailscale）上也能用，而且像 AnyDesk 一樣無人值守。**
   - 被控的 Windows 開機就常駐監聽，不用手動按「Start sharing」。
   - 鎖定畫面與登入畫面也要能操作。
   - 連線時有授權入口：接受、拒絕，以及「這台裝置一律接受」。勾了一律接受的裝置，無人值守時不需要任何額外驗證。
   - 同一個 LAN 裡的裝置要能自動被找到。
   - 必須防中間人。

本輪先驗證 Windows → Windows（LAN 與 Tailscale）。Mac 維持被控端，Mac 端不改。

## 2. 目標、非目標、反目標

**目標**

- 一個 `LanPilot` 視窗包辦：連到別台、配對新裝置、管理這台是否可被控制、管理信任裝置。開機自動常駐在系統匣。
- Windows 被控端以 Windows 服務執行：
  - 開機即監聽，登入前也可。
  - 登入畫面、鎖定畫面與 UAC 安全桌面都能看、能操作。
- 授權規則：
  - 未配對裝置在 TLS 握手就被拒，看不到任何授權視窗。
  - 已配對但未設「一律接受」的裝置：登入中的使用者會看到「接受／拒絕」，30 秒未回應視同拒絕。
  - 「一律接受」裝置直接連入。
- LAN 自動發現（DNS-SD）。Tailscale 以位址或 MagicDNS 名稱連線。
- 同一台被控端可信任多台控制端。
- 被控期間畫面上一直有提示列，可立即中斷；每次連線、接受、拒絕都寫入 Windows 事件記錄。

**非目標（本輪不做）**

- Mac 端任何改動（含 Mac 當控制端）。
- Windows 被控端的剪貼簿、多螢幕、旋轉螢幕、H.264 編碼（沿用現有 byte-exact 矩形更新）。
- 非 Tailscale 的網際網路中繼、NAT 穿透。
- 檔案傳輸。

**反目標（即使能動也算失敗）**

- 任何未經雙方比對配對碼就建立的信任，或「第一次連線就信任」（TOFU）。
- 被控端在沒有可見提示的情況下被操作（登入中的使用者看不到提示列）。
- 以系統權限在使用者桌面上顯示 UI（避免 shatter 類攻擊面）。
- 憑證或信任綁死在某個 IP：換 DHCP 位址、換網路（LAN ↔ Tailscale）就要重新配對。
- 授權視窗可以被未配對的人反覆洗出來。

## 3. 現況（`main` @ `fa6ba31`）

- `rwn-desktop-agent --host-windows <view-only|interactive> [--system-audio]` 是被控端。它在使用者工作階段內執行，由 Windows LAN 面板的「Start sharing」啟動（`desktop-agent/windows_lan_host.hpp`）。
  - 擷取：DXGI 主螢幕。
  - 編碼：byte-exact 矩形與快照（`windows_lan_damage.hpp`）。
  - 輸入：`SendInput`。
  - 聲音：WASAPI loopback。
- 傳輸：
  - Schannel 伺服器端已實作（`SchannelDesktopListener`），visual、control、audio 三條 TLS 通道。
  - 只認一個客戶端：`paired_client_sha256` 是單一值。
  - 只綁一個 IP：`desktop_listener(credentials, ip, port)`。
- 配對：`EnrollmentSlot::windows_host` 只有一個 slot，也就是只能配一台控制端。
  - 配對 transcript 含 `host.desktop_ipv4`，憑證綁在配對時選的位址上。
  - 簽章狀態（status）與憑證續期透過 TCP 45444；桌面連線用 TCP 45443。
- 防中間人的基礎已經有了：
  - LPP1 配對兩邊各自簽 transcript，再由兩個使用者比對完整 256-bit 綁定值（`doc/native-enrollment-pairing.md`）。
  - 之後雙向釘選憑證（mTLS）。
- 位址解析已允許 Tailscale 的 100.64.0.0/10（`fa6ba31`）。
- DNS-SD 只有瀏覽功能（`DnsSdDiscovery`，`_rwn._tcp.local`），沒有廣播。
- 檢視端（`rwn-viewer.exe`）已有鍵盤狀態回復（本設計基準內的修正）。

## 4. 做法比較

### A. 被控端執行模型

| 做法 | 說明 | 取捨 |
|---|---|---|
| **A1 服務 + 工作階段 helper（採用）** | `LanPilotHost` 服務以 LocalSystem 執行，只負責監督。它在「目前主控台工作階段」以 SYSTEM token 啟動 `rwn-desktop-agent --host-session`，由 helper 監聽並處理整個連線。工作階段切換（登入、登出、快速切換使用者）時服務重啟 helper，檢視端自動重連。 | 現有 host 程式碼幾乎原封不動沿用；TightVNC、AnyDesk 都用這個模型。代價是工作階段切換時連線中斷約 1–3 秒。 |
| A2 服務終結 TLS，以 pipe 轉送給 helper | 連線不受工作階段切換影響。 | 每格畫面多一次跨行程複製，要多寫一整層轉送協定，攻擊面也較大。 |
| A3 只做登入後自動啟動（使用者權限） | 最簡單。 | 鎖定畫面、登入畫面看不到，不符需求。 |

選 A1。工作階段切換中斷可以靠現有的重連機制補上，換來的是少一整層協定。

### B. 授權提示由誰顯示

| 做法 | 取捨 |
|---|---|
| **B1 使用者工作階段的 LanPilot（系統匣）顯示（採用）** | 以使用者權限顯示 UI。helper 透過有 ACL 的 named pipe 詢問。沒有人登入或系統匣沒在跑時，只放行「一律接受」裝置。 |
| B2 helper（SYSTEM）直接在桌面畫視窗 | 實作快，但 SYSTEM 行程在使用者桌面顯示 UI 是已知攻擊面，違反反目標。 |

### C. 信任不綁 IP

| 做法 | 取捨 |
|---|---|
| **C1 配對 v2：transcript 不含被控端位址，以釘選的憑證 SHA-256 為身分（採用）** | 換網路、換 IP 都不用重配。位址只是「去哪裡找」，不是「信任誰」。Mac 配對沿用 v1，不受影響。 |
| C2 每個網路各配一次 | 使用者體驗差，也違反反目標。 |

## 5. 設計

### 5.1 元件

```
┌──────────────── 被控的 Windows ────────────────┐
│ LanPilotHost 服務 (LocalSystem, 自動啟動)        │
│   ├─ 監看主控台工作階段 → 啟動 / 重啟 helper     │
│   ├─ DNS-SD 廣播 _lanpilot._tcp                  │
│   ├─ 管理信任裝置設定 (%ProgramData%\LanPilot)   │
│   └─ SendSAS (Ctrl+Alt+Del)                      │
│ rwn-desktop-agent --host-session (SYSTEM, 主控台工作階段)│
│   ├─ Schannel 監聽 0.0.0.0:45443 / 45444         │
│   ├─ 追隨輸入桌面 (Default ↔ Winlogon)           │
│   └─ 授權詢問 → named pipe → 系統匣              │
│ LanPilot.exe (使用者權限, 登入自動啟動, 系統匣)  │
│   ├─ 統一主視窗                                  │
│   ├─ 授權視窗 / 被控提示列                       │
│   └─ 管理設定 → named pipe → 服務                │
└────────────────────────────────────────────────┘
┌──────────────── 控制端 Windows ────────────────┐
│ LanPilot.exe 主視窗 → 啟動 rwn-viewer.exe 連線   │
│   ├─ DNS-SD 瀏覽附近裝置                         │
│   └─ 已配對清單（Mac + Windows）                 │
└────────────────────────────────────────────────┘
```

同一台 Windows 可以同時是被控端與控制端：主視窗兩個分頁都有。

### 5.2 被控端服務與 helper

- **安裝與啟動**
  - `LanPilotHost` 以 `SERVICE_AUTO_START` 安裝，執行身分為 LocalSystem，失敗時自動重啟（5 秒、30 秒、60 秒）。
  - 安裝程式勾選「允許這台電腦被遠端控制」時，才以 UAC 提權一次完成：安裝服務、防火牆規則、SAS 原則。
  - 預設不勾：沒選被控端就維持免系統管理員安裝。
- **啟動 helper**
  - 服務以 `WTSGetActiveConsoleSessionId` 取得主控台工作階段。
  - 複製自己的 SYSTEM token，`SetTokenInformation(TokenSessionId)` 改成該工作階段，再用 `CreateProcessAsUserW` 在 `winsta0\default` 啟動 helper。
  - 收到 `SERVICE_CONTROL_SESSIONCHANGE`（`WTS_CONSOLE_CONNECT`、`WTS_SESSION_LOGON`、`WTS_SESSION_LOGOFF`）時重啟 helper。helper 意外結束時依退避規則重啟。
- **追隨桌面**
  - helper 的擷取與輸入執行緒定期（100 ms）以 `OpenInputDesktop` 檢查輸入桌面，變了就 `SetThreadDesktop` 切換，並重建 DXGI duplication。`DXGI_ERROR_ACCESS_LOST` 也觸發重建。
  - 這樣登入畫面、鎖定畫面和 UAC 都可見、可操作。
- **Ctrl+Alt+Del**
  - 檢視端選單送出特殊請求，helper 經 pipe 請服務呼叫 `SendSAS(FALSE)`。
  - 安裝程式需設定 `SoftwareSASGeneration=1`（服務）。
- **監聽**
  - helper 綁 `0.0.0.0`，不再綁單一 IP。
  - 接受連線前先檢查來源位址屬於 RFC1918、169.254/16、100.64/10 或 loopback，其他直接關閉。
  - 防火牆規則只開 TCP 45443、45444，範圍是 Private 設定檔加上 Tailscale 介面。
    - Tailscale 介面不論被 Windows 歸為哪種設定檔都開。
    - 其他 Public 設定檔網路（例如咖啡店 Wi-Fi，即使發 RFC1918 位址）一律不開。
    - DNS-SD 也只在 Private 介面廣播。
  - IPv6 本輪不開。
- **既有功能**
  - 沿用 `serve_windows_lan_session`：visual、control、audio、byte-exact 更新、鍵盤狀態回復。
  - **會話到期改看有沒有新的操作（使用者決定）：** 會話期限＝最後一次操作後 15 分鐘。控制端送來的鍵盤、滑鼠、滾輪、剪貼簿事件都算操作，每次都把期限延到「現在＋15 分鐘」。週期性的按鍵狀態回報、畫面 ACK、快照請求不算。15 分鐘沒有操作即結束會話，檢視端顯示「閒置過久已中斷」，不自動重連。

### 5.3 授權流程

1. TCP 進來 → Schannel 握手。對方憑證 SHA-256 必須在信任清單中，否則握手失敗即關閉，不出現任何 UI。
2. 握手成功後，helper 查該裝置的設定：
   - **已撤銷** → 拒絕。
   - **一律接受** → 直接進入會話，寫事件記錄。
   - **其他**（且無有效的同意延續）→ 經 `\\.\pipe\LanPilot.Consent.<session-id>` 問系統匣：「<裝置名稱> 想要控制這台電腦（鍵盤滑鼠／只看畫面）」。
     - 選項為［接受］［拒絕］，以及「以後這台一律接受」。
     - 30 秒無回應視同拒絕。
     - 沒有系統匣（登入畫面、無人登入）也視同拒絕。
3. 頻率限制：同一裝置被拒後 10 秒內再來，直接拒絕；同時最多一個等待中的詢問。
4. **同意延續（建構者檢查後決定）：**
   - 接受一次後，同一裝置斷線 2 分鐘內重連（工作階段切換、網路短暫中斷）不再詢問。閒置到期不算，閒置到期後重連要重新詢問。
   - helper 重啟時，這份延續狀態存在服務裡，不會隨 helper 消失。
   - 使用者按「中斷」或檢視端主動關閉時，延續立即失效。
5. **同時連線（建構者檢查後決定）：** 同一時間只允許一個會話。第二台裝置（包括一律接受的）連入時直接拒絕，回應「這台電腦正在被其他裝置控制」，並寫事件記錄。
6. **控制模式（建構者檢查後決定）：** 由被控端決定。會話直接取得該裝置在信任清單裡被允許的最大權限（鍵鼠、聲音），通訊協定不改。控制端仍可在本機切成只看畫面。
7. 進入會話後，系統匣顯示置頂提示列：「正在被 <裝置名稱> 控制 ［中斷］」。按中斷即結束會話。登入畫面沒有使用者，不顯示。
8. 「一律接受」可在主視窗的信任清單隨時關閉或移除裝置。移除即刪除釘選並撤銷其憑證，對方需重新配對。

**pipe 安全**

- Consent pipe 由 helper 建立，DACL 只允許 SYSTEM 與該工作階段的互動使用者 SID。
- 系統匣以 `GetNamedPipeServerProcessId` 加上服務查詢，確認對端是 LanPilot helper。
- 管理 pipe `\\.\pipe\LanPilot.Host` 由服務建立。服務以 `GetNamedPipeClientSessionId` 與 `ImpersonateNamedPipeClient` 確認呼叫者是主控台工作階段的互動使用者，才允許修改設定（開關被控、信任清單、一律接受）。

### 5.4 配對與身分（Windows 被控端）

> 寫實作計畫時修訂：讀過程式碼後發現 IP 深嵌在憑證設定檔、撤銷檢查與續期流程裡。重寫這套密碼學核心風險太高，所以改用下面兩個較小的改動，達到同樣的目標。

- **沿用 LPP1 配對與既有 enrollment，不改 transcript 版本。** 每次配對照舊產生該配對自己的 root、伺服器 leaf、client leaf，續期（LPS2）和 CRL 也照舊。
- **IP 只當標籤，不當信任依據：**
  - 憑證裡的 IP SAN 是「配對時的位址」，只當名稱標籤。
  - 控制端連線時，實際連到哪個位址（LAN、Tailscale、DHCP 換過的新位址）與驗證用的名稱分開：Schannel 以標籤名稱驗證憑證，同時照舊釘選伺服器憑證 SHA-256 並只信任該配對的 root。
  - 信任完全來自配對 root 和釘選，與實際位址無關。換網路、換 IP 都不用重配。
- **一個監聽埠服務多台控制端：**
  - 控制端在 TLS 之前先送 16 bytes 的配對選擇碼：`LPH1` 加該配對 root SHA-256 的前 12 bytes。
  - 被控端依選擇碼挑出那一組配對的伺服器憑證、CRL 和釘選來握手。選擇碼不明就直接關閉。
  - 中間人竄改選擇碼，只會讓被控端拿出另一組憑證，控制端的釘選會失敗並中止，所以不影響防中間人。
  - Mac 被控端不認得選擇碼，所以只在連 Windows 被控端時才送。
- 被控端信任清單（多台）：
  - 每台控制端一筆紀錄，含配對 ID、裝置名稱、選擇碼、配對時間、是否一律接受、是否允許鍵鼠、是否允許聲音。
  - 存在 `%ProgramData%\LanPilot\host\trusted-devices.json`；每筆配對的 journal 存在 `%ProgramData%\LanPilot\host\pairings\<配對 ID>\`。DACL 只允許 SYSTEM 與 Administrators。
  - 撤銷：刪除該筆配對的 journal、憑證與金鑰，並從清單移除。之後該選擇碼直接被關閉。
- **控制端也要多台（建構者檢查後決定）：** 現有 `windows_client`、`mac_client` 單一 slot 改為每台被控端一筆，各自保存配對 journal、選擇碼、名稱、被控端裝置 ID 和位址歷史。現有 Mac 連線匯入為其中一筆。
- 被控端身分金鑰改存 machine-scope CNG（`NCRYPT_MACHINE_KEY_FLAG`，不可匯出）。有 TPM 時優先用 `MS_PLATFORM_CRYPTO_PROVIDER`，否則用軟體 KSP。（2026-12-24 更正：只有簽發憑證的金鑰可以放 TPM；TLS 伺服器金鑰一律用軟體 KSP，因為 Schannel 不接受 TPM 裡的伺服器金鑰，見 `doc/native-enrollment-certificates.md`。）
- **從現有預覽版升級（建構者檢查後決定）：** 預覽版的金鑰存在使用者範圍、不可匯出，SYSTEM 服務搬不走，憑證也綁了 IP。所以 Windows 被控端升級後**重新配對一次**，不保留舊 v1 路徑。舊的 `windows_host` 資料在升級時移除。Mac 配對不受影響。
- **何時接受配對（使用者決定）：** 控制端是主動方，所以被控端的 45444 隨時受理配對 hello，不需要先在被控端開啟配對模式。被控端仍要有人比對配對碼並按允許（協定本身要求雙方確認）。防洗視窗：同時只處理一個配對；被拒或 120 秒逾時後，同一來源位址 60 秒內的配對 hello 直接關閉；無人登入（沒有系統匣）時直接拒絕配對。
- 配對碼顯示：完整綁定值以 16 組、每組 4 位十六進位顯示，兩邊並排比對。不縮短成 6 位數。

### 5.5 防中間人（總結）

| 威脅 | 對策 |
|---|---|
| 首次配對被攔截、冒充 | 雙方簽 transcript，使用者比對完整 256-bit 綁定值。不符就不建立信任。 |
| 配對後冒充被控端或控制端 | mTLS：只信任該配對的 root，並釘選對方目前的憑證 SHA-256（續期後的新憑證由配對 root 簽發、經簽章狀態更新）。不符直接中止並顯示「對方身分已改變，請重新配對」，不提供「仍要繼續」。 |
| DNS-SD 廣播被偽造 | 發現結果只當「位址提示」，不影響信任；廣播的 TXT 不含任何秘密。 |
| Tailscale 節點被冒用 | Tailscale 的 WireGuard 是第二層，信任仍只看 LanPilot 的釘選。 |
| 洗授權或配對視窗 | 未配對者無法發起連線授權（握手即失敗）；配對同時只處理一個，被拒後同一來源 60 秒冷卻；已配對者被拒後 10 秒冷卻。 |
| 被偷走的控制端金鑰 | 金鑰不可匯出（CNG/TPM）；被控端可隨時撤銷；每次連線寫事件記錄；登入中的使用者看得到提示列。 |

### 5.6 發現

- 服務以 `DnsServiceRegister` 廣播 `_lanpilot._tcp.local`，port 45443。
  - 實例名稱：電腦名稱。
  - TXT：`v=2`、`id=<被控端裝置 ID：安裝時產生、存在 %ProgramData% 的隨機 128-bit 值，hex>`、`os=windows`。這只是發現用的提示，不是信任依據。
  - 控制端在配對成功時，以配對位址做一次 DNS-SD 查詢，記下該被控端的裝置 ID；查不到（例如 Tailscale）就改用位址比對。
- 控制端以既有 `DnsSdDiscovery`（改用 `_lanpilot._tcp.local`，並補上解析位址與 TXT）瀏覽。
  - `id` 對上已配對裝置的，視為「在線」並更新位址。
  - 沒對上的列在「附近的裝置」，可直接按配對。
- Tailscale 不會傳 mDNS：
  - 使用者手動輸入 Tailscale IP 或 MagicDNS 名稱即可配對或連線。
  - 已配對裝置會記住每個成功連過的位址，下次依序嘗試：最近的 LAN 位址優先，其次 Tailscale。
- Mac 裝置維持現有 `connections/default.json` 設定，在清單中顯示為一筆已配對裝置。

### 5.7 統一介面

一個原生 Win32 程式 `LanPilot.exe`（C++，與 viewer 同一套程式碼），取代：

- PowerShell WinForms 啟動表單
- Windows LAN 面板
- 獨立的配對視窗

安裝程式改成同一套視覺風格。

**視覺**

- Segoe UI Variable，8 px 間距格線。
- 淺色、深色依系統設定；強調色單一。
- 圓角卡片列表，自繪控制項，與現有 `setup.cpp` 的風格一致並抽成共用元件。
- 系統匣圖示：一般、被控中兩種狀態。

**主視窗**

```
┌ LanPilot ───────────────────────────── ─ □ × ┐
│  [ 連到其他電腦 ]   [ 這台電腦 ]              │
│                                              │
│  我的裝置                                     │
│  ┌──────────────────────────────────────┐    │
│  │ ● Office-PC     Windows · LAN   [連線] │    │
│  │ ○ MacBook       Mac · 離線             │    │
│  └──────────────────────────────────────┘    │
│  附近的裝置                                   │
│  ┌──────────────────────────────────────┐    │
│  │   Living-Room-PC  Windows       [配對] │    │
│  └──────────────────────────────────────┘    │
│  ＋ 用位址新增（LAN 或 Tailscale）            │
└──────────────────────────────────────────────┘

┌ 這台電腦 ────────────────────────────────────┐
│  允許遠端控制                        [  開 ]   │
│  名稱 DESKTOP-A3 · 裝置碼 7F3A-91C2           │
│  位址 192.168.0.15 (Wi-Fi) · 100.96.8.10 (TS) │
│                                              │
│  信任的裝置                                   │
│  ┌──────────────────────────────────────┐    │
│  │ Laptop   一律接受 [開]  鍵鼠 [開]   ⋯  │    │
│  └──────────────────────────────────────┘    │
│  分享系統聲音                        [  關 ]   │
└──────────────────────────────────────────────┘
```

- **連線請求視窗**（右下角，置頂，不搶焦點）：
  - 「Laptop 想要控制這台電腦」
  - ［拒絕］［接受］
  - ☐ 以後這台一律接受
  - 30 秒倒數
- **被控提示列**（畫面頂端置中，可拖曳）：「正在被 Laptop 控制 · 00:12:34 ［中斷］」
- **配對**：在主視窗內以面板顯示配對碼，兩邊比對後按「相符，配對」。
- **進階項目**收在「⋯」選單：診斷、版本、重新配對、開啟記錄。
- **開機啟動**：主視窗以 `HKCU\...\Run` 在使用者登入時以系統匣模式啟動；關閉主視窗只是縮到系統匣。

**檢視端（`rwn-viewer.exe`）**

- 沿用現有畫面。
- 在既有選單加入「傳送 Ctrl+Alt+Del」。
- 被控端工作階段切換造成的斷線會自動重連，不跳錯誤。

### 5.8 事件記錄

寫入 Application log，來源 `LanPilot`：

- 連線請求、接受、拒絕（含原因：未回應、使用者拒絕、頻率限制）
- 會話開始與結束（含時長）
- 信任清單變更

## 6. 限制與風險

- byte-exact 矩形更新在 Tailscale 跨網際網路時頻寬可能不足。LAN 不受影響；H.264 編碼是後續工作。
- 安全桌面（UAC）在部分系統上 DXGI duplication 會失敗：helper 需要退回 GDI `BitBlt` 擷取，由建構者確認。
- 工作階段切換時連線中斷 1–3 秒（A1 的已知代價）。
- 被控端開啟服務需要系統管理員權限（只有安裝時一次）。

## 7. 交給建構者決定

- 服務與 helper 的程式檔拆分、pipe 訊息格式。
- 自繪控制項的實作方式（共用元件）。
- 事件記錄的事件 ID 編號。
- DNS-SD 解析的實作細節（`DnsServiceResolve`）。
- 測試切分：服務控制邏輯、授權狀態機、信任清單、配對 v2 必須有單元測試；桌面切換與 SendSAS 以手動驗證清單記錄。
