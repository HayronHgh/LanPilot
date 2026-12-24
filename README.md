# LanPilot

[English](README.en.md) · [文件索引](doc/README.md) · [工程學習與技術答辯](doc/engineering-study-guide.zh-TW.md)

![LanPilot：區域網路上的跨裝置桌面](doc/assets/lanpilot-cover.png)

從 Windows 操作另一台 Windows 電腦或 Mac，經由區域網路或 VPN 直接連線。LanPilot 使用
原生桌面擷取、持久化 GPU framebuffer，畫面在動時送硬體影片，停下來就換成逐像素
精確的畫面。控制端目前只有 Windows；封面是產品概念圖，不代表額外平台支援。

**[下載 Windows 安裝程式](https://github.com/HayronHgh/LanPilot/releases/latest)**
（`LanPilot-Setup-<版本>.exe`，同頁的 `SHA256SUMS.txt` 可核對檔案）。控制端和被控制的
電腦都用同一個安裝程式，更新時兩台都要更新。

## 一個入口：LanPilot

Windows 上只有一個入口。開啟 **LanPilot**（桌面捷徑、開始功能表，或
`LanPilot.exe`）會先做啟動檢查，通過後開啟唯一的 LanPilot 視窗；登入時則以
`--tray` 啟動並停在通知區域。每個使用者工作階段只有一個視窗，關閉視窗只是隱藏。

<p>
<img src="doc/assets/app-2026-12/app-connect-devices_zh-TW_light_96dpi.png" width="300" alt="連到其他電腦：我的裝置與附近的裝置">
<img src="doc/assets/app-2026-12/app-this-pc-hosting-on_zh-TW_light_96dpi.png" width="300" alt="這台電腦：允許遠端控制與信任的裝置">
</p>

- **連到其他電腦：**「我的裝置」列出配對過的 Windows 電腦與 Mac，「附近的裝置」
  列出區網上找到的電腦。用「＋ 用位址新增（LAN 或 VPN）」輸入任何 IPv4 位址
  或 MagicDNS 名稱，並在兩台電腦上比對配對碼，都相符才按「相符，配對」。
  「連線」以配對的裝置為單位：同一組配對可經由區網或 VPN 連到同一台電腦。
  經由 VPN 才連得到、區網探索看不到的已配對電腦，會每 15 秒檢查一次能否連上，
  連得上就顯示「線上」。這台電腦自己不會出現在清單裡。
- **這台電腦：**「允許遠端控制」決定 LanPilotHost 主機服務是否接受連線；未安裝時開啟它會
  安裝服務（Windows 會詢問一次系統管理員同意）。「信任的裝置」可逐台設定
  「一律接受」「鍵鼠」「聲音」「剪貼簿」，或重新命名、移除。所有讀取與變更都經過主機服務的
  管理管道；這個分頁不建立信任，也不顯示金鑰。螢幕鎖定時 Windows 不讓任何程式使用
  剪貼簿，這時複製的文字會在解鎖後才送達。
- **連線要求**：信任的裝置要求控制時，畫面上會出現提示（拒絕／接受，以及
  「以後這台一律接受」），逾時自動拒絕；被控制期間顯示「正在被 … 控制」列，
  可隨時「中斷」，或按「隱藏」收起來。隱藏只對這次連線有效，通知區域的圖示仍會
  保持紅色。提示不搶走鍵盤焦點；只用鍵盤時，從通知區域選單選
  「回應連線要求」，焦點會落在「拒絕」。
- **通知區域選單：**「開啟 LanPilot」「結束 LanPilot」，有連線要求時多一項
  「回應連線要求」，控制列隱藏時多一項「顯示控制列」。

<img src="doc/assets/app-2026-12/consent-desktop-request_zh-TW_light_96dpi.png" width="432" alt="連線要求提示">

<img src="doc/assets/app-2026-12/controlled-bar_zh-TW_light_96dpi.png" width="552" alt="正在被控制列：隱藏與中斷">

**安裝時選用無人值守主機**。安裝程式安裝到 `%LOCALAPPDATA%\Programs\LanPilot`
（不需系統管理員）。勾選「允許這台電腦被遠端控制（需要系統管理員）」後，
安裝完成時 Windows 會詢問一次系統管理員同意，安裝 LanPilotHost 服務；沒有
勾選也可以之後在「這台電腦」分頁開啟。服務只由已安裝的程式提升權限安裝：
提升前先核對 `runtime\rwn-desktop-agent.exe` 與安裝紀錄的雜湊，資料夾裡也不能
有清單以外的檔案。不要從建置資料夾以系統管理員身分執行 agent。

**Tailscale 與其他 VPN**。任何單播 IPv4 都可以配對與連線（Radmin VPN 的 26.x、
Hamachi 的 25.x、ZeroTier 等；只有 0.x、224.x 以上不行），配對碼比對與 mTLS
仍然決定誰能連線（Windows 主機；Mac 主機目前只綁定私人區網位址 10.x、172.16-31.x、
192.168.x）。也可以直接用主機的 Tailscale 位址（`tailscale ip -4`）或 MagicDNS
名稱配對。在區網配對、之後想經由 VPN 連線時，不需要重新配對：用
`rwn-viewer.exe --list-hosts` 找到 pairing id，再執行一次
`rwn-viewer.exe --add-host-route <pairing-id> <VPN IPv4>`（兩者都在安裝資料夾的
`runtime\`）。之後「連線」會依序嘗試區網探索到的位址與記錄的位址，其他位址優先於
Tailscale，每條路線都用同一組配對驗證。

**斷線會自己接回來**。網路中斷、電腦睡醒或換了 IP 時，遠端畫面視窗會留在原地持續重新連線，
直到接上或你關閉視窗；接上後畫面先以方塊送來，不必等影片編碼器準備好，點一下畫面就能繼續控制。被控制的電腦在連線期間不會進入睡眠；
Windows 被其他程式佔滿 CPU 時，連線與畫面排在一般程式前面，不用等它們算完；
設為「一律接受」的裝置也不會因為 15 分鐘沒有操作而斷線；只有另一台「一律接受」的裝置要連進來時，
閒置超過 15 分鐘的那條連線才會讓位，忘記關的視窗不會把你擋在外面，自己接回來的視窗也不會把別人的連線擠掉。
細節見 [斷線與重新連線](doc/session-reconnect.md)。

**連不上時看記錄檔**。兩台電腦都會記下每次連線走到哪一步、為什麼失敗。在 LanPilot 視窗按
「⋯」→「開啟記錄」，資料夾裡的 `viewer.log`（控制端）與 `host.log`（被控制端）就是；
裡面沒有金鑰、配對碼、輸入或剪貼簿的內容，但有電腦名稱與 IP 位址。
怎麼讀見 [記錄檔說明](doc/debug-log.md)。

所有畫面見 [截圖索引](doc/assets/app-2026-12/README.md)；手動驗收見
[LanPilot 應用程式檢查清單](doc/verification/unified-app-checklist.md)。

## 最新主線

**一個桌面連線、兩到三條 TLS 通道，SSH 工作連線按需使用。**

| 通道 | 用途 | 使用者操作 |
| --- | --- | --- |
| 畫面 TLS | H.265／H.264 影片與精確畫面 | 在同一個 LanPilot 連線中呈現 |
| 控制 TLS | 鍵鼠、framebuffer ACK、恢復訊息、文字剪貼簿 | 控制與剪貼簿分別授權 |
| 聲音 TLS | 被控制電腦的系統聲音 | 允許「聲音」時才建立 |
| 獨立 SSH | 命令、建置與檔案工具 | 有工作需求時才使用；不由桌面控制權限推導 shell 權限 |

各通道使用獨立 socket、共用服務埠與桌面 Session；不是多套供使用者填寫的
連線設定。連線成功後記憶設定；更新必須保留既有配對、權限選項和畫面模式，
不把已選用的 Exact-only 自動改回 H.264 或舊 SSH 路徑。

**畫面怎麼送。**

| | Windows 主機 | Mac 主機 |
| --- | --- | --- |
| 畫面在動 | H.265（主機有硬體編碼器、控制端能解碼時），否則 H.264 | H.264 |
| 畫面停下 | 一塊一塊補成精確像素，先補剛變動的地方 | 無損 snapshot／RECT |
| 捲動、拖曳視窗 | 只送「從哪裡搬到哪裡」，再補新露出的部分 | 與一般變動相同 |
| 換頁、打字 | 比影片便宜時直接送壓縮後的精確像素 | 小範圍變動送 RECT |

被控制的 Windows 會依操作狀況調整更新率。一張畫面分成很多小包送出時，控制端等收齊才一次換上
（最多等 0.25 秒），避免上半新、下半舊的撕裂；兩台都要是有這個功能的版本。

Windows 視窗可從四邊調整或最大化；影像等比例置中，剩餘空間留黑邊。
`Ctrl+F` 選 Fit，`Ctrl+1` 選 1:1。緊急釋放輸入：`Ctrl+Alt+Shift+F12`。
原生 Mac IME 由 Mac 處理；複製的文字會雙向同步，被控制的電腦可逐台關閉，也可在遠端畫面視窗的
標題列選單關閉；連線前已複製的內容、密碼管理程式標記為不分享的內容，以及圖片和檔案
都不會傳送。單次上限：Windows 主機 8 MB，Mac 主機 32 KB。

詳見 [架構與取捨](doc/architecture.md)。獨立通道不保證消除所有阻塞；
ACK 代表 canonical framebuffer 已提交，不代表實體螢幕已完成顯示。

## 安裝與測試

Windows 安裝程式在 [Releases](https://github.com/HayronHgh/LanPilot/releases/latest)。
**它還沒有程式碼簽章，也還沒有通過完整的公開發布驗收**，Windows 可能會顯示未知發行者的
警告。Mac 沒有下載版，只有可建置的安裝器與既有配對的個人安裝路線。不要把某台電腦的
憑證、設定或私鑰當成一般使用者的安裝素材。

需要 **Windows 11 或 Windows Server 2022 以上**。連線只用 TLS 1.3，Windows 10 沒有；安裝程式會先檢查並提醒。
沒有媒體元件的 Windows（N、KN 版未安裝 Media Feature Pack，或 Server 沒有 Media Foundation 功能）沒有影片編解碼器：
兩台 Windows 之間會改用精確像素傳送畫面；要連到 Mac，則必須先安裝 Media Feature Pack（Server 要啟用 Media Foundation 功能）。

- **兩台 Windows 電腦**：兩台都執行安裝程式，被控制的那台開啟「允許遠端控制」，
  再到控制端的「連到其他電腦」配對。已配對的電腦直接執行新版安裝程式即可更新，
  配對會保留。用 0.4.2 或更早的版本配對、卻一直連不上的 Windows 電腦，請先更新兩台，
  再到控制端按該電腦的「⋯」→「重新配對」（[原因](doc/debug-log.md)）。
- **已配對的 Windows 與 Mac**：使用該組電腦的 [個人安裝器](doc/personal-installers.md)，
  安裝後從 Windows 的唯一 **LanPilot** 捷徑開啟，在「連到其他電腦」選記憶的
  電腦後按「連線」。
  不需要再貼憑證資料；OS 仍可能要求本機權限確認。
- **新的 Mac／新帳號**：不要套用別人的個人安裝包。首次配對、原生安裝與更新
  程式已存在，但完整乾淨環境驗收、正式簽章與公證仍是獨立缺口。
- **macOS 權限**：顯示桌面需要螢幕錄製，控制需要輔助使用；不能靜默代按允許。
  個人既有配對版不以購買 Apple Developer 會籍作為測試前提，也不關閉安全檢查。

[目前狀態](doc/product-status.md) · [發布收斂清單](doc/release-convergence.md) ·
[一次安裝／更新驗收](doc/install-once-release-acceptance.md)

## 保留的版本線

| 版本線 | 架構 | 定位 |
| --- | --- | --- |
| v0.1 | H.264 + SSH | 歷史基線 |
| v0.2 | snapshot／RECT + SSH | 歷史演進，保留 H.264 能力 |
| v0.3 | 畫面 TLS + 控制 TLS + 聲音 TLS；Windows 主機、H.265 | 前一條主線 |
| v0.4 | 逐塊精確畫面、搬移偵測、精確像素壓縮（Windows 主機） | 最新主線 |

這些是演進路線，不代表已通過完整驗收。各版本變更見
[Releases](https://github.com/HayronHgh/LanPilot/releases)。舊的公開來源保存在
[歷史分支](https://github.com/HayronHgh/LanPilot/tree/legacy/pre-convergence-20261115)
和既有 commit 中；私人研究歷史不匯入 GitHub。舊 SSH 預覽的
[相容安裝說明](doc/desktop-preview-install.md) 保留供明確選用。

## 建置與驗證

需要 CMake 3.25+、C++23 編譯器與平台 SDK。Windows 可使用 Visual Studio 的
開發環境；Mac 安裝器需要 universal2，因此 macOS 使用以下 configure：

```sh
# Windows
cmake -S . -B build/dev -DRWN_BUILD_TESTS=ON

# macOS
cmake -S . -B build/dev -DRWN_BUILD_TESTS=ON "-DCMAKE_OSX_ARCHITECTURES=arm64;x86_64" -DCMAKE_OSX_DEPLOYMENT_TARGET=13.0

# 在各自平台 configure 後
cmake --build build/dev --config Release --parallel 4
ctest --test-dir build/dev -C Release --output-on-failure
```

CI 驗證 Windows/MSVC 與 Mac universal2；workflow、安全測試與原生套件探針
不取代人工輸入／顯示、重啟／更新、長測與 physical input-to-photon 驗收。
請依 [建置與封裝指南](doc/public-guide.md) 選擇產品 component，不要直接分享開發目錄。

## 授權

個人非商業使用免費；商業使用（包含公司業務與接案）需事先取得作者
**HayronHgh** 的書面授權。詳見 [LICENSE](LICENSE)。這是 source-available
專案，不是允許任意商業使用的開源授權。

[貢獻與英文 commit 規範](CONTRIBUTING.md)
