# ArgoVault CLI

用 `argovault` 在終端機管理 [ArgoVault](https://github.com/HaveLightII/ArgoVault) 的本機加密設定檔。支援 PWV1、PWV2 和 PWV3，可與 ArgoVault 0.5.0 雙向讀寫。程式離線運作，安裝後不依賴桌面版或 Node.js。

## 安裝

需要 Python 3.10 以上與支援 Argon2id 的 `cryptography>=44`。用 uv 從 [PyPI](https://pypi.org/project/argovault/) 安裝，會一併安裝相依套件。

```sh
uv tool install argovault
argovault --help
```

也可以使用虛擬環境。

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install argovault
argovault
```

Windows PowerShell 請以 `.venv\Scripts\Activate.ps1` 啟用環境。若要從[原始碼](https://github.com/HaveLightII/ArgoVault-CLI)安裝，請在專案根目錄執行 `uv tool install .`，或在虛擬環境執行 `python -m pip install .`。

## 開始使用

直接執行 `argovault` 會開啟互動選單。按 `s` 切換設定檔，按 `0` 離開。也可以直接執行下列指令。

```sh
argovault profiles
argovault init 個人
argovault add 個人
argovault list 個人
argovault show 個人 --reveal
```

已有桌面版設定檔時，可跳過 `init`，用原主碼直接解鎖。每次操作都會重新驗證主碼，選單只記住目前的設定檔名稱。**請先關閉桌面版再用 CLI 修改共用設定檔。** 桌面版持有寫入鎖時，仍可用 CLI 列出與查看紀錄。

### 資料存放位置

預設讀寫桌面版的 `<設定檔名稱>.bin`。用 `argovault profiles` 查看實際目錄。

| 系統 | 預設目錄 |
| --- | --- |
| macOS | `~/Library/Application Support/com.havelight.pypasswords/vault` |
| Linux | `$XDG_DATA_HOME/com.havelight.pypasswords/vault`，未設定時從 `~/.local/share` 開始 |
| Windows | `%APPDATA%\com.havelight.pypasswords\vault` |

共用目錄會讀取桌面版的預設加密格式、密碼長度、弱密碼提醒與刪除用 PIN，CLI 不修改 `settings.json`。要隔離資料，可在指令前加 `--vault-dir 目錄` 或設定環境變數 `ARGOVAULT_DIR`。獨立目錄使用自己的寫入鎖，預設 PWV3、密碼長度 20，沒有桌面版的 PIN 設定。

舊 Python 版的 `~/.pwvault` 可直接使用。若要搬到桌面版，可匯入原本的 `.bin`，原檔會保留。

```sh
argovault --vault-dir ~/.pwvault profiles
argovault --vault-dir ~/.pwvault list 個人
argovault import 舊資料 ~/.pwvault/個人.bin
argovault convert 舊資料 PWV3
```

## 常用指令

設定檔名稱可包含英數字、中文、底線及連字號。紀錄 ID 可從 `list` 取得。省略 ID 時，CLI 會列出紀錄，可輸入編號或 ID，多筆以空格分隔。

| 指令 | 用途 |
| --- | --- |
| `argovault profiles` | 查看目錄與設定檔名稱 |
| `argovault init 個人 [--format PWV3]` | 建立設定檔，拒絕覆蓋同名資料 |
| `argovault add 個人 [--generate 24]` | 新增紀錄，密碼留空會自動生成 |
| `argovault list 個人 [關鍵字]` | 搜尋帳號名稱或帳戶類型，清單不含密碼 |
| `argovault show 個人 [ID] [--reveal]` | 查看完整欄位，密碼預設遮罩 |
| `argovault edit 個人 [ID] [--generate 24]` | 留空保留原值，一般欄位與備註可輸入 `-` 清空 |
| `argovault delete 個人 [ID ...]` | 確認後刪除一或多筆紀錄 |
| `argovault generate [長度]` | 輸出 12 至 64 字元的隨機密碼，包含大小寫、數字、符號 |
| `argovault export 個人 ./個人備份.bin` | 匯出加密檔及 `.bin.sha256`，拒絕覆蓋已有檔案 |
| `argovault import 個人 ./個人備份.bin` | 匯入整個設定檔，覆蓋前須確認並驗證原主碼 |
| `argovault import-csv 個人 ./帳號.csv` | 批次新增紀錄 |
| `argovault passwd 個人` | 變更主碼，保留紀錄與格式 |
| `argovault convert 個人 PWV3` | 在 PWV1、PWV2、PWV3 間轉換，保留主碼 |
| `argovault delete-profile 個人` | 輸入設定檔名稱確認後，刪除主檔及其 `.bak`、`.damaged` |

### 與 App 交換備份

Android 或瀏覽器版請透過「匯出備份」與「匯入備份」交換 `.bin` 檔。CLI 會驗證相鄰的 `.bin.sha256`，不符時停止。若缺少檢查碼，請先比對 CLI 顯示的 SHA-256，再決定是否繼續。匯入會驗證備份主碼。匯入同名設定檔會整份取代，建議先用新名稱確認內容。

紀錄的 ID、網址、Android App 連結與其他附加欄位會保留。一般編輯沿用原格式，只有 `convert` 會主動轉換。CLI 不提供生物辨識、自動填入、瀏覽器擴充功能或區域網路配對同步。變更主碼或覆蓋設定檔後，請更新外部備份，並在 App 重新設定生物辨識。

### 匯入 CSV

使用 UTF-8，可含 BOM。第一列至少要有「帳號名稱」。可加入多個備註欄，並用 `;` 或 `；` 分隔多筆備註。密碼前後空白會保留。若資料列缺少帳號名稱，整批取消。

```csv
帳戶類型,帳號名稱,密碼,連結帳戶,姓名,網址,備註1,備註2
網站,alice,example-only,alice@example.org,小林,https://example.org,私人；常用,測試
```

CSV 包含明文密碼，匯入後請妥善處理原始檔。

## 資料保護與復原

- 主碼、密碼與 PIN 透過隱藏提示輸入。使用 `show --reveal` 或 `generate` 時，密碼會出現在終端機捲動紀錄或重新導向的輸出中。搜尋關鍵字也可能留在 shell 歷史中。
- 寫入前會比對讀取時的檔案內容，避免覆蓋他人的修改。加密後會重新解密驗證，暫存檔寫入磁碟並讀回確認後才換上主檔。
- 更新時保留前一版的加密檔 `<名稱>.bin.bak`。變更主碼時，主檔與這份備份都使用新主碼。獨立匯出的備份仍需原主碼。
- 主檔損毀時，先將 `.bin.bak` 匯入另一個設定檔，例如 `argovault import 復原 /path/to/個人.bin.bak`，確認紀錄後再處理受損檔案。遺失主碼無法透過 CLI 復原。

## 驗證相容性

```sh
python -m unittest discover -s tests -v
```

測試使用暫存目錄與合成資料。若同層有 `../ArgoVault/src/index.html` 且已安裝 Node.js，測試會載入該版本的加解密程式，逐一驗證三種格式從 CLI 寫入、App 解密及修改、CLI 讀回的結果。缺少任一條件時會跳過這項整合測試。

授權見 [LICENSE](https://github.com/HaveLightII/ArgoVault-CLI/blob/main/LICENSE)。
