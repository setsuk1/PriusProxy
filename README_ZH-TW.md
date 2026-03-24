# Prius Proxy

## 快速啟動

1. 需要啟用 QueryServer 修正時，先執行  
   `Start_QueryServer.bat`
2. 啟動完整代理  
   `Start_Proxies_V4.bat`
3. 用代理啟動遊戲  
   `Prius.exe -theme Release`

## 腳本用途

- `Start_Proxies_V4.bat`  
  同時啟動Login、Entry、GameServer 代理；輸出日誌到 `tools\proxy_runs\<時間戳>\login|entry|gs`。
- `Start_QueryServer.bat`  
  啟動 `QueryServerRelease.exe` 並套用記憶體修補（離線 Premium 現金流程）。
- `Start_GameServerCampfireFix.bat`  
  啟動 campfire 運行時修補（不修改執行檔檔案本體）。

## 連線埠

- 登入代理：`6005 -> 6010`（遊戲連線：`127.0.0.1:6005`）
- Entry 代理：`60130 -> 6013`
- GameServer 代理：`60180 -> 6018`

## 常用環境變數（可選）

- `SERVER_HOST`：預設 `127.0.0.1`
- `GS_INITGAME_MODE`：`none`、`pad`、`v3`、`v3_nostr`、`v4`
- `GS_TAIL_STUB`：`0` / `1`
- `GS_POSTREADY_PROFILE`：連線後測試設定編號
- `QS_EXE`：指定 `Start_QueryServer.bat` 使用的 QueryServer 路徑
- `QS_CASH`：設定啟動 QueryServer 時回報的現金值
- `PROXY_CONNECT_WAIT_S`、`PROXY_CONNECT_DELAY_S`：代理連線重試參數
