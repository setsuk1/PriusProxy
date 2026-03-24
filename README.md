# Prius Proxy

## Quick start

1. Start QueryServer with premium-cash patch when needed:
   - Run `Start_QueryServer.bat`
2. Start all proxies together:
   - Run `Start_Proxies_V4.bat`
3. Launch the game client to connect through the running proxies:
   - `Prius.exe -theme Release`

## What the main scripts do

- `Start_Proxies_V4.bat`
  - Starts login, entry, and game-server proxy processes in parallel.
  - Writes packet logs under `tools\proxy_runs\<timestamp>\login|entry|gs`.
  - Suitable default entry point for normal testing.
- `Start_QueryServer.bat`
  - Launches `QueryServerRelease.exe` with memory patches for offline premium-cash flow.
- `Start_GameServerCampfireFix.bat`
  - Applies the campfire poller runtime patch while keeping executable files untouched.

## Important ports

- Login proxy: `6005 -> 6010` (client should connect to `127.0.0.1:6005`)
- Entry proxy: `60130 -> 6013`
- GameServer proxy: `60180 -> 6018`

## Useful overrides (environment variables)

- `SERVER_HOST`: set server host (default `127.0.0.1`)
- `GS_INITGAME_MODE`: `none`, `pad`, `v3`, `v3_nostr`, `v4`
- `GS_TAIL_STUB`: `0`/`1`
- `GS_POSTREADY_PROFILE`: numeric profile for post-GameReady bisecting
- `QS_EXE`: custom QueryServer path (for `Start_QueryServer.bat`)
- `QS_CASH`: cash value injected by the patcher
- `PROXY_CONNECT_WAIT_S`, `PROXY_CONNECT_DELAY_S`: retry behavior
