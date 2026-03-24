@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM V4 version: V3 + Fix/strip legacy cNamedItemDataListMap tail that KR client can't parse
REM V3: Fix cPCData ItemDataLists for KR client:
REM     - Convert u8 list counts -> u16 (+6 bytes for 6 lists)
REM     - Insert missing empty 7th list (u16=0) (+2 bytes)
REM     - Expand each cItemData record (+3 bytes per item: missing u8 + missing word-string len)
REM STR: Insert missing 2nd word-string in cPCData (often +2 bytes)
REM V4: If the server tail looks like the legacy word-key blob, strip its entries (force empty map) so KR client doesn't disconnect.
REM PAD: Add trailing bool+u32 (+5 bytes)
REM TAIL (experimental): Fix additional cPCData mismatches (bind/itemcase/contract) that can still disconnect on PKTInitGame.
REM TAIL-STUB (last-resort): Replace the entire post-ws2 cPCData tail + map with empty defaults (most stable; loses some state).
REM Total: +14 + N + 3*ItemCount  (ItemCount varies per character; e.g. 73 items => +236)

cd /d "%~dp0"

REM Optional one-shot profile override via first argument.
REM Example:
REM   Start_Proxies_V4.bat 5
set "_CLI_GS_POSTREADY_PROFILE="
if not "%~1"=="" (
  set "_CLI_GS_POSTREADY_PROFILE=%~1"
  set "GS_POSTREADY_PROFILE=%~1"
)

REM Start each run with a fresh client log by default.
REM   set CLEAR_PRIUS_LOG=0  (keep previous Prius.log contents)
if not defined CLEAR_PRIUS_LOG set "CLEAR_PRIUS_LOG=1"
if /I "%CLEAR_PRIUS_LOG%"=="1" (
  del /q "Prius.log" >nul 2>nul
)

REM Avoid stale toggles from previous cmd sessions.
REM Many options are controlled by environment variables; if you've been iterating in the same terminal,
REM old values can silently override new defaults and make it look like the script is "corrupted".
REM   set PROXIES_RESET_ENV=0  (keep your current env overrides)
if not defined PROXIES_RESET_ENV set "PROXIES_RESET_ENV=1"
if /I "%PROXIES_RESET_ENV%"=="1" (
  set "ENTRY_PCLIST_FULL="
  set "ENTRY_PCLIST_DROP_EQUIP="
  set "ENTRY_PCLIST_EQUIP_LIMIT="

  set "GS_C2S_KEEPALIVE_MS="
  set "GS_POSTREADY_PROFILE="
  set "GS_DEFER_ASSETCONFIG="
  set "GS_DEFER_MILEAGE="
  set "GS_DROP_001F="
  set "GS_KEEP_001F="
  set "GS_DROP_00BB="
  set "GS_DROP_C2S_IDS="
  set "GS_KEEP_02ED="
  set "GS_DROP_ASSETCONFIG="
  set "GS_DROP_MILEAGE="
  set "GS_ARCHIVELOAD_DELAY_MS="
  set "GS_ARCHIVELOAD_WHEN="
  set "GS_DROP_ANIMAUPDATE="
  set "GS_ANIMAUPDATE_STUB_TAIL="
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY="
  set "GS_ANIMAUPDATE_FIX_TAIL="
  set "GS_ANIMAUPDATE_MINIMAL_SAFE="
  set "GS_ANIMAUPDATE_EXPAND_SCALARS="
  set "GS_ANIMAUPDATE_SKILLSLOT_MAP_MODE="
  set "GS_ANIMAUPDATE_DROP_SKILLS="
  set "GS_ANIMAUPDATE_DROP_RECIPES="
  set "GS_DEFER_ANIMAUPDATE_UNTIL_READY="
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT="
  set "GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST="
  set "GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST_WINDOW_S="
  set "GS_DROP_MOVE_AFTER_POPUPQUESTION_WINDOW_S="
  set "GS_DISABLE_ANIMAUPDATE_DEFER="
  set "GS_DROP_GUILDWAR="
  set "GS_DROP_NEWANIMA="
  set "GS_DROP_NEWNPC_PACKET="
  set "GS_DROP_NEWGADGET="
  set "GS_DROP_NEWNPC_MODELS="
  set "GS_DROP_NEWZONE="
  set "GS_DROP_PREMIUM="
  set "GS_DROP_STORAGESIZE="
  set "GS_GAMEREADY_DELAY_MS="
  set "GS_GAMEREADY_WHEN="
  set "GS_INITGAME_MODE="
  set "GS_INITGAME_FLAGS="
  set "GS_INITGAME_V3_NO_ITEMU8="
  set "GS_INITGAME_V3_NO_LIST7="
  set "GS_INITGAME_V3_NO_WORDSTR="
  set "GS_INITGAME_V3_EXPAND_SCALARS="
  set "GS_INITGAME_V4_WORD_MODE="
  set "GS_INJECT_ARCHIVELOAD="
  set "GS_INJECT_GAMEREADY="
  set "GS_LOG_C2S_FORWARD="
  set "GS_REWRITE_NEWNPC="
  set "GS_REWRITE_NEWANIMA="
  set "GS_REWRITE_NEWZONE="
  set "GS_NEWNPC_FORCE_MODEL="
  set "GS_NEWNPC_MODEL_MAP="
  set "GS_PREMIUM_CASH_OVERRIDE="
  set "GS_BILLING_INSERT="
  set "GS_NEWANIMA_STUB="
  set "GS_REWRITE_ANIMAUPDATE="
  set "GS_REWRITE_NEWGADGET="
  set "GS_ALLOW_NO_THROTTLE="
  set "GS_S2C_THROTTLE_MS="
  set "GS_TAIL_FIXES="
  set "GS_TAIL_STUB="
)

REM Re-apply one-shot CLI profile after env reset cleanup.
if defined _CLI_GS_POSTREADY_PROFILE (
  set "GS_POSTREADY_PROFILE=%_CLI_GS_POSTREADY_PROFILE%"
)

REM Keep premium cash server-authoritative. Never mutate premium cash in proxy.
set "GS_PREMIUM_CASH_OVERRIDE="

REM Config
if not defined SERVER_HOST set "SERVER_HOST=127.0.0.1"

REM Maintenance scripts (sync/fix of script/db files) are intentionally NOT run from this start script.
REM NOTE:
REM This script is intentionally "proxy-only": it must NOT run any one-time script/db fixers automatically.
REM Run those maintenance scripts manually when needed, not on every proxy start.

REM Proxy connect retry tuning (helps when servers are still starting).
REM Use 0 to wait indefinitely.
if not defined PROXY_CONNECT_WAIT_S set "PROXY_CONNECT_WAIT_S=30"
if not defined PROXY_CONNECT_DELAY_S set "PROXY_CONNECT_DELAY_S=0.5"
set "PROXY_CONNECT_ARGS=--connect-wait-s %PROXY_CONNECT_WAIT_S% --connect-delay-s %PROXY_CONNECT_DELAY_S%"

if not defined LOGIN_LISTEN set "LOGIN_LISTEN=127.0.0.1:6005"
if not defined LOGIN_TARGET set "LOGIN_TARGET=%SERVER_HOST%:6010"

if not defined ENTRY_PROXY_LISTEN set "ENTRY_PROXY_LISTEN=127.0.0.1:60130"
if not defined ENTRY_TARGET set "ENTRY_TARGET=%SERVER_HOST%:6013"

if not defined GS_PROXY_LISTEN set "GS_PROXY_LISTEN=127.0.0.1:60180"
if not defined GS_TARGET set "GS_TARGET=%SERVER_HOST%:6018"

REM Build GS_ARGS from scratch (ignore any caller environment GS_ARGS).
set "GS_ARGS="

REM Entry proxy options
set "ENTRY_ARGS=--rewrite-pclist --rewrite-ip %GS_PROXY_LISTEN%"
REM Enable experimental full PKTPCList rewrite (equipment/anima preview):
REM   set ENTRY_PCLIST_FULL=1
if not defined ENTRY_PCLIST_FULL set "ENTRY_PCLIST_FULL=1"
if /I "%ENTRY_PCLIST_FULL%"=="1" (
  set "ENTRY_ARGS=!ENTRY_ARGS! --rewrite-pclist-full"
  REM Some client+resource+script combos crash before character selection when equipment preview is present.
  REM Current test baseline prioritizes stable connect flow over preview correctness.
  REM   set ENTRY_PCLIST_DROP_EQUIP=1  (force naked preview)
  REM   set ENTRY_PCLIST_DROP_EQUIP=0  (default, keep equipment/anima preview)
  if not defined ENTRY_PCLIST_DROP_EQUIP set "ENTRY_PCLIST_DROP_EQUIP=0"
  set "ENTRY_PCLIST_DROP_EQUIP=!ENTRY_PCLIST_DROP_EQUIP: =!"
  if /I not "!ENTRY_PCLIST_DROP_EQUIP!"=="0" if /I not "!ENTRY_PCLIST_DROP_EQUIP!"=="1" set "ENTRY_PCLIST_DROP_EQUIP=0"
  if /I "!ENTRY_PCLIST_DROP_EQUIP!"=="1" (
    set "ENTRY_ARGS=!ENTRY_ARGS! --pclist-drop-equipment"
  )
  REM Limit number of equipment items sent (for bisecting crashes).
  REM   set ENTRY_PCLIST_EQUIP_LIMIT=0   (no limit)
  REM   set ENTRY_PCLIST_EQUIP_LIMIT=5   (first 5 items only)
  REM NOTE: If you see naked previews or missing armor, your limit is likely too low.
  REM Default to 0 (no limit); set a small number only when you confirm a specific equipment item crashes the client.
  if /I "!ENTRY_PCLIST_DROP_EQUIP!"=="0" (
    if not defined ENTRY_PCLIST_EQUIP_LIMIT set "ENTRY_PCLIST_EQUIP_LIMIT=0"
  )
  if defined ENTRY_PCLIST_EQUIP_LIMIT (
    set "ENTRY_ARGS=!ENTRY_ARGS! --pclist-equip-limit !ENTRY_PCLIST_EQUIP_LIMIT!"
  )
)

REM GameServer proxy options - V4 transformation
set "GS_ARGS=--log-s2c-forward --log-newnpc --log-newzone"
REM Log C->S packet IDs (helps debug missing client acks during loading).
REM   set GS_LOG_C2S_FORWARD=0  (disable)
if not defined GS_LOG_C2S_FORWARD set "GS_LOG_C2S_FORWARD=1"
if /I "%GS_LOG_C2S_FORWARD%"=="1" (
  set "GS_ARGS=%GS_ARGS% --log-c2s-forward"
)
REM Throttle S->C packet forwarding (debug only; can cause load-stage disconnects if too high).
REM Default is OFF for faster/stabler iteration.
REM   set GS_S2C_THROTTLE_MS=2000
if not defined GS_S2C_THROTTLE_MS set "GS_S2C_THROTTLE_MS=0"
if not "%GS_S2C_THROTTLE_MS%"=="0" (
  set "GS_ARGS=%GS_ARGS% --s2c-throttle-ms %GS_S2C_THROTTLE_MS%"
)

REM Keep the GameServer connection alive while the client is busy on long loading screens.
REM The KR client can stop sending during "Now Loading", and the server disconnects after ~50s idle.
REM   set GS_C2S_KEEPALIVE_MS=0   (disable)
if not defined GS_C2S_KEEPALIVE_MS set "GS_C2S_KEEPALIVE_MS=10000"
if not "%GS_C2S_KEEPALIVE_MS%"=="0" (
  set "GS_ARGS=%GS_ARGS% --c2s-keepalive-ms %GS_C2S_KEEPALIVE_MS%"
)

REM Optional C->S compatibility fix for PKTPopupAnswer (0x00E3).
REM Prius.exe client sends 3-byte payloads; forcing 3->2 can break TP/celero popup handling.
REM On this JP server path, size=3 commonly hard-resets at transport popup confirm.
REM Keep ON by default; set 0 only for explicit A/B validation.
REM   set GS_FIX_POPUPANSWER_SIZE=0
if not defined GS_FIX_POPUPANSWER_SIZE set "GS_FIX_POPUPANSWER_SIZE=1"
if /I "%GS_FIX_POPUPANSWER_SIZE%"=="1" (
  set "GS_ARGS=%GS_ARGS% --fix-popupanswer-size"
)

REM Transport popup move-drop guard (disabled by default).
REM Keeping movement packets is safer for world/NPC sync; enable only for targeted debugging.
REM   set GS_DROP_MOVE_AFTER_POPUPQUESTION_WINDOW_S=0   (disable)
if not defined GS_DROP_MOVE_AFTER_POPUPQUESTION_WINDOW_S set "GS_DROP_MOVE_AFTER_POPUPQUESTION_WINDOW_S=0"
set "GS_DROP_MOVE_AFTER_POPUPQUESTION_WINDOW_S=!GS_DROP_MOVE_AFTER_POPUPQUESTION_WINDOW_S: =!"
if "!GS_DROP_MOVE_AFTER_POPUPQUESTION_WINDOW_S!"=="" set "GS_DROP_MOVE_AFTER_POPUPQUESTION_WINDOW_S=0"
if not "!GS_DROP_MOVE_AFTER_POPUPQUESTION_WINDOW_S!"=="0" (
  set "GS_ARGS=!GS_ARGS! --drop-move-after-popupquestion-window-s !GS_DROP_MOVE_AFTER_POPUPQUESTION_WINDOW_S!"
)

REM F11 anima side-view crash workaround:
REM after C->S 0x00DB (PKTAnimaModeRequest), drop one immediate S->C 0x0012 (PKTNewPC).
REM   set GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST=0  (disable)
if not defined GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST set "GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST=0"
REM NOTE: profile presets are applied later; append GS_ARGS for this option in the final
REM       argument assembly section (near GS_DROP_C2S_IDS) so profile overrides take effect.

REM Focused post-GameReady bisect presets.
REM These presets only adjust packet transform/drop toggles so you can switch quickly.
REM   set GS_POSTREADY_PROFILE=0  (default baseline)
REM   set GS_POSTREADY_PROFILE=1  (drop 0x0059 only; disable rewrite-animaupdate)
REM   set GS_POSTREADY_PROFILE=2  (drop 0x0015 + 0x0059; disable anima rewrites)
REM   set GS_POSTREADY_PROFILE=3  (defer 0x01D4 asset-config until first zone/object)
REM   set GS_POSTREADY_PROFILE=4  (drop 0x01D4 asset-config)
REM   set GS_POSTREADY_PROFILE=5  (drop 0x001F PKTSayNotify only)
REM   set GS_POSTREADY_PROFILE=6  (drop 0x001F + 0x00BB chat/mail notify pair)
REM   set GS_POSTREADY_PROFILE=7  (drop 0x001F + 0x00BB + 0x0136 + 0x0226 + 0x0228)
REM   set GS_POSTREADY_PROFILE=8  (drop 0x01D4 + 0x01C0 + 0x0015 + 0x0059)
REM   set GS_POSTREADY_PROFILE=9  (near-minimal: keep mostly 0x000C + 0x0051 + pings)
REM   set GS_POSTREADY_PROFILE=10 (profile 9 + disable 0x0051 rewrite)
REM   set GS_POSTREADY_PROFILE=11 (profile 8 + drop 0x0018 only)
REM   set GS_POSTREADY_PROFILE=12 (profile 8 + drop 0x0014 only)
REM   set GS_POSTREADY_PROFILE=13 (profile 11 + raw 0x0014; disable rewrite-newnpc)
REM   set GS_POSTREADY_PROFILE=14 (profile 11 + force all 0x0014 model IDs to 12000)
REM   set GS_POSTREADY_PROFILE=15 (profile 9 + enable 0x0014 only)
REM   set GS_POSTREADY_PROFILE=16 (profile 9 + enable 0x0018 only)
REM   set GS_POSTREADY_PROFILE=17 (profile 9 + enable both 0x0014+0x0018)
REM   set GS_POSTREADY_PROFILE=18 (profile 17 + raw 0x0051)
REM   set GS_POSTREADY_PROFILE=19 (profile 15 + raw 0x0051)
REM   set GS_POSTREADY_PROFILE=20 (profile 16 + raw 0x0051)
REM   set GS_POSTREADY_PROFILE=21 (profile 16 + enable 0x0015 only)
REM   set GS_POSTREADY_PROFILE=22 (profile 16 + enable 0x0059 only)
REM   set GS_POSTREADY_PROFILE=23 (profile 16 + enable 0x0015+0x0059)
REM   set GS_POSTREADY_PROFILE=24 (profile 17 + enable 0x0015+0x0059)
REM   set GS_POSTREADY_PROFILE=25 (profile 22 + 0x0059 tail-stub until GameReady)
REM   set GS_POSTREADY_PROFILE=26 (profile 23 + 0x0059 tail-stub until GameReady)
REM   set GS_POSTREADY_PROFILE=27 (profile 24 + 0x0059 tail-stub until GameReady)
REM   set GS_POSTREADY_PROFILE=28 (profile 27 + always tail-stub 0x0059)
REM   set GS_POSTREADY_PROFILE=29 (profile 25 + defer 0x0059 until first world input)
REM   set GS_POSTREADY_PROFILE=30 (profile 26 + defer 0x0059 until first world input)
REM   set GS_POSTREADY_PROFILE=31 (profile 27 + defer 0x0059 until first world input)
REM   set GS_POSTREADY_PROFILE=32 (profile 24 + drop 0x0059; keep 0x0014+0x0015+0x0018)
REM   set GS_POSTREADY_PROFILE=33 (profile 32 + sanitize 0x0015 exterior/field_84)
REM   set GS_POSTREADY_PROFILE=34 (profile 32 + raw 0x0015, rewrite-newanima disabled)
REM   set GS_POSTREADY_PROFILE=35 (profile 31 + normalize 0x0059 tail control bytes)
REM   set GS_POSTREADY_PROFILE=36 (profile 31 + rebuild 0x0059 nested blocks to minimal-safe KR defaults)
REM   set GS_POSTREADY_PROFILE=37 (profile 31 + expand 0x0059 scalar block + item/skill/tail remaps + tail normalize)
REM   set GS_POSTREADY_PROFILE=38 (profile 31 + expand 0x0059 scalar block + item/skill/tail remaps, raw tail)
REM   set GS_POSTREADY_PROFILE=39 (profile 38 + drop 0x0059 skill-slot list entries)
REM   set GS_POSTREADY_PROFILE=40 (profile 39 + drop 0x0059 recipe-id list entries)
REM   set GS_POSTREADY_PROFILE=42 (profile 40 + hard-drop 0x0059 only; keep 0x0014/0x0015/0x0018)
REM   set GS_POSTREADY_PROFILE=43 (profile 42; no C->S packet drops)
REM   set GS_POSTREADY_PROFILE=44 (profile 40; keep 0x0059 path for better anima data)
REM   set GS_POSTREADY_PROFILE=45 (profile 38 + keep full 0x0059 lists)
REM   set GS_POSTREADY_PROFILE=46 (profile 45 + skip 0x0059 skill-slot 22->11 conversion)
REM   set GS_POSTREADY_PROFILE=47 (profile 45 + drop 0x0059 recipe-id entries only)
REM   set GS_POSTREADY_PROFILE=48 (profile 46 + drop 0x0059 recipe-id entries only)
REM   set GS_POSTREADY_PROFILE=49 (profile 47 + skill-slot map mode=packed (u32_2 from +7))
REM   set GS_POSTREADY_PROFILE=50 (profile 47 + skill-slot map mode=align4 (u32 from +4/+8))
REM   set GS_POSTREADY_PROFILE=51 (profile 47 + skill-slot map mode=zero (force u32 fields=0))
REM Default to profile 49 (current stable baseline for world-entry on this client/server pairing).
REM Override by passing an explicit argument, e.g. Start_Proxies_V4.bat 0
if not defined GS_POSTREADY_PROFILE set "GS_POSTREADY_PROFILE=49"
set "GS_POSTREADY_PROFILE=%GS_POSTREADY_PROFILE: =%"
if "%GS_POSTREADY_PROFILE%"=="" set "GS_POSTREADY_PROFILE=0"
set "GS_POSTREADY_PROFILE_DESC=baseline"
if /I "%GS_POSTREADY_PROFILE%"=="1" (
  set "GS_REWRITE_ANIMAUPDATE=0"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_POSTREADY_PROFILE_DESC=drop 0x0059 (PKTAnimaUpdate)"
)
if /I "%GS_POSTREADY_PROFILE%"=="2" (
  set "GS_REWRITE_NEWANIMA=0"
  set "GS_REWRITE_ANIMAUPDATE=0"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_POSTREADY_PROFILE_DESC=drop 0x0015+0x0059 (anima pair)"
)
if /I "%GS_POSTREADY_PROFILE%"=="3" (
  set "GS_DEFER_ASSETCONFIG=1"
  set "GS_POSTREADY_PROFILE_DESC=defer 0x01D4 (PKTAssetConfig)"
)
if /I "%GS_POSTREADY_PROFILE%"=="4" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_POSTREADY_PROFILE_DESC=drop 0x01D4 (PKTAssetConfig)"
)
if /I "%GS_POSTREADY_PROFILE%"=="5" (
  set "GS_DROP_001F=1"
  set "GS_POSTREADY_PROFILE_DESC=drop 0x001F (PKTSayNotify)"
)
if /I "%GS_POSTREADY_PROFILE%"=="6" (
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_POSTREADY_PROFILE_DESC=drop 0x001F+0x00BB (chat/mail notify)"
)
if /I "%GS_POSTREADY_PROFILE%"=="7" (
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_POSTREADY_PROFILE_DESC=drop 0x001F+0x00BB+0x0136+0x0226+0x0228"
)
if /I "%GS_POSTREADY_PROFILE%"=="8" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_POSTREADY_PROFILE_DESC=drop 0x01D4+0x01C0+0x0015+0x0059"
)
if /I "%GS_POSTREADY_PROFILE%"=="9" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWGADGET=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_POSTREADY_PROFILE_DESC=near-minimal stream (mostly 0x000C+0x0051)"
)
if /I "%GS_POSTREADY_PROFILE%"=="10" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWGADGET=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_REWRITE_NEWZONE=0"
  set "GS_POSTREADY_PROFILE_DESC=near-minimal stream + raw 0x0051 (rewrite disabled)"
)
if /I "%GS_POSTREADY_PROFILE%"=="11" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWGADGET=1"
  set "GS_POSTREADY_PROFILE_DESC=profile8 + drop 0x0018 (isolate 0x0014)"
)
if /I "%GS_POSTREADY_PROFILE%"=="12" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_POSTREADY_PROFILE_DESC=profile8 + drop 0x0014 (isolate 0x0018)"
)
if /I "%GS_POSTREADY_PROFILE%"=="13" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWGADGET=1"
  set "GS_REWRITE_NEWNPC=0"
  set "GS_POSTREADY_PROFILE_DESC=profile11 + raw 0x0014 (rewrite disabled)"
)
if /I "%GS_POSTREADY_PROFILE%"=="14" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWGADGET=1"
  set "GS_NEWNPC_FORCE_MODEL=12000"
  set "GS_POSTREADY_PROFILE_DESC=profile11 + force NewNpc model=12000"
)
if /I "%GS_POSTREADY_PROFILE%"=="15" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWGADGET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_POSTREADY_PROFILE_DESC=profile9 + 0x0014 only (keep extras dropped)"
)
if /I "%GS_POSTREADY_PROFILE%"=="16" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_POSTREADY_PROFILE_DESC=profile9 + 0x0018 only (keep extras dropped)"
)
if /I "%GS_POSTREADY_PROFILE%"=="17" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_POSTREADY_PROFILE_DESC=profile9 + enable 0x0014+0x0018 (keep extras dropped)"
)
if /I "%GS_POSTREADY_PROFILE%"=="18" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_REWRITE_NEWZONE=0"
  set "GS_POSTREADY_PROFILE_DESC=profile17 + raw 0x0051"
)
if /I "%GS_POSTREADY_PROFILE%"=="19" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWGADGET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_REWRITE_NEWZONE=0"
  set "GS_POSTREADY_PROFILE_DESC=profile15 + raw 0x0051"
)
if /I "%GS_POSTREADY_PROFILE%"=="20" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_REWRITE_NEWZONE=0"
  set "GS_POSTREADY_PROFILE_DESC=profile16 + raw 0x0051"
)
if /I "%GS_POSTREADY_PROFILE%"=="21" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_POSTREADY_PROFILE_DESC=profile16 + 0x0015 only (new anima spawn)"
)
if /I "%GS_POSTREADY_PROFILE%"=="22" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_POSTREADY_PROFILE_DESC=profile16 + 0x0059 only (anima update only)"
)
if /I "%GS_POSTREADY_PROFILE%"=="23" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_POSTREADY_PROFILE_DESC=profile16 + enable 0x0015+0x0059"
)
if /I "%GS_POSTREADY_PROFILE%"=="24" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_POSTREADY_PROFILE_DESC=profile17 + enable 0x0015+0x0059"
)
if /I "%GS_POSTREADY_PROFILE%"=="25" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=1"
  set "GS_POSTREADY_PROFILE_DESC=profile22 + 0x0059 tail-stub until ready"
)
if /I "%GS_POSTREADY_PROFILE%"=="26" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=1"
  set "GS_POSTREADY_PROFILE_DESC=profile23 + 0x0059 tail-stub until ready"
)
if /I "%GS_POSTREADY_PROFILE%"=="27" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=1"
  set "GS_POSTREADY_PROFILE_DESC=profile24 + 0x0059 tail-stub until ready"
)
if /I "%GS_POSTREADY_PROFILE%"=="28" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=1"
  set "GS_POSTREADY_PROFILE_DESC=profile27 + always tail-stub 0x0059"
)
if /I "%GS_POSTREADY_PROFILE%"=="29" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWANIMA=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=1"
  set "GS_POSTREADY_PROFILE_DESC=profile25 + defer 0x0059 until first world input"
)
if /I "%GS_POSTREADY_PROFILE%"=="30" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_NEWNPC_PACKET=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=1"
  set "GS_POSTREADY_PROFILE_DESC=profile26 + defer 0x0059 until first world input"
)
if /I "%GS_POSTREADY_PROFILE%"=="31" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=1"
  set "GS_POSTREADY_PROFILE_DESC=profile27 + defer 0x0059 until first world input"
)
if /I "%GS_POSTREADY_PROFILE%"=="32" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_POSTREADY_PROFILE_DESC=profile24 + drop 0x0059 (keep 0x0014+0x0015+0x0018)"
)
if /I "%GS_POSTREADY_PROFILE%"=="33" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_NEWANIMA_STUB=1"
  set "GS_POSTREADY_PROFILE_DESC=profile32 + sanitize 0x0015 exterior/field_84"
)
if /I "%GS_POSTREADY_PROFILE%"=="34" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_REWRITE_NEWANIMA=0"
  set "GS_POSTREADY_PROFILE_DESC=profile32 + raw 0x0015 (rewrite disabled)"
)
if /I "%GS_POSTREADY_PROFILE%"=="35" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=1"
  set "GS_POSTREADY_PROFILE_DESC=profile31 + normalize 0x0059 tail bytes (field_238/field_241)"
)
if /I "%GS_POSTREADY_PROFILE%"=="36" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=1"
  set "GS_POSTREADY_PROFILE_DESC=profile31 + rebuild 0x0059 nested blocks (minimal-safe KR defaults)"
)
if /I "%GS_POSTREADY_PROFILE%"=="37" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=1"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=0"
  set "GS_POSTREADY_PROFILE_DESC=profile31 + expand 0x0059 scalar block + item/skill/tail remaps + tail normalize"
)
if /I "%GS_POSTREADY_PROFILE%"=="38" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=0"
  set "GS_POSTREADY_PROFILE_DESC=profile31 + expand 0x0059 scalar block + item/skill/tail remaps (raw tail)"
)
if /I "%GS_POSTREADY_PROFILE%"=="39" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_DROP_SKILLS=1"
  set "GS_ANIMAUPDATE_DROP_RECIPES=0"
  set "GS_POSTREADY_PROFILE_DESC=profile38 + drop 0x0059 skill-slot list entries"
)
if /I "%GS_POSTREADY_PROFILE%"=="40" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_DROP_SKILLS=1"
  set "GS_ANIMAUPDATE_DROP_RECIPES=1"
  set "GS_POSTREADY_PROFILE_DESC=profile39 + drop 0x0059 recipe-id list entries"
)
if /I "%GS_POSTREADY_PROFILE%"=="42" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_REWRITE_ANIMAUPDATE=0"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_READY=0"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=0"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=0"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=0"
  set "GS_DROP_C2S_IDS="
  set "GS_POSTREADY_PROFILE_DESC=profile40 + hard-drop 0x0059 only (keep 0x0014/0x0015/0x0018)"
)
if /I "%GS_POSTREADY_PROFILE%"=="43" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DROP_ANIMAUPDATE=1"
  set "GS_REWRITE_ANIMAUPDATE=0"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_READY=0"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=0"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=0"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=0"
  set "GS_DROP_C2S_IDS="
  set "GS_POSTREADY_PROFILE_DESC=profile42 + no C->S packet drops"
)
if /I "%GS_POSTREADY_PROFILE%"=="44" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_DROP_SKILLS=1"
  set "GS_ANIMAUPDATE_DROP_RECIPES=1"
  set "GS_DROP_C2S_IDS="
  set "GS_POSTREADY_PROFILE_DESC=profile40 + no C->S packet drops (keep 0x0059 anima data path)"
)
if /I "%GS_POSTREADY_PROFILE%"=="45" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT=0"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=0"
  set "GS_DROP_C2S_IDS="
  set "GS_POSTREADY_PROFILE_DESC=profile38 + keep full 0x0059 lists (no C->S packet drops)"
)
if /I "%GS_POSTREADY_PROFILE%"=="46" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT=1"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=0"
  set "GS_DROP_C2S_IDS="
  set "GS_POSTREADY_PROFILE_DESC=profile45 + skip 0x0059 skill-slot 22->11 conversion"
)
if /I "%GS_POSTREADY_PROFILE%"=="47" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=1"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT=0"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=1"
  set "GS_DROP_C2S_IDS="
  set "GS_POSTREADY_PROFILE_DESC=profile45 + drop 0x0059 recipe-id entries only"
)
if /I "%GS_POSTREADY_PROFILE%"=="48" (
  set "GS_DROP_ASSETCONFIG=1"
  set "GS_DROP_MILEAGE=1"
  set "GS_DROP_001F=0"
  set "GS_DROP_00BB=1"
  set "GS_DROP_STORAGESIZE=1"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT=1"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=1"
  set "GS_DROP_C2S_IDS="
  set "GS_POSTREADY_PROFILE_DESC=profile46 + drop 0x0059 recipe-id entries only"
)
if /I "%GS_POSTREADY_PROFILE%"=="49" (
  set "GS_DROP_ASSETCONFIG=0"
  set "GS_DROP_MILEAGE=0"
  set "GS_DROP_001F=0"
  set "GS_DROP_00BB=0"
  set "GS_DROP_STORAGESIZE=0"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=1"
  set "GS_DEFER_MILEAGE=1"
  set "GS_DEFER_ASSETCONFIG=1"
  set "GS_TAIL_STUB=1"
  set "GS_TAIL_FIXES=0"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT=0"
  set "GS_ANIMAUPDATE_SKILLSLOT_MAP_MODE=packed"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=1"
  set "GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST=1"
  set "GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST_WINDOW_S=1.5"
  set "GS_DROP_C2S_IDS=0x02ED"
  set "GS_POSTREADY_PROFILE_DESC=profile47 + packed skillslot map + F11 newpc guard + drop 0x0226/0x0228 + defer mileage/assetconfig"
)
if /I "%GS_POSTREADY_PROFILE%"=="50" (
  set "GS_DROP_ASSETCONFIG=0"
  set "GS_DROP_MILEAGE=0"
  set "GS_DROP_001F=0"
  set "GS_DROP_00BB=0"
  set "GS_DROP_STORAGESIZE=0"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=0"
  set "GS_DEFER_ASSETCONFIG=1"
  set "GS_TAIL_STUB=1"
  set "GS_TAIL_FIXES=0"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT=0"
  set "GS_ANIMAUPDATE_SKILLSLOT_MAP_MODE=align4"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=1"
  set "GS_DROP_C2S_IDS="
  set "GS_POSTREADY_PROFILE_DESC=profile47 + skill-slot map mode=align4"
)
if /I "%GS_POSTREADY_PROFILE%"=="51" (
  set "GS_DROP_ASSETCONFIG=0"
  set "GS_DROP_MILEAGE=0"
  set "GS_DROP_001F=0"
  set "GS_DROP_00BB=0"
  set "GS_DROP_STORAGESIZE=0"
  set "GS_DROP_GUILDWAR=1"
  set "GS_DROP_PREMIUM=0"
  set "GS_DEFER_ASSETCONFIG=1"
  set "GS_TAIL_STUB=1"
  set "GS_TAIL_FIXES=0"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1"
  set "GS_ANIMAUPDATE_STUB_TAIL=0"
  set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
  set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
  set "GS_ANIMAUPDATE_FIX_TAIL=0"
  set "GS_ANIMAUPDATE_EXPAND_SCALARS=1"
  set "GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT=0"
  set "GS_ANIMAUPDATE_SKILLSLOT_MAP_MODE=zero"
  set "GS_ANIMAUPDATE_DROP_SKILLS=0"
  set "GS_ANIMAUPDATE_DROP_RECIPES=1"
  set "GS_DROP_C2S_IDS="
  set "GS_POSTREADY_PROFILE_DESC=profile47 + skill-slot map mode=zero"
)

REM Defer PKTMileageUpdate (0x01C0) until after the first zone/object packet.
REM Default OFF for disconnect-first baseline; enable only when bisecting load-order issues.
REM   set GS_DEFER_MILEAGE=1  (enable defer for strict load-order bisect)
if not defined GS_DEFER_MILEAGE set "GS_DEFER_MILEAGE=0"
if /I "%GS_DEFER_MILEAGE%"=="1" (
  set "GS_ARGS=%GS_ARGS% --defer-mileage-until-zone"
)
REM Defer PKTAssetConfig (0x01D4) until first zone/object packet.
REM Default OFF to avoid starving client initialization before world entry.
REM   set GS_DEFER_ASSETCONFIG=1  (enable defer for crash bisect only)
if not defined GS_DEFER_ASSETCONFIG set "GS_DEFER_ASSETCONFIG=0"
if /I "%GS_DEFER_ASSETCONFIG%"=="1" (
  set "GS_ARGS=%GS_ARGS% --defer-assetconfig-until-zone"
)

REM Inject PKTArchiveLoad (0x0010) after identity/init packets.
REM Some server builds expect this handshake before normal world entry.
REM   set GS_INJECT_ARCHIVELOAD=0   (disable)
if not defined GS_INJECT_ARCHIVELOAD set "GS_INJECT_ARCHIVELOAD=0"
if /I "%GS_INJECT_ARCHIVELOAD%"=="1" (
  if not defined GS_ARCHIVELOAD_DELAY_MS set "GS_ARCHIVELOAD_DELAY_MS=0"
  REM Trim whitespace-only values so Python always receives an argument.
  set "GS_ARCHIVELOAD_DELAY_MS=!GS_ARCHIVELOAD_DELAY_MS: =!"
  if "!GS_ARCHIVELOAD_DELAY_MS!"=="" set "GS_ARCHIVELOAD_DELAY_MS=0"
  REM identity (after C->S PKTIdentity), initgame (after first S->C PKTInitGame), newzone (after first S->C PKTNewZone)
  if not defined GS_ARCHIVELOAD_WHEN set "GS_ARCHIVELOAD_WHEN=identity"
  set "GS_ARCHIVELOAD_WHEN=!GS_ARCHIVELOAD_WHEN: =!"
  if "!GS_ARCHIVELOAD_WHEN!"=="" set "GS_ARCHIVELOAD_WHEN=identity"
  set "GS_ARGS=!GS_ARGS! --inject-archive-load --inject-archive-load-when !GS_ARCHIVELOAD_WHEN! --inject-archive-load-delay-ms !GS_ARCHIVELOAD_DELAY_MS!"
)

REM Inject PKTGameReady (0x00B3) after zone/init packets.
REM Some client+server combos never send this, which can lead to server-side load timeouts / disconnects.
REM   set GS_INJECT_GAMEREADY=0   (disable)
REM NOTE:
REM - For this KR Prius.exe build: 0x00B3 is PKTGameReady, 0x0010 is PKTArchiveLoad.
REM - Sending 0x0010 during normal play will trigger server warnings ("invalid packet order") and disconnect.
REM Default OFF: prefer letting the client send PKTGameReady naturally (avoid extra packet injection unless needed).
if not defined GS_INJECT_GAMEREADY set "GS_INJECT_GAMEREADY=0"
if /I "%GS_INJECT_GAMEREADY%"=="1" (
  if not defined GS_GAMEREADY_DELAY_MS set "GS_GAMEREADY_DELAY_MS=0"
  REM Trim whitespace-only values so Python always receives an argument.
  set "GS_GAMEREADY_DELAY_MS=!GS_GAMEREADY_DELAY_MS: =!"
  if "!GS_GAMEREADY_DELAY_MS!"=="" set "GS_GAMEREADY_DELAY_MS=0"
  REM identity (after C->S PKTIdentity), initgame (after first S->C PKTInitGame), newzone (after first S->C PKTNewZone)
  if not defined GS_GAMEREADY_WHEN set "GS_GAMEREADY_WHEN=newzone"
  set "GS_GAMEREADY_WHEN=!GS_GAMEREADY_WHEN: =!"
  if "!GS_GAMEREADY_WHEN!"=="" set "GS_GAMEREADY_WHEN=newzone"
  REM Use delayed expansion here because we set GS_GAMEREADY_DELAY_MS inside this block.
  set "GS_ARGS=!GS_ARGS! --inject-game-ready --inject-game-ready-when !GS_GAMEREADY_WHEN! --inject-game-ready-delay-ms !GS_GAMEREADY_DELAY_MS!"
)
REM Optional: rewrite PKTNewNpc (0x0014) structure.
REM   set GS_REWRITE_NEWNPC=0
if not defined GS_REWRITE_NEWNPC set "GS_REWRITE_NEWNPC=1"
if /I "%GS_REWRITE_NEWNPC%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-newnpc"
)

REM Optional: rewrite PKTNewAnima (0x0015) structure.
REM   set GS_REWRITE_NEWANIMA=0
if not defined GS_REWRITE_NEWANIMA set "GS_REWRITE_NEWANIMA=1"
if /I "%GS_REWRITE_NEWANIMA%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-newanima"
)
REM Optional: rewrite PKTNewGadget (0x0018) structure.
REM Default OFF: recent Ghidra RE shows KR client canonical order is already obj+pos+model+scale+flag.
REM Forcing reorder can corrupt gadget spawns and trigger post-entry disconnects.
REM   set GS_REWRITE_NEWGADGET=1  (enable only for explicit bisect)
if not defined GS_REWRITE_NEWGADGET set "GS_REWRITE_NEWGADGET=0"
if /I "%GS_REWRITE_NEWGADGET%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-newgadget"
)
REM Optional: rewrite PKTAnimaUpdate (0x0059) structure.
REM Enabled by default in current baseline.
REM   set GS_REWRITE_ANIMAUPDATE=0
if not defined GS_REWRITE_ANIMAUPDATE set "GS_REWRITE_ANIMAUPDATE=1"
if /I "%GS_REWRITE_ANIMAUPDATE%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-animaupdate"
)

REM Stabilize KR client during "Now Loading": stub tail of PKTAnimaUpdate (0x0059) after owner_name.
REM This avoids client disconnect/reset triggered by incompatible tail fields in some server builds.
REM Default OFF.
REM   set GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=1
if not defined GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY set "GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY=0"
if /I "%GS_ANIMAUPDATE_STUB_TAIL_UNTIL_READY%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-animaupdate-stub-tail-until-ready"
)

REM Last resort: always stub 0x0059 tail (even after ready). Usually keep OFF.
REM   set GS_ANIMAUPDATE_STUB_TAIL=1
if not defined GS_ANIMAUPDATE_STUB_TAIL set "GS_ANIMAUPDATE_STUB_TAIL=0"
if /I "%GS_ANIMAUPDATE_STUB_TAIL%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-animaupdate-stub-tail"
)

REM Normalize 0x0059 fixed tail control bytes to KR defaults:
REM   field_238=3, field_241=8
REM Keeps the rest of the payload intact (less destructive than tail-stub).
REM   set GS_ANIMAUPDATE_FIX_TAIL=1
if not defined GS_ANIMAUPDATE_FIX_TAIL set "GS_ANIMAUPDATE_FIX_TAIL=0"
if /I "%GS_ANIMAUPDATE_FIX_TAIL%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-animaupdate-fix-tail"
)

REM Rebuild 0x0059 nested cAnimaData blocks to KR-safe minimal defaults.
REM Keeps object/type/owner + the fixed pre-list scalar block, but replaces JP-variant nested lists/arrays.
REM   set GS_ANIMAUPDATE_MINIMAL_SAFE=1
if not defined GS_ANIMAUPDATE_MINIMAL_SAFE set "GS_ANIMAUPDATE_MINIMAL_SAFE=0"
if /I "%GS_ANIMAUPDATE_MINIMAL_SAFE%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-animaupdate-minimal-safe"
)

REM Expand JP 0x0059 scalar block to KR width, convert first item-list count u8->u16,
REM convert JP 22-byte skill-slot records to KR 11-byte records, and remap
REM JP HP/MP/state tail block into KR trait/state framing.
REM Uses level/HP seeds captured from PKTNewAnima (0x0015) for better anima panel fidelity.
REM   set GS_ANIMAUPDATE_EXPAND_SCALARS=1
if not defined GS_ANIMAUPDATE_EXPAND_SCALARS set "GS_ANIMAUPDATE_EXPAND_SCALARS=0"
if /I "%GS_ANIMAUPDATE_EXPAND_SCALARS%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-animaupdate-expand-scalars"
)

REM With scalar expansion, optionally skip skill-slot 22->11 conversion (bisect/compat mode).
REM   set GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT=1
if not defined GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT set "GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT=0"
if /I "%GS_ANIMAUPDATE_SKIP_SKILLSLOT_CONVERT%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-animaupdate-skip-skillslot-convert"
)

REM With scalar expansion and skill-slot conversion, choose 22->11 field extraction mode.
REM   current = legacy mapping (u32_2 from +10)
REM   packed  = use contiguous u32 at +7
REM   align4  = use 4-byte aligned u32 at +4/+8
REM   zero    = force both u32 fields to 0 (key-only safety mode)
REM   set GS_ANIMAUPDATE_SKILLSLOT_MAP_MODE=packed
if not defined GS_ANIMAUPDATE_SKILLSLOT_MAP_MODE set "GS_ANIMAUPDATE_SKILLSLOT_MAP_MODE=current"
if /I not "%GS_ANIMAUPDATE_SKILLSLOT_MAP_MODE%"=="current" (
  set "GS_ARGS=%GS_ARGS% --rewrite-animaupdate-skillslot-map-mode %GS_ANIMAUPDATE_SKILLSLOT_MAP_MODE%"
)

REM Drop cSkillSlotDataList entries from rewritten 0x0059 (bisect option).
REM   set GS_ANIMAUPDATE_DROP_SKILLS=1
if not defined GS_ANIMAUPDATE_DROP_SKILLS set "GS_ANIMAUPDATE_DROP_SKILLS=0"
if /I "%GS_ANIMAUPDATE_DROP_SKILLS%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-animaupdate-drop-skills"
)

REM Drop cRecipeIdList entries from rewritten 0x0059 (bisect option).
REM   set GS_ANIMAUPDATE_DROP_RECIPES=1
if not defined GS_ANIMAUPDATE_DROP_RECIPES set "GS_ANIMAUPDATE_DROP_RECIPES=0"
if /I "%GS_ANIMAUPDATE_DROP_RECIPES%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-animaupdate-drop-recipes"
)

REM Keep PKTAnimaUpdate (0x0059) live (non-deferred) by default.
REM Some profile presets set GS_DEFER_ANIMAUPDATE_UNTIL_* for load-stage bisecting;
REM current baseline disables that behavior unless explicitly re-enabled.
REM   set GS_DISABLE_ANIMAUPDATE_DEFER=0  (allow profile/manual defer flags)
if not defined GS_DISABLE_ANIMAUPDATE_DEFER set "GS_DISABLE_ANIMAUPDATE_DEFER=1"
if /I "%GS_DISABLE_ANIMAUPDATE_DEFER%"=="1" (
  set "GS_DEFER_ANIMAUPDATE_UNTIL_READY=0"
  set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=0"
)

REM Defer S->C PKTAnimaUpdate (0x0059) forwarding until C->S PKTGameReady (0x00B3).
REM   set GS_DEFER_ANIMAUPDATE_UNTIL_READY=1
if not defined GS_DEFER_ANIMAUPDATE_UNTIL_READY set "GS_DEFER_ANIMAUPDATE_UNTIL_READY=0"
if /I "%GS_DEFER_ANIMAUPDATE_UNTIL_READY%"=="1" (
  set "GS_ARGS=%GS_ARGS% --defer-animaupdate-until-ready"
)

REM Defer S->C PKTAnimaUpdate (0x0059) until first world-input packet (0x001B) from client.
REM Useful to test whether 0x0059 timing (load stage) is the disconnect trigger.
REM   set GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=1
if not defined GS_DEFER_ANIMAUPDATE_UNTIL_INPUT set "GS_DEFER_ANIMAUPDATE_UNTIL_INPUT=0"
if /I "%GS_DEFER_ANIMAUPDATE_UNTIL_INPUT%"=="1" (
  set "GS_ARGS=%GS_ARGS% --defer-animaupdate-until-input"
)

REM Optional: sanitize NewAnima values (exterior + field_84 only; still requires GS_DROP_NEWANIMA=0).
REM Default OFF: this path is for bisect only.
REM   set GS_NEWANIMA_STUB=1
if not defined GS_NEWANIMA_STUB set "GS_NEWANIMA_STUB=0"
if /I "%GS_NEWANIMA_STUB%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-newanima-stub"
)
REM Optional: rewrite PKTNewZone (0x0051) structure.
REM   set GS_REWRITE_NEWZONE=0
if not defined GS_REWRITE_NEWZONE set "GS_REWRITE_NEWZONE=1"
if /I "%GS_REWRITE_NEWZONE%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-newzone --newzone-mode ch1 --newzone-flag3 0"
)

REM Drop NewNpc packets with models that crash this client (debug bisect).
REM Prefer remapping known-crash model IDs over dropping objects entirely.
REM Format: from_model,to_model (see tools\newnpc_model_map.example.csv).
REM Default is empty (no remap); set this only when bisecting model-specific crashes.
REM   set GS_NEWNPC_MODEL_MAP=tools\newnpc_model_map.csv
if not defined GS_NEWNPC_MODEL_MAP set "GS_NEWNPC_MODEL_MAP="
if defined GS_NEWNPC_MODEL_MAP (
  set "GS_ARGS=%GS_ARGS% --newnpc-model-map %GS_NEWNPC_MODEL_MAP%"
)

REM Last-resort: force every NewNpc model ID to one safe model (debug only).
REM   set GS_NEWNPC_FORCE_MODEL=404
if defined GS_NEWNPC_FORCE_MODEL (
  set "GS_ARGS=%GS_ARGS% --newnpc-force-model %GS_NEWNPC_FORCE_MODEL%"
)

REM Drop model IDs only when mapping is not enough.
REM Baseline from longest-lived backup runs uses this list.
REM   set GS_DROP_NEWNPC_MODELS=    (empty to disable)
if not defined GS_DROP_NEWNPC_MODELS set "GS_DROP_NEWNPC_MODELS="
if defined GS_DROP_NEWNPC_MODELS (
  set "GS_ARGS=%GS_ARGS% --drop-newnpc-models %GS_DROP_NEWNPC_MODELS%"
)

REM Build list of S2C packet IDs to drop (comma-separated)
REM --drop-s2c only accepts ONE argument with all IDs comma-separated
set "GS_DROP_S2C_IDS="

REM Drop PKTGuildWarPhaseChange (0x0226).
REM Default OFF (forward full world-init stream).
REM   set GS_DROP_GUILDWAR=1  (drop 0x0226)
if not defined GS_DROP_GUILDWAR set "GS_DROP_GUILDWAR=0"
if /I "%GS_DROP_GUILDWAR%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x0226") else (set "GS_DROP_S2C_IDS=0x0226")
)

REM Drop PKTMileageUpdate (0x01C0) for bisecting DB-driven mileage payload issues.
REM Default OFF.
REM   set GS_DROP_MILEAGE=1  (drop 0x01C0)
if not defined GS_DROP_MILEAGE set "GS_DROP_MILEAGE=0"
if /I "%GS_DROP_MILEAGE%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x01C0") else (set "GS_DROP_S2C_IDS=0x01C0")
)

REM Drop PKTAssetConfig (0x01D4) for post-ready bisecting.
REM Default OFF.
REM   set GS_DROP_ASSETCONFIG=1  (drop 0x01D4)
if not defined GS_DROP_ASSETCONFIG set "GS_DROP_ASSETCONFIG=0"
if /I "%GS_DROP_ASSETCONFIG%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x01D4") else (set "GS_DROP_S2C_IDS=0x01D4")
)

REM Drop PKTNewGadget (0x0018) for bisecting only.
REM Current baseline rewrites and forwards this packet.
REM   set GS_DROP_NEWGADGET=0  (forward 0x0018)
if not defined GS_DROP_NEWGADGET set "GS_DROP_NEWGADGET=0"
if /I "%GS_DROP_NEWGADGET%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x0018") else (set "GS_DROP_S2C_IDS=0x0018")
)

REM Drop PKTAnimaUpdate (0x0059) - use only for bisecting.
REM Current baseline rewrites and forwards this packet.
REM   set GS_DROP_ANIMAUPDATE=0  (forward 0x0059)
if not defined GS_DROP_ANIMAUPDATE set "GS_DROP_ANIMAUPDATE=0"
if /I "%GS_DROP_ANIMAUPDATE%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x0059") else (set "GS_DROP_S2C_IDS=0x0059")
)

REM Drop PKTNewAnima (0x0015) - use only for bisecting.
REM Baseline from backup runs keeps this packet enabled.
REM   set GS_DROP_NEWANIMA=1  (drop 0x0015)
if not defined GS_DROP_NEWANIMA set "GS_DROP_NEWANIMA=0"
if /I "%GS_DROP_NEWANIMA%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x0015") else (set "GS_DROP_S2C_IDS=0x0015")
)

REM Drop PKTNewNpc (0x0014) - heavy bisect only.
REM Default OFF.
REM   set GS_DROP_NEWNPC_PACKET=1  (drop 0x0014)
if not defined GS_DROP_NEWNPC_PACKET set "GS_DROP_NEWNPC_PACKET=0"
if /I "%GS_DROP_NEWNPC_PACKET%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x0014") else (set "GS_DROP_S2C_IDS=0x0014")
)

REM Drop PKTStorageSizeChange (0x0136).
REM Default OFF (forward full world-init stream).
REM   set GS_DROP_STORAGESIZE=1  (drop 0x0136)
if not defined GS_DROP_STORAGESIZE set "GS_DROP_STORAGESIZE=0"
if /I "%GS_DROP_STORAGESIZE%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x0136") else (set "GS_DROP_S2C_IDS=0x0136")
)

REM PKTPremiumServiceUpdate (0x0228) handling.
REM Default OFF (forward full world-init stream).
REM   set GS_DROP_PREMIUM=1  (enable premium rewrite)
REM When enabled, the proxy appends an empty 4th list to JP 0x0228 and forwards it as-is.
REM This lets the KR client parse cash data AND shopping list (for premium item delivery).
REM The 0x0228 is NOT added to the drop list; the rewrite handler handles all cases.
if not defined GS_DROP_PREMIUM set "GS_DROP_PREMIUM=0"
if /I "%GS_DROP_PREMIUM%"=="1" (
  set "GS_REWRITE_PREMIUM_CASH=1"
)

REM Drop PacketID 0x001F (PKTSayNotify).
REM Default OFF (forward full world-init stream).
REM   set GS_DROP_001F=1  (drop 0x001F)
REM Optional override:
REM   set GS_KEEP_001F=1  (force keep 0x001F even if profile sets GS_DROP_001F=1)
if not defined GS_DROP_001F set "GS_DROP_001F=0"
if /I "%GS_KEEP_001F%"=="1" set "GS_DROP_001F=0"
if /I "%GS_DROP_001F%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x001F") else (set "GS_DROP_S2C_IDS=0x001F")
)

REM Drop PacketID 0x00BB.
REM Default OFF (forward full world-init stream).
REM   set GS_DROP_00BB=1  (drop 0x00BB)
if not defined GS_DROP_00BB set "GS_DROP_00BB=0"
if /I "%GS_DROP_00BB%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x00BB") else (set "GS_DROP_S2C_IDS=0x00BB")
)

REM Drop PKTNewZone (0x0051) - zone assets missing in KR client (TEST)
REM   set GS_DROP_NEWZONE=0  (disable to allow zones)
if not defined GS_DROP_NEWZONE set "GS_DROP_NEWZONE=0"
if /I "%GS_DROP_NEWZONE%"=="1" (
  if defined GS_DROP_S2C_IDS (set "GS_DROP_S2C_IDS=!GS_DROP_S2C_IDS!,0x0051") else (set "GS_DROP_S2C_IDS=0x0051")
)

REM Apply the combined drop list
if defined GS_DROP_S2C_IDS (
  set "GS_ARGS=%GS_ARGS% --drop-s2c %GS_DROP_S2C_IDS%"
)

REM Fix PKTPremiumServiceUpdate (0x0228) for KR client.
REM Appends empty 4th serializable list that KR client expects but JP server omits.
REM This lets the client receive both cash balance AND shopping list (premium item delivery).
if not defined GS_REWRITE_PREMIUM_CASH set "GS_REWRITE_PREMIUM_CASH=0"
if /I "%GS_REWRITE_PREMIUM_CASH%"=="1" (
  set "GS_ARGS=%GS_ARGS% --rewrite-premium-cash"
)

REM Insert BillingItem rows on successful premium buy so items are delivered.
REM Requires sqlcmd on PATH. Account/CN captured from PKTIdentity at login.
REM Auto-enables when premium cash rewrite is on; override with GS_BILLING_INSERT=0.
if not defined GS_BILLING_INSERT (
  if /I "%GS_REWRITE_PREMIUM_CASH%"=="1" (
    set "GS_BILLING_INSERT=1"
  ) else (
    set "GS_BILLING_INSERT=0"
  )
)
if /I "%GS_BILLING_INSERT%"=="1" (
  set "GS_ARGS=%GS_ARGS% --billing-insert"
)

REM C->S PacketID 0x02ED with empty payload can trigger immediate server reset on movement-heavy paths.
REM Disconnect-first baseline does NOT auto-drop 0x02ED.
REM Use explicit override only when bisecting:
REM   set GS_DROP_C2S_IDS=0x02ED

REM Optional C->S drop list (comma-separated packet IDs, e.g. 0x02ED).
REM   set GS_DROP_C2S_IDS=0x02ED
if defined GS_DROP_C2S_IDS (
  set "GS_ARGS=%GS_ARGS% --drop-c2s %GS_DROP_C2S_IDS%"
)

REM F11 anima side-view crash workaround (applied after profile presets).
REM after C->S 0x00DB (PKTAnimaModeRequest), drop one immediate S->C 0x0012 (PKTNewPC).
if not defined GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST set "GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST=0"
if /I "%GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST%"=="1" (
  if not defined GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST_WINDOW_S set "GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST_WINDOW_S=1.5"
  set "GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST_WINDOW_S=%GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST_WINDOW_S: =%"
  if "%GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST_WINDOW_S%"=="" set "GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST_WINDOW_S=1.5"
  set "GS_ARGS=%GS_ARGS% --drop-newpc-after-anima-mode-request --drop-newpc-after-anima-mode-request-window-s %GS_DROP_NEWPC_AFTER_ANIMA_MODE_REQUEST_WINDOW_S%"
)

REM InitGame compatibility controls (for bisecting disconnects)
REM   set GS_INITGAME_MODE=none   (no InitGame transforms)
REM   set GS_INITGAME_MODE=pad    (pad only)
REM   set GS_INITGAME_MODE=v3     (v3+strings+pad)
REM   set GS_INITGAME_MODE=v3_nostr (v3+pad)
REM   set GS_INITGAME_MODE=v4     (v3+strings+v4+pad)  [experimental]
if not defined GS_INITGAME_MODE set "GS_INITGAME_MODE=v4"
set "GS_INITGAME_MODE=%GS_INITGAME_MODE: =%"
if "%GS_INITGAME_MODE%"=="" set "GS_INITGAME_MODE=v4"
if /I not "%GS_INITGAME_MODE%"=="none" if /I not "%GS_INITGAME_MODE%"=="pad" if /I not "%GS_INITGAME_MODE%"=="v3" if /I not "%GS_INITGAME_MODE%"=="v3_nostr" if /I not "%GS_INITGAME_MODE%"=="v4" (
  echo [proxies] Unknown GS_INITGAME_MODE=%GS_INITGAME_MODE% (expected none/pad/v3/v3_nostr/v4)
  echo [proxies] Defaulting to v4.
  set "GS_INITGAME_MODE=v4"
)
set "GS_INITGAME_FLAGS="
if /I "%GS_INITGAME_MODE%"=="pad" set "GS_INITGAME_FLAGS=--pad-initgame"
if /I "%GS_INITGAME_MODE%"=="v3" set "GS_INITGAME_FLAGS=--fix-initgame-v3 --fix-initgame-strings --pad-initgame"
if /I "%GS_INITGAME_MODE%"=="v3_nostr" set "GS_INITGAME_FLAGS=--fix-initgame-v3 --pad-initgame"
if /I "%GS_INITGAME_MODE%"=="v4" set "GS_INITGAME_FLAGS=--fix-initgame-v3 --fix-initgame-strings --fix-initgame-v4 --pad-initgame"

REM Normalize InitGame-related flags to avoid stale/duplicated args from previous sessions.
set "GS_ARGS= %GS_ARGS% "
for %%F in (--pad-initgame --fix-initgame-v3 --fix-initgame-strings --fix-initgame-v4 --fix-initgame-tail-stub --fix-initgame-bind --fix-initgame-itemcase --fix-initgame-contract --initgame-v3-no-item-wordstr --initgame-v3-no-item-u8 --initgame-v3-no-list7 --initgame-v3-expand-scalars) do (
  set "GS_ARGS=!GS_ARGS: %%F = !"
)
for /f "tokens=* delims= " %%A in ("!GS_ARGS!") do set "GS_ARGS=%%A"

if defined GS_INITGAME_FLAGS (
  set "GS_ARGS=%GS_ARGS% %GS_INITGAME_FLAGS%"
)

REM InitGame V3 tuning knobs (optional):
REM   set GS_INITGAME_V3_NO_WORDSTR=1
REM   set GS_INITGAME_V3_NO_ITEMU8=1
REM   set GS_INITGAME_V3_NO_LIST7=1
REM   set GS_INITGAME_V3_EXPAND_SCALARS=0  (disable; default on for legacy 5208 profile)
if not defined GS_INITGAME_V3_EXPAND_SCALARS set "GS_INITGAME_V3_EXPAND_SCALARS=1"
if defined GS_INITGAME_V3_NO_WORDSTR (
  set "GS_ARGS=%GS_ARGS% --initgame-v3-no-item-wordstr"
)
if defined GS_INITGAME_V3_NO_ITEMU8 (
  set "GS_ARGS=%GS_ARGS% --initgame-v3-no-item-u8"
)
if defined GS_INITGAME_V3_NO_LIST7 (
  set "GS_ARGS=%GS_ARGS% --initgame-v3-no-list7"
)
if /I "%GS_INITGAME_V3_EXPAND_SCALARS%"=="1" (
  set "GS_ARGS=%GS_ARGS% --initgame-v3-expand-scalars"
)

REM InitGame V4 legacy word-map handling:
REM   strip    = force empty map (most stable; legacy 5208 profile)
REM   preserve = keep/convert entries (for preview experiments)
if not defined GS_INITGAME_V4_WORD_MODE set "GS_INITGAME_V4_WORD_MODE=strip"
if /I not "%GS_INITGAME_V4_WORD_MODE%"=="strip" if /I not "%GS_INITGAME_V4_WORD_MODE%"=="preserve" set "GS_INITGAME_V4_WORD_MODE=strip"
set "GS_ARGS=%GS_ARGS% --initgame-v4-word-mode %GS_INITGAME_V4_WORD_MODE%"

REM Last-resort tail stub (replaces incompatible post-ws2 tail):
REM STATUS: Tail stub works best - gets into game world (then disconnects, different issue)
REM Individual fixes cause crashes BEFORE entering world (worse than stub)
REM Current strategy: Use stub to enter world, then investigate post-entry disconnect
REM   set GS_TAIL_STUB=0  (individual fixes - causes pre-world crash)
REM   set GS_TAIL_STUB=1  (tail stub - enters world but disconnects after)
if not defined GS_TAIL_STUB set "GS_TAIL_STUB=1"
if /I not "%GS_TAIL_STUB%"=="1" set "GS_TAIL_STUB=0"

REM Additional tail fixes (experimental) - only used when GS_TAIL_STUB=0:
REM NOTE: FIX-BIND removes all bind entries (188->0) which crashes client during NewNpc processing
REM   set GS_TAIL_FIXES=1  (enable all fixes - includes problematic FIX-BIND)
REM   set GS_TAIL_FIXES=0  (disable all fixes)
if not defined GS_TAIL_FIXES set "GS_TAIL_FIXES=1"
if /I not "%GS_TAIL_FIXES%"=="1" set "GS_TAIL_FIXES=0"
if /I "%GS_TAIL_STUB%"=="1" (
  set "GS_ARGS=%GS_ARGS% --fix-initgame-tail-stub"
) else (
  if /I "%GS_TAIL_FIXES%"=="1" set "GS_ARGS=%GS_ARGS% --fix-initgame-bind --fix-initgame-itemcase --fix-initgame-contract"
)

REM Output directory
for /f %%i in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set "RUN_ID=%%i"
set "RUN_DIR=%CD%\tools\proxy_runs\%RUN_ID%"

mkdir "%RUN_DIR%\login" >nul 2>nul
mkdir "%RUN_DIR%\entry" >nul 2>nul
mkdir "%RUN_DIR%\gs" >nul 2>nul

echo [proxies] V4 MODE - V3 + cNamedItemDataListMap count conversion
echo [proxies] Expected delta: +14 + N + 3*ItemCount (V3:+(8+3*ItemCount), STR:+2, V4:+N, PAD:+4)
echo [proxies] RUN_DIR=%RUN_DIR%
echo [proxies] LOGIN_LISTEN=%LOGIN_LISTEN% LOGIN_TARGET=%LOGIN_TARGET%
echo [proxies] ENTRY_LISTEN=%ENTRY_PROXY_LISTEN% ENTRY_TARGET=%ENTRY_TARGET%
echo [proxies] GS_LISTEN=%GS_PROXY_LISTEN% GS_TARGET=%GS_TARGET%
echo [proxies] GS_POSTREADY_PROFILE=%GS_POSTREADY_PROFILE%
echo [proxies] GS_POSTREADY_PROFILE_DESC=%GS_POSTREADY_PROFILE_DESC%
echo [proxies] ENTRY_ARGS=%ENTRY_ARGS%
echo [proxies] GS_ARGS=%GS_ARGS%
echo.

REM Build login args
set "LOGIN_ARGS=--transform --rewrite-ip %ENTRY_PROXY_LISTEN%"

REM Start proxies
start "Prius Login Proxy (6005->6010)" cmd /k ^
  python -u tools\prius_login_proxy.py --listen %LOGIN_LISTEN% --target %LOGIN_TARGET% --out "%RUN_DIR%\login" %LOGIN_ARGS% %PROXY_CONNECT_ARGS%

start "Prius Entry Proxy (60130->6013)" cmd /k ^
  python -u tools\prius_entry_proxy.py --listen %ENTRY_PROXY_LISTEN% --target %ENTRY_TARGET% --out "%RUN_DIR%\entry" %ENTRY_ARGS% %PROXY_CONNECT_ARGS%

start "Prius GameServer Proxy (60180->6018)" cmd /k ^
  python -u tools\prius_game_proxy.py --listen %GS_PROXY_LISTEN% --target %GS_TARGET% --out "%RUN_DIR%\gs" --rewrite-ip %ENTRY_PROXY_LISTEN% %GS_ARGS% %PROXY_CONNECT_ARGS%

echo.
echo [proxies] Started V4 MODE. Now run: Prius.exe -theme Release
echo [proxies] Logs: %RUN_DIR%
echo.
pause
