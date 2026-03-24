@echo off
setlocal EnableExtensions

cd /d "%~dp0"

echo [CampfireFix] Runtime patcher for GameServerRelease64 campfire crash
echo [CampfireFix] This does NOT modify any executable on disk.
echo.

python -u tools\patch_gameserver_campfire_poller.py --watch --watch-timeout-s 0 --interval 0.5

echo.
echo [CampfireFix] Exited.
pause
