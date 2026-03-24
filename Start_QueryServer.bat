@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM QueryServer Launcher with Premium Cash Fix
REM Starts QueryServerRelease.exe and applies memory patches for:
REM   1. LoadPremiumCash: returns Cash value instead of hardcoded 0
REM   2. PremiumShopBuyQuery: allows purchases without external billing
REM
REM The original exe file is NEVER modified on disk.

cd /d "%~dp0"

REM Prevent stale/unpatched instances from owning port 6015.
for /f "tokens=2 delims=," %%P in ('tasklist /FI "IMAGENAME eq QueryServerRelease.exe" /FO CSV /NH') do (
  if not "%%~P"=="" (
    set "PID=%%~P"
    set "PID=!PID:"=!"
    echo [QueryServer] Stopping existing QueryServerRelease.exe PID !PID!
    taskkill /F /PID !PID! >nul 2>nul
  )
)
timeout /t 1 >nul

REM Config
if not defined QS_EXE set "QS_EXE=C:\PriusServer\Server_Bin\QueryServerRelease.exe"
if not defined QS_CASH set "QS_CASH=999999"

echo [QueryServer] Launching with premium cash fix (Cash=%QS_CASH%)
echo.

python -u tools\launch_queryserver.py --exe "%QS_EXE%" --cash %QS_CASH%

echo.
echo [QueryServer] Exited.
pause
