@echo off
rem CoconutTAK for Windows. Runs coconuttak.py with Hak5's wifi_coconut.exe (put it in this folder).
rem The Coconut needs the WinUSB driver once (Zadig), see the README. No administrator rights needed.
rem   CoconutTAK.cmd           run CoconutTAK (web console on port 8484)
rem   CoconutTAK.cmd --list    find wifi_coconut.exe and list the Coconuts plugged in
setlocal
title CoconutTAK
cd /d "%~dp0"
set "PY="
py -3 --version >nul 2>&1 && set "PY=py -3"
if not defined PY python --version >nul 2>&1 && set "PY=python"
if not defined PY (
  echo Python 3 is not installed. In PowerShell run:  winget install Python.Python.3.12
  echo Then close this window and start CoconutTAK.cmd again.
  pause
  exit /b 1
)
%PY% -u coconuttak.py %*
echo.
echo CoconutTAK stopped.
pause
