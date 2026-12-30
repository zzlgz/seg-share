@echo off
rem SegShare build entry. Usage: build-windows.cmd [version^|bump^|test^|portable^|package]
rem The logic lives in build-windows.ps1; this wrapper only makes double-click and cmd.exe work.
setlocal
pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-windows.ps1" %*
exit /b %ERRORLEVEL%
