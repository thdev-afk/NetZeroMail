@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0publish_to_github.ps1"
echo.
if errorlevel 1 (
  echo Repository setup did not finish. Read the message above.
) else (
  echo Repository publishing command completed. Check the GitHub Actions page printed above.
)
pause
