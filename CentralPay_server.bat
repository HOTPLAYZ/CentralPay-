@echo off
setlocal EnableExtensions
cd /d "%~dp0"

echo ==================================================
echo                 CENTRALPAY SERVER
echo ==================================================
echo.

where py >nul 2>nul
if errorlevel 1 (
  echo Python launcher was not found. Install Python 3.11 or newer first.
  pause
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo Creating local Python environment...
  py -3 -m venv .venv
  if errorlevel 1 goto error
)

echo Checking required packages...
.venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto error

set "LAN_IP="
for /f "delims=" %%I in ('".venv\Scripts\python.exe" -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(('192.0.2.1',1)); print(s.getsockname()[0]); s.close()" 2^>nul') do set "LAN_IP=%%I"

echo.
echo ==================================================
echo CentralPay is starting on port 8000.
echo Keep this window OPEN while using CentralPay.
echo ==================================================
echo.
echo On this laptop:
echo   http://127.0.0.1:8000
if defined LAN_IP (
  echo.
  echo On your phone connected to the SAME Wi-Fi / hotspot:
  echo   http://%LAN_IP%:8000
) else (
  echo.
  echo Could not detect the laptop's Wi-Fi IP automatically.
  echo Run IPCONFIG in another Command Prompt and find the active
  echo Wi-Fi adapter's IPv4 Address, then open:
  echo   http://YOUR-LAPTOP-IP:8000
)
echo.
echo Note: Allow Python through Windows Firewall on Private networks
echo if Windows asks. Do not expose this development server to the
echo public internet.
echo.
.venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000
exit /b 0

:error
echo.
echo Startup failed. Check the error shown above.
pause
exit /b 1
