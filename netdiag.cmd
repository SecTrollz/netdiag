@echo off
rem netdiag.cmd - minimal Command Prompt check for Windows 10/11.
rem Uses nslookup and curl.exe only. No PAC and no SNI matrix: use netdiag.ps1 or netdiag.py for those.
rem Usage:  netdiag.cmd https://host/path [ipv4 ...]
rem   1. URL only: DNS answers from three resolvers and the system resolver.
rem   2. URL plus IPv4 addresses from step 1: pinned curl check of each address.
rem Port 443 is assumed.
setlocal
if "%~1"=="" (
  echo Usage: netdiag.cmd https://host/path [ipv4 ...]
  exit /b 1
)
set "URL=%~1"
for /f "tokens=3 delims=/" %%h in ("%URL%") do set "HOST=%%h"
if not defined HOST (
  echo Destination must start with https://
  exit /b 1
)

echo == DNS ==
for %%s in (8.8.8.8 9.9.9.9 1.0.0.2) do (
  echo --- resolver %%s ---
  nslookup %HOST% %%s 2>nul
)
echo --- system resolver ---
nslookup %HOST% 2>nul

if "%~2"=="" (
  echo.
  echo No IPs given. Read the Address lines above. The first Address in each block is the resolver itself.
  echo Then run: netdiag.cmd %URL% followed by the IPv4 addresses you want checked.
  exit /b 0
)

echo.
echo == TCP / TLS / HTTP per IP (curl.exe, pinned) ==
shift
:loop
if "%~1"=="" goto done
echo --- %~1 ---
curl.exe --noproxy "*" -sS -o NUL --max-time 15 --resolve %HOST%:443:%~1 -w "http=%%{http_code} connect=%%{time_connect} tls=%%{time_appconnect} verify=%%{ssl_verify_result}\n" %URL%
echo.
shift
goto loop
:done
echo verify=0 means the certificate checked out. http=000 with an error line is the failure to read.
exit /b 0
