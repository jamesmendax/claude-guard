@echo off
setlocal EnableExtensions DisableDelayedExpansion
title Claude Guard 2.1.2.18 - D Drive Installer
set "GUARD_RELEASE=D:\GuardLab\Projects\Workspace\Guard-2.1.2.18"
set "TEMP=D:\GuardLab\Projects\temp"
set "TMP=%TEMP%"
set "TMPDIR=%TEMP%"
set "DOTNET_CLI_HOME=%TEMP%"
set "PSModuleAnalysisCachePath=NUL"
set "POWERSHELL_TELEMETRY_OPTOUT=1"
set "GUARD_HOST=%GUARD_RELEASE%\Deployment\InstallHost.exe"
set "GUARD_EXPECTED_HOST=63AF7FB9D99DE9F4D12CBBB19146F4BADBBF28FB1CA8C4BE08099153F948DD48"
set "GUARD_CERTUTIL=%SystemRoot%\System32\certutil.exe"
if /i not "%~dp0"=="%GUARD_RELEASE%\" goto location
if not exist "%TEMP%\" goto location
if not exist "%GUARD_HOST%" goto location
if not exist "%GUARD_CERTUTIL%" goto location
cd /d "%GUARD_RELEASE%" || goto location
set "GUARD_HOST_DIGEST="
for /f "skip=1 delims=" %%H in ('%GUARD_CERTUTIL% -hashfile "%GUARD_HOST%" SHA256') do if not defined GUARD_HOST_DIGEST set "GUARD_HOST_DIGEST=%%H"
if /i not "%GUARD_HOST_DIGEST: =%"=="%GUARD_EXPECTED_HOST%" goto rejected
echo Claude Guard 2.1.2.18
echo Installs the pinned pair in D:\Program Files\Claude Guard Native\2.1.2.18.
echo The existing Guard installation stays in place.
echo Checks the existing permanent Desktop policy and worker protections without changing them.
echo.
"%GUARD_HOST%" --launch "%GUARD_EXPECTED_HOST%"
exit /b %ERRORLEVEL%
:location
echo Keep this installer with its original release files at D:\GuardLab\Projects\Workspace\Guard-2.1.2.18.
exit /b 1
:rejected
echo The installer host does not match the release checksum.
exit /b 1
