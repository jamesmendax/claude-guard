@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "TEMP=D:\GuardLab\Projects\temp"
set "TMP=%TEMP%"
set "TMPDIR=%TEMP%"
set "DOTNET_CLI_HOME=%TEMP%"
set "PSModuleAnalysisCachePath=NUL"
set "GUARD_HOME=D:\Program Files\Claude Guard Native\2.1.2.18"
set "GUARD_CONSOLE=%GUARD_HOME%\ClaudeGuardNativeConsole.exe"
if not exist "%TEMP%\" exit /b 1
if not exist "%GUARD_CONSOLE%" goto unavailable
cd /d "%GUARD_HOME%" || exit /b 1
title Claude Guard - Manual Desktop Update
"%GUARD_CONSOLE%" --update-state | "%SystemRoot%\System32\findstr.exe" /L /C:"DesktopPolicy=managed-off" >nul
if not errorlevel 1 goto managed
echo Save your work and finish all Claude sessions first.
echo This starts one protected Desktop session for maintenance only.
echo Accept the update policy prompt. In Claude, choose Help and Check for Updates.
echo Exit Desktop when done. Keep this console open for protection to resume.
echo A newly installed version can trigger a protective stop during this maintenance session.
echo No automatic restart of your conversations will occur.
choice /C YN /N /M "Begin manual maintenance now? [Y/N] "
if errorlevel 2 exit /b 0
if not errorlevel 1 exit /b 1
"%GUARD_CONSOLE%" --manual-desktop-update
set "RESULT=%ERRORLEVEL%"
"%GUARD_CONSOLE%" --update-state
if errorlevel 1 goto recover
echo Desktop version protection is on. Check the Guard overview before returning to work.
pause
exit /b %RESULT%
:managed
echo Local Claude self-updates are restricted by a persistent per-user policy.
echo Guard will not turn this policy off for a maintenance session.
echo For an intentional Desktop upgrade, save work and close all Claude sessions.
echo Use a verified vendor installer or an individual Store update if one is offered.
echo Such an installation may change system-drive files. This helper does not run it.
echo Allow Guard to verify the new inventory and firewall rules before resuming work.
echo The embedded Code folders remain protected. Do not remove their permissions by hand.
echo This check has not opened Claude or changed any policy.
pause
exit /b 0
:recover
echo Protection is not confirmed. Close Claude and run Protect-Updates.cmd.
pause
exit /b 1
:unavailable
echo The protected D drive installation is missing. Use Install-Guard.cmd first.
pause
exit /b 1
