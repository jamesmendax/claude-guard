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
title Claude Guard - Restore Manual Updates
echo Close Claude before continuing. No client will be started or closed.
"%GUARD_CONSOLE%" --protect-updates
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" echo Protection could not be confirmed. Resolve the reported problem before use.
pause
exit /b %RESULT%
:unavailable
echo The protected D drive installation is missing. Use Install-Guard.cmd first.
pause
exit /b 1
