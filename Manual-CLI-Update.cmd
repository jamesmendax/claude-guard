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
title Claude Guard - Manual CLI Update
echo Save your work and finish all Claude sessions first.
echo This runs an explicit CLI update through the installed D drive Guard.
echo The update can change the program inventory. Check Guard again before resuming work.
choice /C YN /N /M "Run the guarded CLI update? [Y/N] "
if errorlevel 2 exit /b 0
if not errorlevel 1 exit /b 1
"%GUARD_CONSOLE%" --cli -- update
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" echo The guarded update did not confirm success. Check Guard before using the CLI.
pause
exit /b %RESULT%
:unavailable
echo The protected D drive installation is missing. Use Install-Guard.cmd first.
pause
exit /b 1
