@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "mode=%~1"
if not defined mode set "mode=Check"
set "compiler=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%compiler%" goto unavailable
if not exist "%~dp0CoworkIdle.cs" goto unavailable
if not defined TEMP goto unavailable
set "work=%TEMP%\CoworkIdle-%RANDOM%-%RANDOM%-%RANDOM%"
md "%work%" 2>nul
if errorlevel 1 goto unavailable
set "result=1"
set "flags=/nologo /optimize+ /codepage:65001 /r:System.Management.dll /r:System.ServiceProcess.dll"
"%compiler%" %flags% /target:exe /out:"%work%\CoworkIdleTool.exe" "%~dp0CoworkIdle.cs"
if errorlevel 1 goto cleanup
if /i "%mode%"=="Install" goto worker
if /i "%mode%"=="InstallCurrent" goto worker
goto run
:worker
"%compiler%" %flags% /target:winexe /define:WORKER /out:"%work%\Worker.exe" "%~dp0CoworkIdle.cs"
if errorlevel 1 goto cleanup
:run
"%work%\CoworkIdleTool.exe" "%mode%"
set "result=%errorlevel%"
:cleanup
if exist "%work%\Worker.exe" del /q "%work%\Worker.exe"
if exist "%work%\CoworkIdleTool.exe" del /q "%work%\CoworkIdleTool.exe"
rd "%work%" 2>nul
goto finish
:unavailable
echo Missing Windows compiler, TEMP, or CoworkIdle.cs. Extract the full package.
set "result=1"
:finish
if "%~1"=="" pause
exit /b %result%
