@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "mode=%~1"
if not defined mode set "mode=Wizard"
set "compiler=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%compiler%" goto unavailable
if not exist "%~dp0windows\Assistant.cs" goto missing
if not exist "%~dp0windows\HomeCheck.cs" goto missing
if not exist "%~dp0windows\profile.js" goto missing
if not defined TEMP goto unavailable
set "build=%TEMP%\HomeRoute-%RANDOM%-%RANDOM%-%RANDOM%"
md "%build%" 2>nul
if errorlevel 1 goto unavailable
"%compiler%" /nologo /target:exe /codepage:65001 /optimize+ /r:System.Management.dll /r:System.Web.Extensions.dll /out:"%build%\Assistant.exe" "%~dp0windows\Assistant.cs"
if errorlevel 1 goto compileFailed
"%build%\Assistant.exe" "%mode%" "%~dp0windows"
set "result=%errorlevel%"
goto cleanup
:compileFailed
set "result=1"
:cleanup
if exist "%build%\Assistant.exe" del /q "%build%\Assistant.exe"
rd "%build%" 2>nul
goto finish
:missing
echo Extract the entire ZIP before opening Start.cmd. See docs/windows.md.
set "result=1"
goto finish
:unavailable
echo Windows compiler or temporary directory unavailable. See docs/faq.md.
set "result=1"
:finish
if not "%result%"=="0" echo Stopped. See docs/faq.md.
if "%~1"=="" pause
exit /b %result%
