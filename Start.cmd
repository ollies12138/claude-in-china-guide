@echo off
setlocal
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -File "%~dp0windows\Setup.ps1" -Mode Wizard
if errorlevel 1 echo Stopped. See docs/windows.md and docs/faq.md.
pause
endlocal
