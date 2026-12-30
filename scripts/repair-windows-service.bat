@echo off
setlocal
rem Keep the invoking user's SID when UAC uses another administrator account.
set "ZNET_PACKAGE=%~dp0."
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command ^
  "$ErrorActionPreference='Stop'; $q=[char]34; $dir=$env:ZNET_PACKAGE;" ^
  "$installer=Join-Path $dir 'install-windows-service.ps1'; $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;" ^
  "$params=@('-NoProfile','-ExecutionPolicy','Bypass','-File',($q+$installer+$q),'-DistDir',($q+$dir+$q),'-ControlUserSid',$sid);" ^
  "$proc=Start-Process (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -Wait -PassThru -ArgumentList $params; exit $proc.ExitCode"
set "result=%errorlevel%"
if not "%result%"=="0" echo Service repair failed. Check the service and network recovery state.
pause
exit /b %result%
