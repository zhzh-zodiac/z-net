#Requires -Version 5.1
<#
.SYNOPSIS
  Build a portable z-net bundle for Windows x64.

.DESCRIPTION
  Builds znetd.exe, znet-cli.exe, znet-maintainer.exe and z-net.exe in release mode and
  stages the Flutter Release directory plus the service tools and wintun.dll into
  a single folder that can be zipped and shipped.

.PARAMETER WintunDll
  Path to wintun.dll. When omitted, wintun.dll is looked up next to the repo
  root, in the Flutter Windows runner folder, and in the output directory.

.PARAMETER OutDir
  Output directory, relative to the repo root unless absolute.
  Defaults to dist\z-net-windows-x64.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\package-windows.ps1 -WintunDll C:\deps\wintun.dll
#>
[CmdletBinding()]
param(
  [string]$WintunDll = '',
  [string]$OutDir = 'dist\z-net-windows-x64',
  [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$FlutterRelease = Join-Path $RepoRoot 'apps\flutter\build\windows\x64\runner\Release'

if ($WintunDll) {
  if (-not (Test-Path -LiteralPath $WintunDll -PathType Leaf)) {
    throw "wintun.dll not found: $WintunDll"
  }
  $WintunDll = (Resolve-Path -LiteralPath $WintunDll).Path
}

function Stop-ZNetAndWait($service) {
  $oldPid = (Get-CimInstance Win32_Service -Filter "Name='ZNetDaemon'" -ErrorAction Stop).ProcessId
  $oldProcess = if ($oldPid) { Get-Process -Id $oldPid -ErrorAction SilentlyContinue }
  if ($oldProcess) { $null = $oldProcess.Handle }
  $service.Refresh()
  if ($service.Status -notin @('Stopped', 'StopPending')) { Stop-Service -InputObject $service }
  $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
  if ($oldProcess -and -not $oldProcess.WaitForExit(30000)) {
    throw "ZNetDaemon PID $oldPid did not exit"
  }
}

function Start-ZNetAndWait {
  if ((Get-Service -Name ZNetDaemon).Status -ne 'Running') {
    Start-Service -Name ZNetDaemon
  }
  (Get-Service -Name ZNetDaemon).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))

  $tokenPath = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'z-net\control.token'
  $token = $null
  if (Test-Path -LiteralPath $tokenPath -PathType Leaf) {
    $token = [IO.File]::ReadAllText($tokenPath).Trim()
    if ($token -cnotmatch '^[0-9a-fA-F]{64}$') { throw 'Invalid installed control token' }
  }
  $deadline = [DateTime]::UtcNow.AddSeconds(30)
  do {
    $client = [Net.Sockets.TcpClient]::new()
    $hmac = $null
    try {
      $connection = $client.ConnectAsync('127.0.0.1', 17777)
      if (-not $connection.Wait(1000)) { throw 'IPC connection timed out' }
      $stream = $client.GetStream()
      $stream.ReadTimeout = 1000
      $stream.WriteTimeout = 1000
      $encoding = [Text.UTF8Encoding]::new($false)
      $reader = [IO.StreamReader]::new($stream, $encoding)
      $writer = [IO.StreamWriter]::new($stream, $encoding)
      $writer.NewLine = "`n"
      $request = '{"cmd":"status"}'
      if ($token) {
        $greeting = $reader.ReadLine()
        if (-not ($greeting -cmatch '^([0-9a-fA-F]{64}) ([0-9a-fA-F]{64})$')) { throw 'Invalid IPC challenge' }
        $challenge = $Matches[2]
        $hmac = [Security.Cryptography.HMACSHA256]::new($encoding.GetBytes($token))
        $expected = [BitConverter]::ToString($hmac.ComputeHash($encoding.GetBytes("challenge:${challenge}`n$challenge"))).Replace('-', '').ToLowerInvariant()
        if ($Matches[1] -cne $expected) { throw 'Invalid IPC challenge proof' }
        $proof = [BitConverter]::ToString($hmac.ComputeHash($encoding.GetBytes("request:${challenge}`n$request"))).Replace('-', '').ToLowerInvariant()
        $writer.WriteLine("$proof $request")
      } else {
        # An older installation can still be checked during rollback.
        $writer.WriteLine($request)
      }
      $writer.Flush()
      $response = $reader.ReadLine()
      if ($token) {
        if (-not $response -or $response.Length -lt 65 -or $response[64] -ne ' ') { throw 'Missing IPC response proof' }
        $proof = $response.Substring(0, 64)
        $response = $response.Substring(65)
        $expected = [BitConverter]::ToString($hmac.ComputeHash($encoding.GetBytes("response:${challenge}`n$response"))).Replace('-', '').ToLowerInvariant()
        if ($proof -cne $expected) { throw 'Invalid IPC response proof' }
      }
      if (($response | ConvertFrom-Json).ok -eq $true -and
          (Get-Service -Name ZNetDaemon).Status -eq 'Running') { return }
    } catch {
      $lastFailure = $_.Exception.Message
    } finally {
      if ($hmac) { $hmac.Dispose() }
      $client.Dispose()
    }
    Start-Sleep -Milliseconds 500
  } while ([DateTime]::UtcNow -lt $deadline)
  throw "ZNetDaemon did not answer an IPC status request: $lastFailure"
}

Push-Location $RepoRoot
try {
  if (-not $SkipBuild) {
    Write-Host '==> cargo build --release (znetd, znet-cli, znet-maintainer)'
    cargo build --release -p znet-daemon -p znet-cli -p znet-maintainer
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }

    Write-Host '==> flutter build windows --release'
    Push-Location (Join-Path $RepoRoot 'apps\flutter')
    try {
      flutter build windows --release "--dart-define=ZNET_VERSION=$env:ZNET_VERSION"
      if ($LASTEXITCODE -ne 0) { throw 'flutter build failed' }
    }
    finally { Pop-Location }
  }

  if (-not (Test-Path -LiteralPath $FlutterRelease -PathType Container)) {
    throw "Flutter release directory not found: $FlutterRelease"
  }
  $daemonExe = Join-Path $RepoRoot 'target\release\znetd.exe'
  $cliExe = Join-Path $RepoRoot 'target\release\znet-cli.exe'
  $maintainerExe = Join-Path $RepoRoot 'target\release\znet-maintainer.exe'
  foreach ($requiredFile in @($daemonExe, $cliExe, $maintainerExe, (Join-Path $FlutterRelease 'z-net.exe'))) {
    if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
      throw "Build output not found: $requiredFile"
    }
  }

  $out = if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $OutDir
  } else {
    Join-Path $RepoRoot $OutDir
  }

  $out = [System.IO.Path]::GetFullPath($out)
  if ($out -eq [System.IO.Path]::GetPathRoot($out)) {
    throw "OutDir must be a bundle directory: $out"
  }
  $out = $out.TrimEnd([char[]]@('\', '/'))
  $svc = Get-Service -Name ZNetDaemon -ErrorAction SilentlyContinue
  $serviceWasRunning = $svc -and $svc.Status -ne 'Stopped'
  if ($serviceWasRunning) {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
      Write-Host '==> ZNetDaemon is running; requesting Administrator privileges (UAC) to replace output files...'
      $elevArgs = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', "`"$PSCommandPath`"",
        '-SkipBuild',
        '-OutDir', "`"$out`""
      )
      if ($WintunDll) {
        $elevArgs += @('-WintunDll', "`"$WintunDll`"")
      }
      $proc = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -ArgumentList $elevArgs
      if ($proc.ExitCode -ne 0) {
        throw "Elevated packaging stage failed with exit code $($proc.ExitCode)."
      }
      Write-Host ''
      Write-Host "Output: $out"
      return
    }
  }

  $staging = "$out.staging"
  $backup = "$out.bak"
  if ((Test-Path -LiteralPath $staging) -or (Test-Path -LiteralPath $backup)) {
    throw "Packaging staging or backup already exists: $staging or $backup"
  }

  if (-not $WintunDll) {
    $candidates = @(
      (Join-Path $RepoRoot 'wintun.dll'),
      (Join-Path $RepoRoot 'apps\flutter\windows\runner\wintun.dll'),
      (Join-Path $out 'wintun.dll')
    )
    $WintunDll = $candidates | Where-Object {
      Test-Path -LiteralPath $_ -PathType Leaf
    } | Select-Object -First 1
  }
  if (-not $WintunDll) {
    throw 'wintun.dll not found. Pass -WintunDll <path>.'
  }

  New-Item -ItemType Directory -Path $staging | Out-Null
  try {
    Get-ChildItem -LiteralPath $FlutterRelease -Force |
      Copy-Item -Destination $staging -Recurse -Force
    Copy-Item -LiteralPath $daemonExe, $cliExe, $maintainerExe -Destination $staging -Force
    foreach ($scriptName in @('reset-network-windows.ps1', 'reset-network-windows.bat',
        'install-windows-service.ps1', 'uninstall-windows-service.ps1', 'repair-windows-service.bat')) {
      Copy-Item -LiteralPath (Join-Path $PSScriptRoot $scriptName) -Destination $staging -Force
    }
    foreach ($etBin in @('easytier-core.exe', 'easytier-cli.exe', 'Packet.dll')) {
      $etCandidates = @(
        (Join-Path $RepoRoot (Join-Path 'easytier' $etBin)),
        (Join-Path $RepoRoot $etBin)
      )
      $foundEt = $etCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
      if ($etBin -ne 'easytier-core.exe' -and !$foundEt) { throw "Missing $etBin" }
      if ($etBin -eq 'easytier-core.exe') {
        if (-not $foundEt) { throw 'Missing EasyTier core. Run scripts/build-easytier.sh in Git Bash.' }
        & $foundEt --znet-underlay-index 1 --znet-owner-stdin --version
        if ($LASTEXITCODE -ne 0) { throw 'EasyTier core lacks z-net underlay support.' }
      }
      if ($foundEt) {
        Copy-Item -LiteralPath $foundEt -Destination (Join-Path $staging $etBin) -Force
        Write-Host "==> $etBin <- $foundEt"
      }
    }

    Copy-Item -LiteralPath (Join-Path $RepoRoot 'patches/easytier') -Destination (Join-Path $staging 'easytier-source') -Recurse
    Copy-Item -LiteralPath $WintunDll -Destination (Join-Path $staging 'wintun.dll') -Force
    Write-Host "==> wintun.dll <- $WintunDll"
    foreach ($file in @('znetd.exe', 'znet-cli.exe', 'znet-maintainer.exe', 'z-net.exe', 'wintun.dll')) {
      if (-not (Test-Path -LiteralPath (Join-Path $staging $file) -PathType Leaf)) {
        throw "Staged build output not found: $file"
      }
    }

    $backedUp = $false
    $published = $false
    try {
      if ($serviceWasRunning) {
        Write-Host '==> stopping ZNetDaemon service'
        Stop-ZNetAndWait $svc
      }

      $runningUi = Get-Process -Name z-net -ErrorAction SilentlyContinue
      if ($runningUi) {
        Write-Host '==> stopping running z-net.exe'
        $runningUi | Stop-Process -Force
        Start-Sleep -Milliseconds 500
      }

      if (Test-Path -LiteralPath $out) {
        [System.IO.Directory]::Move($out, $backup)
        $backedUp = $true
      }
      [System.IO.Directory]::Move($staging, $out)
      $published = $true
      if ($serviceWasRunning) {
        Write-Host '==> starting ZNetDaemon and checking IPC readiness'
        Start-ZNetAndWait
      }
    }
    catch {
      $updateError = $_
      try {
        if ($published) {
          if ($serviceWasRunning -and (Get-Service -Name ZNetDaemon).Status -ne 'Stopped') {
            Stop-ZNetAndWait (Get-Service -Name ZNetDaemon)
          }
          [System.IO.Directory]::Move($out, $staging)
        }
        if ($backedUp) {
          [System.IO.Directory]::Move($backup, $out)
        }
        if ($serviceWasRunning) {
          Write-Host '==> restarting ZNetDaemon after rollback'
          Start-ZNetAndWait
        }
      }
      catch {
        throw "Packaging failed: $updateError. Rollback failed: $_. Check $out and $backup."
      }
      throw $updateError
    }
    if ($backedUp) {
      Remove-Item -LiteralPath $backup -Recurse -Force
    }
  }
  finally {
    if (Test-Path -LiteralPath $staging) {
      Remove-Item -LiteralPath $staging -Recurse -Force
    }
  }

  Write-Host ''
  Write-Host "Output: $out"
}
finally {
  Pop-Location
}
