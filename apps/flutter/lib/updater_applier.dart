import 'dart:async';
import 'dart:io';
import 'desktop_upgrade.dart';
import 'package:crypto/crypto.dart';

/// Applies only a package already verified by the shared updater.
class UpdaterApplier {
  static const installerArguments = [
    '/VERYSILENT',
    '/SUPPRESSMSGBOXES',
    '/NORESTART',
    '/CLOSEAPPLICATIONS',
    '/NORESTARTAPPLICATIONS',
  ];
  static String shellQuote(String value) =>
      "'${value.replaceAll("'", "'\\''")}'";
  static String psQuote(String value) => "'${value.replaceAll("'", "''")}'";

  static bool safeArchivePath(String path) {
    final normalized = path.replaceAll('\\', '/');
    return normalized.isNotEmpty &&
        !normalized.startsWith('/') &&
        !RegExp(r'^[a-zA-Z]:').hasMatch(normalized) &&
        !normalized.split('/').contains('..') &&
        !normalized.contains('\n') &&
        !normalized.contains('\r') &&
        !normalized.contains('\x00');
  }

  static String _normalizeEntry(String path) =>
      path.startsWith('./') ? path.substring(2) : path;

  static void validateMacEntries(List<String> entries) {
    final normalized = entries.map(_normalizeEntry).toList();
    if (normalized.isEmpty ||
        normalized.any(
          (p) =>
              !safeArchivePath(p) ||
              (p != 'z-net.app' && !p.startsWith('z-net.app/')),
        )) {
      throw const FormatException('安装包包含不安全的路径');
    }
    if (!normalized.contains('z-net.app/Contents/MacOS/znetd')) {
      throw const FormatException('安装包缺少 znetd');
    }
  }

  /// Validates that a relative symlink inside `z-net.app/` resolves strictly inside `z-net.app/`.
  static bool isSafeMacSymlink(String entryPath, String linkTarget) {
    final entry = _normalizeEntry(entryPath);
    if (linkTarget.isEmpty ||
        linkTarget.startsWith('/') ||
        linkTarget.contains('\\') ||
        linkTarget.contains('\n') ||
        linkTarget.contains('\r') ||
        linkTarget.contains('\x00') ||
        RegExp(r'^[a-zA-Z]:').hasMatch(linkTarget)) {
      return false;
    }
    final parts = entry.split('/')..removeLast();
    for (final segment in linkTarget.split('/')) {
      if (segment.isEmpty || segment == '.') continue;
      if (segment == '..') {
        if (parts.length <= 1) return false;
        parts.removeLast();
      } else {
        parts.add(segment);
      }
    }
    return parts.isNotEmpty && parts.first == 'z-net.app';
  }

  // Windows PowerShell 5.1 can exit before reading -File in Dart's detached
  // modes. Start normally so we can observe its exit before authorizing setup.
  static Future<void> launchWindows(DesktopUpgrade upgrade, File script) async {
    final child =
        await Process.start(upgrade.launcher.systemCommand('powershell.exe'), [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-File',
          script.absolute.path.replaceAll('/', '\\'),
        ]);
    // Drain without exposing paths or package details in logs.
    Future<void> drain(Stream<List<int>> stream) async {
      try {
        await stream.drain<void>();
      } on IOException {
        // The executor can close its handles when it exits.
      }
    }

    unawaited(drain(child.stdout));
    unawaited(drain(child.stderr));
    unawaited(child.exitCode.then((_) => upgrade.executorClosed()));
    try {
      await child.stdin.close();
    } on IOException {
      // The exit handler above also covers an early pipe close.
    }
  }

  static String windowsScript({
    required String archive,
    required String directory,
    required int processId,
    required String prefix,
    required String operation,
    required String targetVersion,
    required String previousVersion,
    required String sha256,
    required bool installed,
    required bool owned,
    bool managed = false,
  }) {
    return '''
\$ErrorActionPreference = 'Stop'
\$archive = ${psQuote(archive)}
\$target = ${psQuote(directory)}
\$prefix = ${psQuote(prefix)}
\$op = ${psQuote(operation)}
\$version = ${psQuote(targetVersion)}
\$previous = ${psQuote(previousVersion)}
\$hash = ${psQuote(sha256)}
\$installed = ${installed ? r'$true' : r'$false'}
\$owned = ${owned ? r'$true' : r'$false'}
\$managed = ${managed ? r'$true' : r'$false'}
\$oldPid = $processId
'''
        r'''
# Use the Windows PowerShell modules shipped with this host even when
# started under a parent using PowerShell Core.
$originalModulePath = $env:PSModulePath
if ($PSVersionTable.PSEdition -eq 'Desktop') { $env:PSModulePath = "$PSHOME\Modules" }
function Note([string]$key,[string]$value) { [IO.File]::WriteAllText("$prefix.$key", $value) }
function Stage([string]$value) { Note 'stage' $value }
function Check-Archive { if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $hash) { throw 'Archive changed' } }
function Check-Files($path) {
  foreach ($name in @('z-net.exe','znetd.exe','znet-cli.exe','wintun.dll','easytier-core.exe','easytier-cli.exe','Packet.dll')) {
    if (-not (Test-Path -LiteralPath (Join-Path $path $name) -PathType Leaf)) { throw "Missing $name" }
  }
  $tools = @('znetd.exe','znet-cli.exe')
  if ($managed) { $tools += 'znet-maintainer.exe' }
  foreach ($name in $tools) {
    $actual = & (Join-Path $path $name) --version
    if ($LASTEXITCODE -ne 0 -or ($actual -split ' ')[1] -ne $version) { throw "Version mismatch $name" }
  }
  & (Join-Path $path 'easytier-core.exe') --znet-underlay-index 1 --znet-owner-stdin --version | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Incompatible EasyTier' }
}
$work = "$prefix.work"
$backup = "$prefix.backup"
$client = $null
$copied = $false
$handed = $false
$oldExited = $false
$step = 'preflight'
try {
  Stage 'staging'
  if (Test-Path -LiteralPath "$prefix.stop") { Stage 'cancelled'; exit 1 }
  $step = 'archive'
  Check-Archive
  if (-not $installed) {
    $step = 'portable-staging'
    New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
      foreach ($entry in $zip.Entries) {
        $name = $entry.FullName.Replace('\', '/')
        if ($name.StartsWith('/') -or $name -match '(^|/)[.][.](/|$)' -or $name.Contains(':') -or (($entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) { throw 'Unsafe zip entry' }
      }
    } finally { $zip.Dispose() }
    Expand-Archive -LiteralPath $archive -DestinationPath $work
    $source = Join-Path $work 'z-net-windows-x64'
    if (-not (Test-Path -LiteralPath $source)) { $source = $work }
    Check-Files $source
    if (Get-ChildItem -LiteralPath $target -Recurse -Force -Attributes ReparsePoint | Select-Object -First 1) { throw 'Unexpected link in app directory' }
    New-Item -ItemType Directory -Path $backup -ErrorAction Stop | Out-Null
    $files = @(Get-ChildItem -LiteralPath $source -Recurse -File -Force | ForEach-Object { $_.FullName.Substring($source.Length+1) })
    $bytes = 0L
    foreach ($name in $files) {
      $original = Join-Path $target $name
      $bytes += (Get-Item -LiteralPath (Join-Path $source $name)).Length
      if (Test-Path -LiteralPath $original) {
        $saved = Join-Path $backup $name
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($saved)) | Out-Null
        [IO.File]::Copy($original,$saved)
      }
    }
    if (([IO.DriveInfo]::new([IO.Path]::GetPathRoot($target))).AvailableFreeSpace -lt $bytes) { throw 'Insufficient free space' }
    [IO.File]::WriteAllLines("$prefix.files",[string[]]$files)
  }
  Note 'ready' $op
  for ($n=0; $n -lt 180; $n++) {
    if (Test-Path -LiteralPath "$prefix.stop") { exit 1 }
    if ((Test-Path -LiteralPath "$prefix.go") -and ([IO.File]::ReadAllText("$prefix.go") -eq $op)) { $handed = $true; break }
    Start-Sleep -Seconds 1
  }
  if (-not $handed) { throw 'Handoff not confirmed' }
  $step = 'waiting-for-exit'
  Wait-Process -Id $oldPid -Timeout 55 -ErrorAction SilentlyContinue
  if (Get-Process -Id $oldPid -ErrorAction SilentlyContinue) { throw 'Old client still running' }
  $oldExited = $true
  $step = 'check-archive'
  Check-Archive
  $env:PSModulePath = $originalModulePath
  Stage 'replacing'
  $step = 'replace'
  if ($installed) {
    # Check-Files and the new process must use the same installation as setup.
    $arguments = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /NORESTARTAPPLICATIONS /DIR="' + $target + '"'
    $setup = Start-Process -FilePath $archive -ArgumentList $arguments -Wait -PassThru
    if ($setup.ExitCode -ne 0) { throw "Installer failed: $($setup.ExitCode)" }
  } else {
    $copied = $true
    foreach ($name in $files) {
      $dest = Join-Path $target $name
      [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest)) | Out-Null
      [IO.File]::Copy((Join-Path $source $name),$dest,$true)
    }
  }
  $step = 'check-files'
  # Antivirus or the installer can briefly hold files after setup exits.
  for ($attempt=0;;$attempt++) {
    try { Check-Files $target; break }
    catch {
      if (-not $installed -or $attempt -ge 2) { throw }
      Start-Sleep -Seconds 1
    }
  }
  Stage 'launched'
  $retried = $false
  $limit = 155
  for ($n=0;$n -lt $limit;$n++) {
    if ($null -eq $client) {
      $step = 'launch'
      try {
        $client = Start-Process -FilePath (Join-Path $target 'z-net.exe') -WorkingDirectory $target -PassThru
      } catch {
        if (-not $installed -or $retried) { throw }
        $retried = $true
        Start-Sleep -Seconds 1
        continue
      }
    }
    $step = 'startup-confirmation'
    # A visible client may need two 50s start / 45s stop attempts, a 60s
    # health check and a final graceful stop. Keep the no-frame timeout short.
    if ($limit -eq 155 -and (Test-Path -LiteralPath "$prefix.frame")) {
      if ([IO.File]::ReadAllText("$prefix.frame") -ceq "$op $version") { $limit = 330 }
    }
    if (Test-Path -LiteralPath "$prefix.ack") {
      $ack = [IO.File]::ReadAllText("$prefix.ack")
      if ($ack -ceq "$op repair-required") { $step = 'handshake'; throw 'Client cannot verify the daemon' }
      if ($ack -ceq "$op stopped") { $null=$client.WaitForExit(5000); throw 'New app requested rollback' }
      if ($ack -ceq "$op $version pending") { Stage 'pending'; exit 0 }
      if ($ack -ceq "$op $version verified") {
        Stage 'verified'
        if (-not $installed) {
          Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction SilentlyContinue
          Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
        exit 0
      }
    }
    if ($client.WaitForExit(1000)) {
      # A receipt can arrive between the read and WaitForExit.
      if (Test-Path -LiteralPath "$prefix.ack") {
        if ([IO.File]::ReadAllText("$prefix.ack") -cin @("$op stopped","$op $version pending","$op $version verified")) { continue }
      }
      $step = 'client-exited'
      if (-not $installed -or $retried -or $n -ge 15 -or
          (Test-Path -LiteralPath "$prefix.frame") -or (Test-Path -LiteralPath "$prefix.ack")) {
        throw 'Updated client exited during startup'
      }
      $retried = $true
      $client = $null
      Start-Sleep -Seconds 1
    }
  }
  throw 'Startup confirmation timed out'
} catch {
  try { Note 'reason' $step } catch {}
  if (-not $handed) {
    if (Test-Path -LiteralPath "$prefix.stop") { Stage 'cancelled'; exit 1 }
    Stage 'failed'
    throw
  }
  Stage 'repair-required'
  # A timeout is not permission to relaunch the still-running portable app.
  if (-not $oldExited -or $installed -or ($client -and -not $client.HasExited)) { throw }
  if ($owned -and $client -and (!(Test-Path -LiteralPath "$prefix.ack") -or ([IO.File]::ReadAllText("$prefix.ack") -ne "$op stopped"))) {
    # A child may still own the machine. Only an exclusive, successful restore permits rollback.
    & (Join-Path $target 'znetd.exe') --recover-network
    if ($LASTEXITCODE -ne 0) { throw 'Cannot verify restoration' }
  }
  if ($copied) {
    foreach ($name in $files) {
      $saved = Join-Path $backup $name
      $dest = Join-Path $target $name
      if (Test-Path -LiteralPath $saved) { [IO.File]::Copy($saved,$dest,$true) }
      elseif (Test-Path -LiteralPath $dest -PathType Leaf) { [IO.File]::Delete($dest) }
    }
  }
  Stage 'rollback'
  $env:PSModulePath = $originalModulePath
  $old = Start-Process -FilePath (Join-Path $target 'z-net.exe') -WorkingDirectory $target -PassThru
  for ($n=0;$n -lt 120;$n++) {
    if (Test-Path -LiteralPath "$prefix.ack") {
      $ack = [IO.File]::ReadAllText("$prefix.ack")
      if ($ack -ceq "$op $previous verified") { Stage 'rolled-back'; exit 1 }
      if ($ack -ceq "$op $previous pending") { Stage 'rollback-pending'; exit 1 }
    }
    if ($old.WaitForExit(1000)) { break }
  }
  Stage 'repair-required'
  throw
}
''';
  }

  static String? installedTeamId(String details) {
    final match = RegExp(
      r'^TeamIdentifier=([^\r\n]+)',
      multiLine: true,
    ).firstMatch(details);
    final id = match?.group(1)?.trim();
    if (id == 'not set' ||
        (id == null && details.contains('Signature=adhoc'))) {
      return null;
    }
    if (id == null || !_validTeamId(id)) {
      throw const FormatException('无法识别已安装应用的签名团队');
    }
    return id;
  }

  static bool _validTeamId(String id) => RegExp(r'^[A-Z0-9]{10}$').hasMatch(id);

  static List<String> macVerifyArguments({String? expectedTeamId}) {
    if (expectedTeamId != null && !_validTeamId(expectedTeamId)) {
      throw const FormatException('无效的签名团队 ID');
    }
    return [
      '--verify',
      '--deep',
      '--strict',
      if (expectedTeamId != null) ...[
        '-R',
        '=anchor apple generic and certificate leaf[subject.OU] = "$expectedTeamId"',
      ],
    ];
  }

  static String macScript({
    required String stagedApp,
    required String targetApp,
    required int processId,
    required String launchCommand,
    required String prefix,
    required String operation,
    required String targetVersion,
    required String previousVersion,
    String? cleanupDir,
    String? expectedTeamId,
    String writer = '',
    bool managed = false,
  }) {
    final verify = macVerifyArguments(
      expectedTeamId: expectedTeamId,
    ).map((arg) => arg.startsWith('=') ? shellQuote(arg) : arg).join(' ');
    return '''
#!/bin/bash
set -euo pipefail
source_app=${shellQuote(stagedApp)}
target=${shellQuote(targetApp)}
cleanup_dir=${shellQuote(cleanupDir ?? '')}
op=${shellQuote(operation)}
prefix=${shellQuote(prefix)}
version=${shellQuote(targetVersion)}
previous=${shellQuote(previousVersion)}
note() { printf '%s\\n' "\$2" | $writer /usr/bin/tee "\$prefix.\$1" >/dev/null || return 1; }
verify_app() { /usr/bin/codesign $verify "\$1"; }
launch_app() { $launchCommand; }
maintainer=${managed ? "znet-maintainer" : ""}
run_probe() { $writer "\$@"; }
'''
        r'''
backup="$target.bak.$op"
incoming="$target.update-new.$op"
failed="$target.failed.$op"
moved=0
started=0
handed=0
recover() {
  trap - ERR
  if [[ $started == 1 ]]; then
    # A timeout alone cannot establish that a live owner is safe to replace.
    note stage repair-required
    exit 1
  fi
  if [[ $moved == 1 ]]; then
    [[ ! -e "$target" ]] || /bin/mv "$target" "$failed"
    /bin/mv "$backup" "$target"
  fi
  if [[ $handed == 1 ]]; then
    note stage rollback
    if ! launch_app; then note stage repair-required; exit 1; fi
    for ((n=0;n<120;n++)); do
      if [[ -f "$prefix.ack" ]]; then
        ack=$(cat "$prefix.ack")
        if [[ "$ack" == "$op $previous verified" ]]; then note stage rolled-back; exit 1; fi
        if [[ "$ack" == "$op $previous pending" ]]; then note stage rollback-pending; exit 1; fi
      fi
      sleep 1
    done
    note stage repair-required
  else
    note stage failed
  fi
  exit 1
}
trap recover ERR
for path in "$backup" "$incoming" "$failed"; do [[ ! -e "$path" && ! -L "$path" ]]; done
note stage staging
/bin/test -d "$target"
/usr/bin/ditto "$source_app" "$incoming"
/usr/bin/xattr -dr com.apple.quarantine "$incoming" 2>/dev/null || true
verify_app "$incoming" || recover
for name in z-net znetd znet-cli easytier-core easytier-cli; do
  test -x "$incoming/Contents/MacOS/$name"
done
for name in znetd znet-cli $maintainer; do
  actual=$(run_probe "$incoming/Contents/MacOS/$name" --version | /usr/bin/awk '{print $2}')
  [[ "$actual" == "$version" ]]
done
run_probe "$incoming/Contents/MacOS/easytier-core" --znet-underlay-index 1 --znet-owner-stdin --version
note ready "$op"
for ((n=0;n<180;n++)); do
  if [[ -f "$prefix.stop" ]]; then /bin/rm -rf "$incoming";exit 1;fi
  if [[ -f "$prefix.go" && "$(cat "$prefix.go")" == "$op" ]]; then break;fi
  sleep 1
done
[[ -f "$prefix.go" && "$(cat "$prefix.go")" == "$op" ]]
'''
        '''
for ((n=0;n<55;n++)); do
  if ! kill -0 $processId 2>/dev/null; then break; fi
  sleep 1
done
if kill -0 $processId 2>/dev/null; then note stage repair-required; exit 1; fi
handed=1
'''
        r'''
verify_app "$incoming" || recover
note stage moving-old
/bin/mv "$target" "$backup"
moved=1
note stage moving-new
/bin/mv "$incoming" "$target"
note stage launched
# A failing external command inside a function can bypass ERR on Bash 3.2.
# Handle open explicitly, and use normal LaunchServices reopen semantics.
retried=0
if ! launch_app; then
  retried=1
  sleep 1
  launch_app || recover
fi
started=1
limit=155
for ((n=0;n<limit;n++)); do
  if [[ $limit == 155 && -f "$prefix.frame" && "$(cat "$prefix.frame")" == "$op $version" ]]; then
    limit=330
  elif [[ $limit == 155 && $n == 20 && $retried == 0 && ! -f "$prefix.ack" ]]; then
    # open can succeed even if the app dies before drawing its first frame.
    # Do not replace the bundle on an uncertain launch, or force a second instance.
    retried=1
    launch_app || true
  fi
  if [[ -f "$prefix.ack" ]]; then
    ack=$(cat "$prefix.ack")
    if [[ "$ack" == "$op stopped" ]]; then
      sleep 2
      started=0
      recover
    elif [[ "$ack" == "$op $version pending" ]]; then
      note stage pending
      exit 0
    elif [[ "$ack" == "$op $version verified" ]]; then
      note stage verified
      trap - ERR
      /bin/rm -rf "$backup"
      if [[ -n "$cleanup_dir" ]]; then /bin/rm -rf "$cleanup_dir"; fi
      exit 0
    fi
  fi
  sleep 1
done
recover
''';
  }

  /// The backup and repair entry point must both survive a missing target.
  /// Recovery is an explicit action by the installer user, never a retry loop.
  static String repairMac(
    String target,
    String prefix,
    String op,
    String verify,
  ) =>
      '''
#!/bin/bash
set -euo pipefail
target=${shellQuote(target)}
prefix=${shellQuote(prefix)}
op=${shellQuote(op)}
'''
      r'''
[[ "$EUID" != 0 ]] || { echo "Run as the original desktop user"; exit 1; }
backup="$target.bak.$op"
[[ -d "$backup" && ! -L "$backup" && ! -L "$target" && ! -e "$target.manual.$op" ]]
if /bin/ps -axww -o comm= | /usr/bin/grep -F "$target/Contents/MacOS/" >/dev/null; then
  echo "Close z-net and verify the original daemon stopped first."
  exit 1
fi
'''
      '''
/usr/bin/codesign $verify "\$backup"
'''
      r'''
move_app() {
  if [[ -w "$(dirname "$target")" ]]; then /bin/mv "$1" "$2"; else /usr/bin/sudo /bin/mv "$1" "$2"; fi
}
if [[ -e "$target" ]]; then move_app "$target" "$target.manual.$op"; fi
move_app "$backup" "$target"
echo rollback > "$prefix.stage"
/usr/bin/open -n "$target"
''';

  static String repairWindows(String directory, String prefix, bool installed) {
    if (installed) {
      return "Keep the profile and service. Run the signed setup package again and verify both versions. Do not replace individual files.";
    }
    return '''
\$ErrorActionPreference='Stop'
\$target=${psQuote(directory)}
\$prefix=${psQuote(prefix)}
'''
        r'''
$backup="$prefix.backup"
if (!(Test-Path -LiteralPath $backup -PathType Container)) { throw 'Missing application backup' }
if (Get-Process -Name @('z-net','znetd') -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith(($target+'\'),[StringComparison]::OrdinalIgnoreCase) }) {
  throw 'Close the portable app and wait for network restoration first.'
}
if (Get-ChildItem -LiteralPath @($backup,$target) -Recurse -Force -Attributes ReparsePoint | Select-Object -First 1) { throw 'Unexpected directory link' }
foreach ($name in [IO.File]::ReadAllLines("$prefix.files")) {
  if ([IO.Path]::IsPathRooted($name) -or $name.Contains(':') -or ($name -split '[\\/]' -contains '..')) { throw 'Invalid file list' }
  $path=Join-Path $target $name
  $saved=Join-Path $backup $name
  if (Test-Path -LiteralPath $saved) { [IO.File]::Copy($saved,$path,$true) }
  elseif (Test-Path -LiteralPath $path -PathType Leaf) {
    $dest=Join-Path "$prefix.partial" $name
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest)) | Out-Null
    [IO.File]::Move($path,$dest)
  }
}
[IO.File]::WriteAllText("$prefix.stage",'rollback')
Start-Process -FilePath (Join-Path $target 'z-net.exe') -WorkingDirectory $target
''';
  }

  static Future<void> apply(
    String path, {
    String? expectedPlatform,
    String? expectedTeamId,
    required String sha256,
    required int size,
    required DesktopUpgrade upgrade,
  }) async {
    final archive = File(path);
    if (!archive.isAbsolute) {
      throw FormatException('无效的更新文件（非绝对路径：$path）');
    }
    if (await FileSystemEntity.isLink(path)) {
      throw FormatException('无效的更新文件（不支持符号链接：$path）');
    }
    if (!await archive.exists()) {
      throw FormatException('无效的更新文件（文件不存在或无访问权限：$path）');
    }
    await verifyPackage(archive, sha256, size);
    late final Future<void> Function() launchUpdate;
    final executable = File(Platform.resolvedExecutable);
    if (Platform.isWindows) {
      final directory = executable.parent.path;
      final installed = await File('$directory\\unins000.exe').exists();
      if ((installed &&
              (expectedPlatform != 'windows-x64-installer' ||
                  !path.endsWith('.exe'))) ||
          (!installed &&
              (expectedPlatform != 'windows-x64-portable' ||
                  !path.endsWith('.zip')))) {
        throw const FormatException('更新包与当前安装方式不匹配');
      }
      await File(
        '${upgrade.prefix}.repair.${installed ? 'txt' : 'ps1'}',
      ).writeAsString(
        '\ufeff${repairWindows(directory, upgrade.prefix, installed)}',
        flush: true,
      );
      final script = File('${upgrade.prefix}.ps1');
      // Windows PowerShell 5.1 uses the system codepage for BOM-less files.
      final body = windowsScript(
        archive: path,
        directory: directory,
        processId: pid,
        prefix: upgrade.prefix,
        operation: upgrade.id,
        targetVersion: upgrade.target,
        previousVersion: upgrade.previous,
        sha256: sha256,
        installed: installed,
        owned: upgrade.owned,
        managed: upgrade.managed,
      );
      await script.writeAsString('\ufeff$body', flush: true);
      launchUpdate = () => launchWindows(upgrade, script);
    } else if (Platform.isMacOS) {
      if (expectedPlatform != 'macos-arm64' || !path.endsWith('.tar.gz')) {
        throw const FormatException('需要 macOS 更新包');
      }
      final list = await Process.run('/usr/bin/tar', ['-tzf', path]);
      if (list.exitCode != 0) throw StateError('无法读取更新包：${list.stderr}');
      validateMacEntries(
        '${list.stdout}'.split('\n').where((s) => s.isNotEmpty).toList(),
      );
      // Validate every link before extracting; only internal, relative links are allowed.
      final details = await Process.run('/usr/bin/tar', ['-tvzf', path]);
      if (details.exitCode != 0) throw StateError('无法校验更新包');
      for (final line
          in '${details.stdout}'.split('\n').where((s) => s.isNotEmpty)) {
        if (line.startsWith('l')) {
          final parts = line.split(' -> ');
          final entryPath = parts.first.split(RegExp(r'\s+')).last;
          if (parts.length != 2 || !isSafeMacSymlink(entryPath, parts.last)) {
            throw const FormatException('更新包包含不安全的符号链接');
          }
        } else if (!line.startsWith('-') && !line.startsWith('d')) {
          throw const FormatException('更新包包含不安全的文件类型');
        }
      }
      final temp = await Directory.systemTemp.createTemp('znet-apply-');
      final unpack = await Process.run('/usr/bin/tar', [
        '-xzf',
        path,
        '-C',
        temp.path,
      ]);
      if (unpack.exitCode != 0) throw StateError('解压失败：${unpack.stderr}');
      final app = Directory('${temp.path}/z-net.app');
      final marker = executable.path.lastIndexOf('.app/Contents/MacOS/');
      if (marker < 0) throw StateError('请从已安装的 z-net.app 执行更新');
      final target = executable.path.substring(0, marker + 4);
      final signatureInfo = await Process.run('/usr/bin/codesign', [
        '-dv',
        '--verbose=4',
        target,
      ]);
      if (signatureInfo.exitCode != 0) throw StateError('无法读取已安装应用的签名');
      final installed = installedTeamId(
        '${signatureInfo.stderr}\n${signatureInfo.stdout}',
      );
      if (installed != null &&
          expectedTeamId != null &&
          installed != expectedTeamId) {
        throw StateError('已安装应用的签名团队与预期不符');
      }
      final team = installed ?? expectedTeamId;
      final verify = await Process.run('/usr/bin/codesign', [
        ...macVerifyArguments(expectedTeamId: team),
        app.path,
      ]);
      if (verify.exitCode != 0) throw StateError('应用签名校验失败');
      for (final stale in ['$target.bak', '$target.update-new']) {
        if (await FileSystemEntity.type(stale, followLinks: false) !=
            FileSystemEntityType.notFound) {
          throw StateError('发现上次更新的备份或暂存目录，请先恢复或移走：$stale');
        }
      }
      final probe = File('${Directory(target).parent.path}/.znet-write-$pid');
      bool needsAdmin = false;
      try {
        await probe.writeAsString('');
        await probe.delete();
      } on FileSystemException {
        needsAdmin = true;
      }
      String launch = '/usr/bin/open ${shellQuote(target)}';
      var writer = '';
      if (needsAdmin) {
        final uid = '${(await Process.run('/usr/bin/id', ['-u'])).stdout}'
            .trim();
        final user = '${(await Process.run('/usr/bin/id', ['-un'])).stdout}'
            .trim();
        writer = '/usr/bin/sudo -u ${shellQuote(user)}';
        launch =
            '/bin/launchctl asuser $uid /usr/bin/sudo -u ${shellQuote(user)} $launch';
      }
      final repair = File('${upgrade.prefix}.repair.sh');
      final verifyArgs = macVerifyArguments(
        expectedTeamId: team,
      ).map(shellQuote).join(' ');
      await repair.writeAsString(
        repairMac(target, upgrade.prefix, upgrade.id, verifyArgs),
        flush: true,
      );
      final scriptContent = macScript(
        prefix: upgrade.prefix,
        operation: upgrade.id,
        targetVersion: upgrade.target,
        previousVersion: upgrade.previous,
        writer: writer,
        managed: upgrade.managed,
        stagedApp: app.path,
        targetApp: target,
        processId: pid,
        launchCommand: launch,
        cleanupDir: temp.path,
        expectedTeamId: team,
      );
      if (needsAdmin) {
        // Pass the script inline so root never executes a user-writable temp file.
        final command =
            '/bin/bash -c ${shellQuote(scriptContent)} > /dev/null 2>&1 < /dev/null &';
        final apple =
            'do shell script ${_appleQuote(command)} with administrator privileges';
        launchUpdate = () async {
          final result = await Process.run('/usr/bin/osascript', ['-e', apple]);
          if (result.exitCode != 0) {
            throw StateError('更新授权未完成：${result.stderr}');
          }
        };
      } else {
        final script = File('${temp.path}/apply.sh');
        await script.writeAsString(scriptContent, flush: true);
        launchUpdate = () async {
          await Process.start('/bin/bash', [
            script.path,
          ], mode: ProcessStartMode.detached);
        };
      }
    } else {
      throw UnsupportedError('请使用 znet-cli update apply');
    }
    await upgrade.run(launchUpdate);
    exit(0);
  }

  static Future<void> verifyPackage(
    File archive,
    String expected,
    int size,
  ) async {
    if (size <= 0 ||
        await archive.length() != size ||
        (await sha256.bind(archive.openRead()).first).toString() != expected) {
      throw const FormatException('更新包 SHA-256 或文件大小校验失败');
    }
  }

  static String _appleQuote(String value) =>
      '"${value.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"';
}
