import 'dart:io';
import 'package:crypto/crypto.dart';

/// Applies only a package already verified and staged by znetd.
class UpdaterApplier {
  static const installerArguments = [
    '/VERYSILENT',
    '/SUPPRESSMSGBOXES',
    '/NORESTART',
    '/CLOSEAPPLICATIONS',
    '/RESTARTAPPLICATIONS',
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

  static String windowsScript({
    required String archive,
    required String directory,
    required int processId,
  }) {
    return '''
\$ErrorActionPreference = 'Stop'
\$archive = ${psQuote(archive)}
\$target = ${psQuote(directory)}
\$work = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path \$work | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
\$zip = [IO.Compression.ZipFile]::OpenRead(\$archive)
try {
  foreach (\$entry in \$zip.Entries) {
    \$name = \$entry.FullName.Replace('\\', '/')
    if (\$name.StartsWith('/') -or \$name -match '(^|/)[.][.](/|\$)' -or \$name.Contains(':') -or ((\$entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) { throw 'Unsafe zip entry' }
  }
} finally { \$zip.Dispose() }
Expand-Archive -LiteralPath \$archive -DestinationPath \$work
\$source = Join-Path \$work 'z-net-windows-x64'
if (-not (Test-Path -LiteralPath \$source)) { \$source = \$work }
foreach (\$name in @('z-net.exe', 'znetd.exe')) {
  if (-not (Test-Path -LiteralPath (Join-Path \$source \$name))) { throw "Missing \$name" }
}
Wait-Process -Id $processId -ErrorAction SilentlyContinue
\$backup = "\$target.update-backup"
if (Test-Path -LiteralPath \$backup) { throw 'Backup already exists' }
Copy-Item -LiteralPath \$target -Destination \$backup -Recurse
try {
  Get-ChildItem -LiteralPath \$source | ForEach-Object { Copy-Item -LiteralPath \$_.FullName -Destination \$target -Recurse -Force }
  \$client = Start-Process -FilePath (Join-Path \$target 'z-net.exe') -WorkingDirectory \$target -PassThru
  if (\$client.WaitForExit(5000) -or \$client.HasExited) {
    throw 'Updated client exited during startup'
  }
} catch {
  Get-ChildItem -LiteralPath \$backup | ForEach-Object { Copy-Item -LiteralPath \$_.FullName -Destination \$target -Recurse -Force }
  Start-Process -FilePath (Join-Path \$target 'z-net.exe') -WorkingDirectory \$target
  throw
}
Remove-Item -LiteralPath \$backup -Recurse -Force
Remove-Item -LiteralPath \$work -Recurse -Force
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
    String? cleanupDir,
    String? expectedTeamId,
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
backup="\$target.bak"
incoming="\$target.update-new"
while kill -0 $processId 2>/dev/null; do sleep 1; done
[[ ! -e "\$backup" && ! -L "\$backup" && ! -e "\$incoming" && ! -L "\$incoming" ]] || exit 1
moved=0
rollback() {
  if [[ \$moved == 1 ]]; then
    /bin/rm -rf "\$target"
    /bin/mv "\$backup" "\$target"
  fi
  $launchCommand || true
}
trap rollback ERR
/usr/bin/ditto "\$source_app" "\$incoming"
/usr/bin/xattr -dr com.apple.quarantine "\$incoming" 2>/dev/null || true
/usr/bin/codesign $verify "\$incoming"
/bin/mv "\$target" "\$backup"
moved=1
/bin/mv "\$incoming" "\$target"
$launchCommand
started=0
for _ in \$(seq 1 15); do
  if /usr/bin/pgrep -f "\$target/Contents/MacOS/z-net" >/dev/null 2>&1; then
    started=1
    break
  fi
  sleep 1
done
[[ \$started == 1 ]]
moved=0
trap - ERR
/bin/rm -rf "\$backup"
if [[ -n "\$cleanup_dir" ]]; then
  /bin/rm -rf "\$cleanup_dir"
fi
''';
  }

  static Future<void> startAfterRestore(
    Future<void> Function()? beforeExit,
    Future<void> Function() launch,
  ) async {
    await beforeExit?.call();
    await launch();
  }

  static Future<void> apply(
    String path, {
    String? expectedPlatform,
    String? expectedTeamId,
    required String sha256,
    required int size,
    Future<void> Function()? beforeExit,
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
      if (installed) {
        if (expectedPlatform != 'windows-x64-installer' ||
            !path.endsWith('.exe')) {
          throw const FormatException('需要 Windows 安装版更新包');
        }
        launchUpdate = () async {
          await Process.start(
            path,
            installerArguments,
            mode: ProcessStartMode.detached,
          );
        };
      } else {
        if (expectedPlatform != 'windows-x64-portable' ||
            !path.endsWith('.zip')) {
          throw const FormatException('需要 Windows 便携版更新包');
        }
        final temp = await Directory.systemTemp.createTemp('znet-apply-');
        final script = File('${temp.path}\\update.ps1');
        await script.writeAsString(
          windowsScript(archive: path, directory: directory, processId: pid),
          flush: true,
        );
        launchUpdate = () async {
          await Process.start('powershell.exe', [
            '-NoProfile',
            '-ExecutionPolicy',
            'Bypass',
            '-File',
            script.path,
          ], mode: ProcessStartMode.detached);
        };
      }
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
      String launch = '/usr/bin/open -n ${shellQuote(target)}';
      if (needsAdmin) {
        final uid = '${(await Process.run('/usr/bin/id', ['-u'])).stdout}'
            .trim();
        final user = '${(await Process.run('/usr/bin/id', ['-un'])).stdout}'
            .trim();
        launch =
            '/bin/launchctl asuser $uid /usr/bin/sudo -u ${shellQuote(user)} $launch';
      }
      final scriptContent = macScript(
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
    await startAfterRestore(beforeExit, launchUpdate);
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
