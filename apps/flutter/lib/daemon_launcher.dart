import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'daemon_client.dart';

/// Automatically locates and launches the bundled/local `znetd` backend on
/// desktop platforms so double-clicking the app works out of the box.
class DaemonLauncher {
  DaemonLauncher({required this.endpoint});

  final String endpoint;
  Process? _ownedProcess;

  static const String defaultConfigTemplate = '''
[network]
instance_name = "znet-desktop"
network_name = "znet-home"
network_secret = "change-me"
virtual_ipv4 = "10.144.0.3/24"
peers = []

[dns]
enabled = true
listen = "127.0.0.1:1053"
fake_ip_range = "198.18.0.0/15"
ttl_secs = 3
fake_ip_filter = ["*.local", "*.lan", "*.home.arpa"]

[bypass]
include_defaults = true
no_resolve = true
cidrs = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]

[[outbounds]]
name = "direct"
type = "direct"

[[outbounds]]
name = "atrust"
type = "socks5"
server = "127.0.0.1:1080"

[[scenes]]
id = "company-vpn"
name = "公司内网"
enabled = false
outbound = "atrust"
rules = ["DOMAIN-SUFFIX,corp.internal"]

[[scenes]]
id = "home-lan"
name = "家庭网段"
enabled = false
outbound = "direct"
rules = ["IP-CIDR,192.168.50.0/24,no-resolve"]

[daemon]
default_exit = "direct"
auto_takeover = false
''';

  /// Ensures `znetd` is reachable on [endpoint]. If it is already running, does
  /// nothing; otherwise spawns the local `znetd` binary and waits for readiness.
  Future<void> ensureRunning(DaemonClient client) async {
    if (!Platform.isWindows && !Platform.isMacOS && !Platform.isLinux) return;
    if (await _isAlive(client)) return;

    final executable = _findDaemonBinary();
    if (executable == null) return;

    final configPath = await _ensureConfigFile();
    final realMode =
        Platform.isWindows &&
        Platform.environment['ZNET_DRY_RUN'] != '1' &&
        File(
          '${File(executable).parent.path}${Platform.pathSeparator}wintun.dll',
        ).existsSync();
    if (realMode) {
      final started = await _startAndWait(
        client,
        executable,
        configPath,
        dryRun: false,
      );
      if (started) return;
    }
    await _startAndWait(client, executable, configPath, dryRun: true);
  }

  Future<bool> _startAndWait(
    DaemonClient client,
    String executable,
    String configPath, {
    required bool dryRun,
  }) async {
    final args = <String>[
      '--config',
      configPath,
      if (dryRun) '--dry-run',
      '--socket',
      endpoint,
    ];
    final process = await Process.start(
      executable,
      args,
      runInShell: false,
      mode: ProcessStartMode.normal,
    );
    _ownedProcess = process;
    unawaited(process.stdout.drain<void>());
    unawaited(process.stderr.drain<void>());

    int? exitCode;
    final exited = process.exitCode.then((code) {
      exitCode = code;
    });
    final deadline = DateTime.now().add(Duration(seconds: dryRun ? 4 : 12));
    while (DateTime.now().isBefore(deadline)) {
      if (exitCode != null) {
        _ownedProcess = null;
        return false;
      }
      if (await _isAlive(client)) return true;
      await Future.any<void>([
        Future<void>.delayed(const Duration(milliseconds: 120)),
        exited,
      ]);
    }
    if (exitCode == null) {
      process.kill();
      await exited;
    }
    _ownedProcess = null;
    return false;
  }

  /// Stops an owned daemon or pauses takeover on an external service.
  void dispose() => unawaited(shutdownGracefully());

  /// Restores the network before the app exits.
  ///
  /// On a TCP endpoint the daemon is asked to shut down over the control
  /// socket and we wait for it to exit, so `znetd` can restore Windows routes
  /// and NRPT rules before Flutter tears down. Other endpoints, or a daemon
  /// that ignores the request, are killed.
  Future<void> shutdownGracefully() async {
    final process = _ownedProcess;
    _ownedProcess = null;
    if (process == null) {
      Socket? socket;
      try {
        final uri = Uri.tryParse(endpoint);
        socket =
            uri != null &&
                uri.scheme == 'tcp' &&
                uri.host.isNotEmpty &&
                uri.hasPort
            ? await Socket.connect(
                uri.host,
                uri.port,
                timeout: const Duration(seconds: 1),
              )
            : await Socket.connect(
                InternetAddress(endpoint, type: InternetAddressType.unix),
                0,
                timeout: const Duration(seconds: 1),
              );
        final reply = socket
            .cast<List<int>>()
            .transform(utf8.decoder)
            .transform(const LineSplitter())
            .first
            .timeout(const Duration(seconds: 2));
        socket.write('{"cmd":"set-takeover","enabled":false}\n');
        await socket.flush().timeout(const Duration(seconds: 1));
        DaemonProtocol.decode(await reply);
      } catch (_) {
        // The external service may already be stopped.
      } finally {
        socket?.destroy();
      }
      return;
    }
    final uri = Uri.tryParse(endpoint);
    if (uri?.scheme != 'tcp' || uri!.host.isEmpty || !uri.hasPort) {
      process.kill();
      return;
    }
    Socket? socket;
    try {
      socket = await Socket.connect(
        uri.host,
        uri.port,
        timeout: const Duration(seconds: 1),
      );
      socket.write('{"cmd":"shutdown"}\n');
      await socket.flush().timeout(const Duration(seconds: 1));
      socket.destroy();
      socket = null;
      await process.exitCode.timeout(const Duration(seconds: 6));
    } catch (_) {
      process.kill();
    } finally {
      socket?.destroy();
    }
  }

  Future<bool> _isAlive(DaemonClient client) async {
    try {
      await client.status().timeout(const Duration(milliseconds: 600));
      return true;
    } catch (_) {
      return false;
    }
  }

  String? _findDaemonBinary() {
    final envBin = Platform.environment['ZNET_DAEMON_BIN'];
    if (envBin != null && envBin.trim().isNotEmpty) {
      if (File(envBin.trim()).existsSync()) return envBin.trim();
    }
    final binName = Platform.isWindows ? 'znetd.exe' : 'znetd';
    final sep = Platform.pathSeparator;
    final exeDir = File(Platform.resolvedExecutable).parent;

    final candidates = <String>[
      '${exeDir.path}$sep$binName',
      '${Directory.current.path}$sep$binName',
    ];

    // Also walk up from executable/current directory to find `target/release/znetd`.
    Directory dir = exeDir;
    for (int i = 0; i < 8; i++) {
      candidates.add('${dir.path}${sep}target${sep}release$sep$binName');
      candidates.add('${dir.path}${sep}target${sep}debug$sep$binName');
      final parent = dir.parent;
      if (parent.path == dir.path) break;
      dir = parent;
    }

    for (final path in candidates) {
      if (File(path).existsSync()) return path;
    }
    return null;
  }

  Future<String> _ensureConfigFile() async {
    final envConfig = Platform.environment['ZNET_CONFIG'];
    if (envConfig != null && envConfig.trim().isNotEmpty) {
      return envConfig.trim();
    }

    final sep = Platform.pathSeparator;
    final Directory dataDir;
    if (Platform.isWindows) {
      final appData =
          Platform.environment['APPDATA'] ?? Directory.systemTemp.path;
      dataDir = Directory('$appData${sep}z-net');
    } else if (Platform.isMacOS) {
      final home = Platform.environment['HOME'] ?? Directory.systemTemp.path;
      dataDir = Directory('$home/Library/Application Support/z-net');
    } else {
      final home = Platform.environment['HOME'] ?? Directory.systemTemp.path;
      dataDir = Directory('$home/.config/z-net');
    }

    if (!dataDir.existsSync()) {
      await dataDir.create(recursive: true);
    }
    final configFile = File('${dataDir.path}${sep}znet.toml');
    if (!configFile.existsSync()) {
      await configFile.writeAsString(defaultConfigTemplate);
    }
    return configFile.path;
  }
}
