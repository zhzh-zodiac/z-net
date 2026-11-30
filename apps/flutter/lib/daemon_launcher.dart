import 'dart:async';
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
no_tun = true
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
enabled = true
outbound = "direct"
rules = ["IP-CIDR,192.168.50.0/24,no-resolve"]

[daemon]
default_exit = "direct"
''';

  /// Ensures `znetd` is reachable on [endpoint]. If it is already running, does
  /// nothing; otherwise spawns the local `znetd` binary and waits for readiness.
  Future<void> ensureRunning(DaemonClient client) async {
    if (!Platform.isWindows && !Platform.isMacOS && !Platform.isLinux) return;
    if (await _isAlive(client)) return;

    final executable = _findDaemonBinary();
    if (executable == null) return;

    final configPath = await _ensureConfigFile();
    final args = <String>[
      '--config',
      configPath,
      '--dry-run',
      '--socket',
      endpoint,
    ];

    _ownedProcess = await Process.start(
      executable,
      args,
      runInShell: false,
      mode: ProcessStartMode.normal,
    );
    // Drain stdout/stderr so the child process never blocks on full pipes.
    unawaited(_ownedProcess!.stdout.drain<void>());
    unawaited(_ownedProcess!.stderr.drain<void>());

    final deadline = DateTime.now().add(const Duration(seconds: 4));
    while (DateTime.now().isBefore(deadline)) {
      if (await _isAlive(client)) return;
      await Future<void>.delayed(const Duration(milliseconds: 120));
    }
  }

  /// Stops the daemon process only if it was spawned by this app instance.
  void dispose() {
    _ownedProcess?.kill();
    _ownedProcess = null;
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
