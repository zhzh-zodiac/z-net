import 'dart:async';
import 'dart:io';

/// 从本机正在运行的浏览器标签页提取出的网站条目。
class BrowserTabDomain {
  const BrowserTabDomain({
    required this.rootDomain,
    required this.subdomains,
    required this.browsers,
  });

  String get rule =>
      '${_sharedHostingSuffixes.contains(rootDomain.toLowerCase()) ? 'DOMAIN' : 'DOMAIN-SUFFIX'},${rootDomain.toLowerCase()}';

  final String rootDomain;
  final List<String> subdomains;
  final List<String> browsers;
}

// 与 crates/znet-daemon/src/discover.rs 的列表保持一致。
const _sharedHostingSuffixes = {
  'github.io',
  'gitlab.io',
  'pages.dev',
  'workers.dev',
  'vercel.app',
  'netlify.app',
  'herokuapp.com',
  'appspot.com',
  'web.app',
  'firebaseapp.com',
  'azurewebsites.net',
  'cloudfront.net',
  'amazonaws.com',
  'fly.dev',
  'onrender.com',
  'supabase.co',
  'r2.dev',
  'hf.space',
  'notion.site',
  'myshopify.com',
  'blogspot.com',
  'wordpress.com',
  'tumblr.com',
  'medium.com',
};

/// 共享托管域名归并到租户级，普通域名归并到根域名。
String rootDomainOf(String host) {
  final trimmed = host.trim().replaceAll(RegExp(r'\.+$'), '').toLowerCase();
  if (trimmed.isEmpty || InternetAddress.tryParse(trimmed) != null) {
    return trimmed;
  }
  for (final suffix in _sharedHostingSuffixes) {
    if (trimmed.endsWith('.$suffix')) {
      final prefix = trimmed.substring(0, trimmed.length - suffix.length - 1);
      return '${prefix.split('.').last}.$suffix';
    }
  }
  final parts = trimmed.split('.').where((p) => p.isNotEmpty).toList();
  if (parts.length <= 2) return trimmed;
  final lastTwo = '${parts[parts.length - 2]}.${parts[parts.length - 1]}';
  const multiPartTlds = {
    'com.cn',
    'net.cn',
    'org.cn',
    'gov.cn',
    'edu.cn',
    'co.uk',
    'org.uk',
    'ac.uk',
    'co.jp',
    'ne.jp',
    'or.jp',
    'com.hk',
    'com.tw',
    'com.sg',
    'com.au',
    'co.kr',
    'com.br',
  };
  final keep = multiPartTlds.contains(lastTwo) && parts.length >= 3 ? 3 : 2;
  return parts.sublist(parts.length - keep).join('.');
}

/// 从一组 URL 文本（如 AppleScript 返回的逗号/换行分隔 URL）解析合法域名并按根域名归并。
List<BrowserTabDomain> parseBrowserTabUrls(
  Map<String, Iterable<String>> urlsByBrowser,
) {
  final subdomainsByRoot = <String, Set<String>>{};
  final browsersByRoot = <String, Set<String>>{};

  for (final entry in urlsByBrowser.entries) {
    final browser = entry.key;
    for (final rawUrl in entry.value) {
      final trimmed = rawUrl.trim();
      if (trimmed.isEmpty) continue;
      final uri = Uri.tryParse(trimmed);
      if (uri == null ||
          (uri.scheme != 'http' && uri.scheme != 'https') ||
          uri.host.isEmpty) {
        continue;
      }
      final host = uri.host
          .trim()
          .replaceAll(RegExp(r'\.+$'), '')
          .toLowerCase();
      if (host.isEmpty ||
          !host.contains('.') ||
          InternetAddress.tryParse(host) != null ||
          host.endsWith('.local') ||
          host.endsWith('.localhost') ||
          host.endsWith('.arpa') ||
          host.endsWith('.internal')) {
        continue;
      }
      final root = rootDomainOf(host);
      if (root.isEmpty || !root.contains('.')) continue;
      final subs = subdomainsByRoot.putIfAbsent(root, () => <String>{});
      if (host != root) subs.add(host);
      browsersByRoot.putIfAbsent(root, () => <String>{}).add(browser);
    }
  }

  final items = [
    for (final root in subdomainsByRoot.keys)
      BrowserTabDomain(
        rootDomain: root,
        subdomains: (subdomainsByRoot[root]!.toList()..sort()).take(5).toList(),
        browsers: browsersByRoot[root]!.toList()..sort(),
      ),
  ];
  items.sort((a, b) => a.rootDomain.compareTo(b.rootDomain));
  return items;
}

/// 扫描当前正在运行的 macOS 浏览器标签页（绝不启动未运行的浏览器，权限不足或超时静默跳过）。
class BrowserTabScanner {
  static const _browsers = <(String appName, String processName)>[
    ('Google Chrome', 'Google Chrome'),
    ('Safari', 'Safari'),
    ('Microsoft Edge', 'Microsoft Edge'),
    ('Arc', 'Arc'),
    ('Brave Browser', 'Brave Browser'),
  ];

  /// 仅用于测试注入。
  static Future<List<BrowserTabDomain>> Function()? overrideScanner;

  static Future<List<BrowserTabDomain>> scan() async {
    final custom = overrideScanner;
    if (custom != null) return custom();
    if (!Platform.isMacOS || Platform.environment['FLUTTER_TEST'] == 'true') {
      return const [];
    }

    final running = <String>[];
    await Future.wait(
      _browsers.map((entry) async {
        try {
          final res = await Process.run('pgrep', [
            '-x',
            entry.$2,
          ]).timeout(const Duration(seconds: 1));
          if (res.exitCode == 0) {
            running.add(entry.$1);
          }
        } catch (_) {}
      }),
    );
    if (running.isEmpty) return const [];

    final urlsByBrowser = <String, List<String>>{};
    await Future.wait(
      running.map((appName) async {
        try {
          final script =
              'tell application "$appName" to get URL of every tab of every window';
          final res = await Process.run('osascript', [
            '-e',
            script,
          ]).timeout(const Duration(seconds: 2));
          if (res.exitCode != 0) return;
          final stdoutText = '${res.stdout}'.trim();
          if (stdoutText.isEmpty) return;
          // AppleScript 返回的是逗号分隔的 URL 列表，按 http(s):// 或逗号拆分
          final urls = stdoutText
              .split(RegExp(r',\s*|\r?\n'))
              .map((s) => s.trim())
              .where((s) => s.startsWith('http://') || s.startsWith('https://'))
              .toList();
          if (urls.isNotEmpty) {
            urlsByBrowser[appName] = urls;
          }
        } catch (_) {
          // 无自动化权限或浏览器无窗口时静默降级
        }
      }),
    );

    return parseBrowserTabUrls(urlsByBrowser);
  }
}
