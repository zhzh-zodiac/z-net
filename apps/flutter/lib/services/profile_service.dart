import 'package:flutter/services.dart';

import 'host_profile_parser.dart';

/// Host-only import. The host publishes subscriptions in the next status
/// snapshot after committing a generation. Never send secrets to the extension.
class MobileProfileService {
  const MobileProfileService();
  static const channel = MethodChannel('com.znet/profiles');
  Future<void> importSubscription(Map<String, Object?> fields) async {
    final args = {...fields};
    if (args.remove('content') case final String text) {
      final cache = await parseHostSubscription(text);
      args['cache'] = {...cache, 'id': fields['id']};
    }
    await channel.invokeMethod<void>('importSubscription', args);
  }
}
