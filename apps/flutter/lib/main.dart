import 'dart:io';

import 'bootstrap/desktop_bootstrap.dart';
import 'bootstrap/mobile_bootstrap.dart';

Future<void> main() => Platform.isIOS || Platform.isAndroid
    ? mobileBootstrap()
    : desktopBootstrap();
