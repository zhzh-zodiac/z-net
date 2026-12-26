import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

typedef _Parse = Int32 Function(Pointer<Uint8>, Size, Pointer<Pointer<Uint8>>);
typedef _ParseDart = int Function(Pointer<Uint8>, int, Pointer<Pointer<Uint8>>);

/// Host code only. Resolve symbols inside the isolate that owns the buffers.
Future<Map<String, dynamic>> parseHostSubscription(String text) =>
    Isolate.run(() => _parse(text));

Map<String, dynamic> _parse(String text) {
  final bytes = utf8.encode(text);
  if (bytes.isEmpty || bytes.length > 4 * 1024 * 1024) {
    throw const FormatException('订阅内容为空或超过 4 MiB');
  }
  final process = DynamicLibrary.process();
  final host = Platform.isAndroid
      ? DynamicLibrary.open('libznet_host_ffi.so')
      : process;
  if (!host.providesSymbol('znet_host_parse_subscription')) {
    throw UnsupportedError('尚未接入原生订阅解析服务');
  }
  final parse = host.lookupFunction<_Parse, _ParseDart>(
    'znet_host_parse_subscription',
  );
  final release = host
      .lookupFunction<
        Void Function(Pointer<Uint8>),
        void Function(Pointer<Uint8>)
      >('znet_host_string_free');
  final allocate = process
      .lookupFunction<
        Pointer<Uint8> Function(Size, Size),
        Pointer<Uint8> Function(int, int)
      >('calloc');
  final free = process
      .lookupFunction<
        Void Function(Pointer<Uint8>),
        void Function(Pointer<Uint8>)
      >('free');
  final length = process
      .lookupFunction<
        Size Function(Pointer<Uint8>),
        int Function(Pointer<Uint8>)
      >('strlen');
  // One aligned allocation for the out pointer followed by input bytes.
  final offset = sizeOf<Pointer<Uint8>>();
  final block = allocate(1, offset + bytes.length);
  if (block == nullptr) throw StateError('订阅解析内存不足');
  final output = block.cast<Pointer<Uint8>>();
  try {
    final input = block + offset;
    input.asTypedList(bytes.length).setAll(0, bytes);
    final result = parse(input, bytes.length, output);
    if (result != 0 || output.value == nullptr) {
      throw const FormatException('无法解析订阅内容');
    }
    final data = output.value;
    return jsonDecode(utf8.decode(data.asTypedList(length(data))))
        as Map<String, dynamic>;
  } finally {
    release(output.value);
    free(block);
  }
}
