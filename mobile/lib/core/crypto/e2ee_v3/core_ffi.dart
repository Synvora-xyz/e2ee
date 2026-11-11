import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

/// Bridge to the shared Rust E2EE core (crates/synvora-e2ee, built by
/// scripts/build-e2ee-mobile.sh). One stateless JSON call: every request
/// carries the pickles it needs and every response returns the updated ones,
/// so no Rust object outlives a call. All cryptographic rules live in Rust.
class E2eeCore {
  E2eeCore._(this._call, this._free);

  final Pointer<Utf8> Function(Pointer<Utf8>) _call;
  final void Function(Pointer<Utf8>) _free;

  static E2eeCore? _instance;
  static bool _loadFailed = false;

  /// The loaded core, or null on platforms/builds without it (v3 then stays
  /// off and everything keeps using v2).
  static E2eeCore? get instance {
    if (_instance != null || _loadFailed) return _instance;
    try {
      // Host builds (unit tests) can point at a desktop build of the core.
      final hostLibrary = Platform.environment['SYNVORA_E2EE_LIB'];
      final library = Platform.isIOS
          ? DynamicLibrary.open('SynvoraE2ee.framework/SynvoraE2ee')
          : Platform.isAndroid
              ? DynamicLibrary.open('libsynvora_e2ee.so')
              : hostLibrary != null && hostLibrary.isNotEmpty
                  ? DynamicLibrary.open(hostLibrary)
                  : null;
      if (library == null) {
        _loadFailed = true;
        return null;
      }
      _instance = E2eeCore._(
        library.lookupFunction<Pointer<Utf8> Function(Pointer<Utf8>),
            Pointer<Utf8> Function(Pointer<Utf8>)>('synvora_e2ee_call'),
        library.lookupFunction<Void Function(Pointer<Utf8>),
            void Function(Pointer<Utf8>)>('synvora_e2ee_free'),
      );
    } catch (_) {
      _loadFailed = true;
    }
    return _instance;
  }

  /// Run one core operation; throws [E2eeCoreException] on refusal.
  dynamic call(String op, Map<String, dynamic> args) {
    final request = jsonEncode({'op': op, ...args}).toNativeUtf8();
    try {
      final responsePointer = _call(request);
      try {
        final response =
            jsonDecode(responsePointer.toDartString()) as Map<String, dynamic>;
        if (response.containsKey('error')) {
          throw E2eeCoreException('${response['error']}');
        }
        return response['ok'];
      } finally {
        _free(responsePointer);
      }
    } finally {
      malloc.free(request);
    }
  }
}

class E2eeCoreException implements Exception {
  E2eeCoreException(this.message);

  final String message;

  @override
  String toString() => 'E2eeCoreException: $message';
}
