import 'dart:io' show Platform;

import 'package:flutter/services.dart';

const MethodChannel _nativeCalls = MethodChannel('synvora/native_calls');

/// Whether the keychain can be read right now. On iOS it cannot while the
/// device is locked: an incoming call can start the app in the background on
/// a locked phone, and reading the session then fails as if there were none.
Future<bool> isProtectedDataAvailable() async {
  if (!Platform.isIOS) return true;
  try {
    final available =
        await _nativeCalls.invokeMethod<bool>('isProtectedDataAvailable');
    return available ?? true;
  } on MissingPluginException {
    // Channel not registered yet (engine still starting): assume unlocked,
    // the keychain read itself is retried on failure.
    return true;
  } catch (_) {
    return true;
  }
}

/// Keep [path] out of the iCloud backup (iOS only).
Future<void> excludeFromBackup(String path) async {
  if (!Platform.isIOS) return;
  try {
    await _nativeCalls.invokeMethod<bool>('excludeFromBackup', {'path': path});
  } catch (_) {
    // Older build or channel not ready: the folder is just backed up.
  }
}

/// Resolves once the device has been unlocked (immediately when it already
/// is, and always on Android).
Future<void> waitForDeviceUnlock() async {
  while (!await isProtectedDataAvailable()) {
    await Future<void>.delayed(const Duration(milliseconds: 500));
  }
}
