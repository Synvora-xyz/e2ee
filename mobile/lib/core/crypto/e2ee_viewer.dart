import '../storage/secure_storage.dart';
import 'trust_generation.dart';

/// The account signed in on this device, for E2EE state that belongs to it:
/// device pins, sender identity pins, strict mode. Every such record is keyed
/// by `viewer:contact`, so signing in with another account on the same phone
/// never inherits the first account's trust decisions (same rule as
/// web/src/lib/e2ee/viewer.ts). Kept in step by the auth controller.
class E2eeViewer {
  E2eeViewer._();

  static String? _current;

  static void set(String? userId) {
    final trimmed = userId?.trim();
    final next = (trimmed == null || trimmed.isEmpty) ? null : trimmed;
    if (next != _current) bumpTrustGeneration();
    _current = next;
  }

  /// The signed-in account; throws when there is none (nothing to trust yet).
  static String get current {
    final viewer = _current;
    if (viewer == null) {
      throw StateError('No account is signed in on this device.');
    }
    return viewer;
  }
}

const _deviceIdPrefix = 'synvora_mobile_device_id:';

/// Records written before they were scoped to an account carry no owner. They
/// are adopted only by the account that created them without doubt: the one
/// and only account that ever registered a device on this phone. With two or
/// more, the old records are ignored (pins are rebuilt on first use, and
/// verifications must be redone) rather than handed to the wrong account.
Future<bool> _ownsUnscopedRecords(String account) async {
  final keys = (await appSecureStorage.readAll()).keys;
  final accounts = {
    for (final key in keys)
      if (key.startsWith(_deviceIdPrefix)) key.substring(_deviceIdPrefix.length),
  };
  return accounts.length == 1 && accounts.contains(account);
}

/// Read a per-account value, adopting its pre-scoping copy once (see above).
Future<String?> readViewerScoped(String scopedKey, String unscopedKey) async {
  final value = await appSecureStorage.read(key: scopedKey);
  if (value != null) return value;
  if (!await _ownsUnscopedRecords(E2eeViewer.current)) return null;
  final legacy = await appSecureStorage.read(key: unscopedKey);
  if (legacy == null) return null;
  await appSecureStorage.write(key: scopedKey, value: legacy);
  await appSecureStorage.delete(key: unscopedKey);
  return legacy;
}
