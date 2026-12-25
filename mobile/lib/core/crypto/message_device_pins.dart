import 'package:flutter/foundation.dart' show ValueNotifier;
import 'dart:async';
import 'dart:convert';

import '../storage/secure_storage.dart';
import 'contact_safety_code.dart' show isCodeDevice;
import 'e2ee_viewer.dart';
import 'recipient_policy.dart';
import '../network/api_client.dart' show ApiClient;
import 'package:webcrypto/webcrypto.dart';
import 'trust_generation.dart';

export 'trust_generation.dart' show bumpTrustGeneration, currentTrustGeneration;

/// Trust-on-first-use (TOFU) pinning for recipient device identity keys —
/// mobile counterpart of `web/src/lib/messageDevicePins.ts`.
///
/// The server is the only source of a recipient's device list, so a malicious
/// operator could inject a "ghost device" and silently receive a decryptable
/// copy of every future message. Pinning lets the user record which devices
/// they verified out of band; the safety fingerprint below matches the web
/// client byte-for-byte so codes can be compared across platforms.

// Pins and strict mode belong to the signed-in account (`viewer:contact`):
// another account signing in on this phone starts from its own records.
const _devicePinPrefix = 'synvora_message_device_pins:v2:';
const _unscopedDevicePinPrefix = 'synvora_message_device_pins:';
String _pinKey(String userId) => '$_devicePinPrefix${E2eeViewer.current}:$userId';
const _storage = appSecureStorage;

class PinnedDevice {
  const PinnedDevice({
    required this.deviceId,
    required this.publicKey,
    required this.firstSeenAt,
    this.identityKey,
    this.verifiedAt,
  });

  final String deviceId;

  /// RSA message public key (base64) we wrap message keys to.
  final String publicKey;

  /// Ed25519 identity key (base64) the device signs with; may be absent on
  /// legacy rows.
  final String? identityKey;
  final String firstSeenAt;

  /// Set only when the user verified this exact key out of band (security
  /// code compared or QR scanned). Trust-on-first-use pins leave it null:
  /// "seen before" is not "verified".
  final String? verifiedAt;

  bool sameKeys(RecipientDeviceSnapshot snapshot) =>
      publicKey == snapshot.publicKey &&
      (identityKey ?? '') == (snapshot.identityKey ?? '');

  Map<String, dynamic> toJson() => {
        'deviceId': deviceId,
        'publicKey': publicKey,
        if (identityKey != null) 'identityKey': identityKey,
        'firstSeenAt': firstSeenAt,
        if (verifiedAt != null) 'verifiedAt': verifiedAt,
      };

  factory PinnedDevice.fromJson(Map<String, dynamic> json) => PinnedDevice(
        deviceId: json['deviceId'] as String? ?? '',
        publicKey: json['publicKey'] as String? ?? '',
        identityKey: json['identityKey'] as String?,
        firstSeenAt: json['firstSeenAt'] as String? ?? '',
        verifiedAt: json['verifiedAt'] as String?,
      );
}

Future<Map<String, PinnedDevice>> _loadPins(String userId) async {
  final raw =
      await readViewerScoped(_pinKey(userId), '$_unscopedDevicePinPrefix$userId');
  if (raw == null || raw.isEmpty) return {};
  try {
    final decoded = jsonDecode(raw);
    if (decoded is! Map) return {};
    return decoded.map((key, value) => MapEntry(
          key as String,
          PinnedDevice.fromJson(Map<String, dynamic>.from(value as Map)),
        ));
  } catch (_) {
    return {};
  }
}

Future<void> _savePins(String userId, Map<String, PinnedDevice> pins) async {
  await _storage.write(
    key: _pinKey(userId),
    value: jsonEncode(pins.map((key, pin) => MapEntry(key, pin.toJson()))),
  );
  // Pins and verifications decide who is trusted: decisions start over.
  bumpTrustGeneration();
}

/// A device as advertised by the server right now.
class RecipientDeviceSnapshot {
  const RecipientDeviceSnapshot({
    required this.deviceId,
    required this.publicKey,
    this.identityKey,
  });

  final String deviceId;
  final String publicKey;
  final String? identityKey;
}

/// A device cross-signed under an identity the user verified (ADR 0003).
class CrossSignedDevice {
  const CrossSignedDevice({required this.identityKey, required this.publicKey});

  final String identityKey;
  final String publicKey;
}

typedef CrossSignedTrustProvider = Future<Map<String, CrossSignedDevice>>
    Function(String userId);

CrossSignedTrustProvider? _crossSignedProvider;

/// Set by the cross-signing module (kept out of this module's imports).
void registerCrossSignedTrust(CrossSignedTrustProvider? provider) {
  _crossSignedProvider = provider;
}

/// Devices of [userId] cross-signed under an identity this user verified
/// (for themselves: under their own trusted identity), by device id. Empty
/// when cross-signing is unavailable; never throws.
Future<Map<String, CrossSignedDevice>> crossSignedTrust(String userId) async {
  try {
    return await _crossSignedProvider?.call(userId) ?? const {};
  } catch (_) {
    return const {};
  }
}

/// What the cross-signing module knows about a user's identity.
class IdentityView {
  const IdentityView(this.status, this.crossSigned);

  final IdentityStatus status;

  /// Devices signed by the user's current self-signing key (keys signed).
  final Map<String, CrossSignedDevice> crossSigned;

  static const none = IdentityView(IdentityStatus.none, {});
}

typedef IdentityViewProvider = Future<IdentityView> Function(
    String viewerId, String userId);
IdentityViewProvider? _identityViewProvider;

/// Set by the cross-signing module (kept out of this module's imports).
void registerIdentityView(IdentityViewProvider? provider) {
  _identityViewProvider = provider;
}

void Function(Iterable<String> userIds)? _identityViewExpiry;

/// Set by the cross-signing module (kept out of this module's imports).
void registerIdentityViewExpiry(void Function(Iterable<String>)? expire) {
  _identityViewExpiry = expire;
}

/// The next decision about these people reads their identities from the
/// server again.
void expireIdentityViews(Iterable<String> userIds) =>
    _identityViewExpiry?.call(userIds);

/// Bumped whenever this account's or a contact's identity state changes
/// (set by the cross-signing module): content whose sender could not be
/// judged yet ([SenderPendingException]) is read again then.
final ValueNotifier<int> identityStateChanges = ValueNotifier<int>(0);


/// The v2 identity key the server lists for one device, or null when it no
/// longer lists that device. Throws when the directory cannot be read.
typedef ListedDeviceLookup = Future<String?> Function(
    String userId, String deviceId);
ListedDeviceLookup? _listedDeviceLookup;

/// Set by the cross-signing module, which holds the device directory.
void registerListedDeviceLookup(ListedDeviceLookup? lookup) {
  _listedDeviceLookup = lookup;
}

/// See [ListedDeviceLookup]; throws when no directory is available.
Future<String?> listedDeviceIdentityKey(String userId, String deviceId) {
  final lookup = _listedDeviceLookup;
  if (lookup == null) throw StateError('No device directory available.');
  return lookup(userId, deviceId);
}

/// Devices of [userId] that may receive a key from [viewerId] (device id →
/// identity key), or null when every listed device may (recipient_policy).
/// Every send path — messages v2 and v3, attachments, reactions, call room
/// keys — goes through this, before encrypting. Devices without
/// `publicKey` (v3 directory entries) are matched on the identity key.
/// Same function as `allowedRecipientDevices` in messageDevicePins.ts.
Future<Map<String, String>?> allowedRecipientDevices(
  String viewerId,
  String userId,
  List<PolicyDevice> devices,
) async =>
    (await _recipientDecision(viewerId, userId, devices)).allowed;

/// Whether content authenticated as coming from [userId]'s device
/// [deviceId] (bound to the v2 identity key [identityKey]; null when none
/// vouches for it) is accepted as theirs: the recipient rule applied to the
/// sender (recipient_policy.dart `senderVerdict`). Every receive path — v2
/// envelopes, Megolm sessions, Olm payloads, call room keys — goes through
/// this.
Future<SenderVerdict> senderVerdictFor(
  String viewerId,
  String userId,
  String deviceId,
  String? identityKey, {
  required bool listed,
  required SenderPin pin,
}) async {
  final decision = await _recipientDecision(viewerId, userId, [
    if (identityKey != null && identityKey.isNotEmpty)
      PolicyDevice(deviceId: deviceId, identityKey: identityKey),
  ]);
  return senderVerdict(
    allowed: decision.allowed,
    identity: decision.status,
    deviceId: deviceId,
    identityKey: identityKey,
    listed: listed,
    pin: pin,
  );
}

/// Thrown when a sender cannot be judged yet ([senderVerdictFor] said
/// wait): the content is kept and read again once this device's identity
/// state settles, never shown as the sender's before.
class SenderPendingException implements Exception {
  const SenderPendingException();

  @override
  String toString() => 'The sender of this content cannot be verified yet.';
}

Future<({Map<String, String>? allowed, IdentityStatus status})>
    _recipientDecision(
  String viewerId,
  String userId,
  List<PolicyDevice> devices,
) async {
  // No cross-signing provider running, or it failed: fail closed.
  var view = const IdentityView(IdentityStatus.unknown, {});
  final provider = _identityViewProvider;
  if (provider != null) {
    try {
      view = await provider(viewerId, userId);
    } catch (_) {
      view = const IdentityView(IdentityStatus.unknown, {});
    }
  }
  final pins = await _loadPins(userId);
  final verifiedPins = <String, PolicyKeys>{};
  var everVerified = false;
  for (final pin in pins.values) {
    if (pin.verifiedAt == null) continue;
    everVerified = true;
    if (pin.identityKey != null) {
      verifiedPins[pin.deviceId] =
          PolicyKeys(identityKey: pin.identityKey!, publicKey: pin.publicKey);
    }
  }
  final allowed = allowedDevices(
    strict: await isStrictModeEnabled(),
    identity: view.status,
    devices: devices,
    verifiedPins: verifiedPins,
    crossSigned: {
      for (final entry in view.crossSigned.entries)
        entry.key: PolicyKeys(
          identityKey: entry.value.identityKey,
          publicKey: entry.value.publicKey,
        ),
    },
    everVerified: everVerified,
    legacyAllowed: ApiClient.legacyClientsAdmitted,
  );
  return (allowed: allowed, status: view.status);
}

/// Notify listeners that [userId]'s verification changed.
void emitContactVerificationChange(String userId) =>
    _verificationChanges.add(userId);

/// Result of comparing a recipient's advertised devices with our pins.
class DeviceKeyDiff {
  const DeviceKeyDiff({
    required this.userId,
    required this.added,
    required this.changed,
    required this.trusted,
  });

  final String userId;

  /// Devices seen for the first time.
  final List<RecipientDeviceSnapshot> added;

  /// Pinned devices whose key no longer matches the pin (possible attack, or
  /// a legitimate key rotation the user should verify).
  final List<RecipientDeviceSnapshot> changed;

  /// Device ids whose current key matches a pin.
  final Set<String> trusted;

  bool get hasChanges => added.isNotEmpty || changed.isNotEmpty;
}

final StreamController<DeviceKeyDiff> _deviceChanges =
    StreamController<DeviceKeyDiff>.broadcast();

/// New / changed recipient devices, for UI warnings (mirrors the web's
/// `onRecipientDeviceChange`).
Stream<DeviceKeyDiff> get recipientDeviceChanges => _deviceChanges.stream;

/// Report a device change detected elsewhere (the v3 engine's Ed25519 pins).
void emitRecipientDeviceChange(DeviceKeyDiff diff) {
  if (!diff.hasChanges) return;
  bumpTrustGeneration();
  _deviceChanges.add(diff);
}

/// Reconcile the server's device list for [userId] against our pins — same
/// semantics as `reconcileRecipientDevices` in web/src/lib/messageDevicePins.ts.
///
/// New devices are pinned on first use when [autoPin] (default mode); a pinned
/// device whose key changed is never auto-re-pinned. Only devices in
/// `trusted` may receive messages in strict mode.
Future<DeviceKeyDiff> reconcileRecipientDevices(
  String userId,
  List<RecipientDeviceSnapshot> snapshots, {
  bool autoPin = true,
}) async {
  final pins = await _loadPins(userId);
  final crossSigned = await crossSignedTrust(userId);
  final added = <RecipientDeviceSnapshot>[];
  final changed = <RecipientDeviceSnapshot>[];
  final trusted = <String>{};
  var mutated = false;

  for (final snapshot in snapshots) {
    if (snapshot.deviceId.isEmpty) continue; // legacy keys are not pinnable
    final existing = pins[snapshot.deviceId];
    // Cross-signed under a verified identity: the owner vouched for this
    // device, so it is trusted (and pinned as verified) without a warning.
    final vouched = crossSigned[snapshot.deviceId];
    if (vouched != null &&
        vouched.identityKey == snapshot.identityKey &&
        vouched.publicKey == snapshot.publicKey) {
      if (existing?.verifiedAt == null || !existing!.sameKeys(snapshot)) {
        pins[snapshot.deviceId] = PinnedDevice(
          deviceId: snapshot.deviceId,
          publicKey: snapshot.publicKey,
          identityKey: snapshot.identityKey,
          firstSeenAt:
              existing?.firstSeenAt ?? DateTime.now().toUtc().toIso8601String(),
          verifiedAt: DateTime.now().toUtc().toIso8601String(),
        );
        mutated = true;
      }
      trusted.add(snapshot.deviceId);
      continue;
    }
    if (existing == null) {
      added.add(snapshot);
      if (autoPin) {
        pins[snapshot.deviceId] = PinnedDevice(
          deviceId: snapshot.deviceId,
          publicKey: snapshot.publicKey,
          identityKey: snapshot.identityKey,
          firstSeenAt: DateTime.now().toUtc().toIso8601String(),
        );
        trusted.add(snapshot.deviceId);
        mutated = true;
      }
      continue;
    }
    final identityChanged = existing.identityKey != null &&
        snapshot.identityKey != null &&
        existing.identityKey != snapshot.identityKey;
    final publicKeyChanged = existing.publicKey != snapshot.publicKey;
    if (identityChanged || publicKeyChanged) {
      changed.add(snapshot);
    } else {
      trusted.add(snapshot.deviceId);
    }
  }

  if (mutated) await _savePins(userId, pins);
  final diff = DeviceKeyDiff(
    userId: userId,
    added: added,
    changed: changed,
    trusted: trusted,
  );
  if (diff.hasChanges) _deviceChanges.add(diff);
  return diff;
}

const _strictModePrefix = 'synvora_e2ee_strict_mode:v2:';
const _unscopedStrictModeKey = 'synvora_e2ee_strict_mode';
final Map<String, bool> _strictModeCache = {};

/// Strict E2EE: only encrypt to devices the user explicitly verified (same
/// setting as the web's "Strict end-to-end encryption"). Per account.
Future<bool> isStrictModeEnabled() async {
  final viewer = E2eeViewer.current;
  final cached = _strictModeCache[viewer];
  if (cached != null) return cached;
  final value = await readViewerScoped(
          '$_strictModePrefix$viewer', _unscopedStrictModeKey) ==
      '1';
  _strictModeCache[viewer] = value;
  return value;
}

Future<void> setStrictModeEnabled(bool enabled) async {
  final viewer = E2eeViewer.current;
  _strictModeCache[viewer] = enabled;
  // Off is stored explicitly, so an unscoped "on" is never adopted later.
  await _storage.write(key: '$_strictModePrefix$viewer', value: enabled ? '1' : '0');
  bumpTrustGeneration();
}

final StreamController<String> _ownDeviceAdded = StreamController.broadcast();

/// Name of a device just added to the signed-in account from elsewhere
/// (gateway `DEVICE_ADDED`): the UI warns, so an unexpected one is noticed.
Stream<String> get ownDeviceAdded => _ownDeviceAdded.stream;

void emitOwnDeviceAdded(String deviceName) => _ownDeviceAdded.add(deviceName);

/// The pin of one recipient device, if any.
Future<PinnedDevice?> getPinnedDevice(String userId, String deviceId) async =>
    (await _loadPins(userId))[deviceId];

Future<List<PinnedDevice>> listPinnedDevices(String userId) async =>
    (await _loadPins(userId)).values.toList();

/// Explicitly accept a device's current key, clearing a "changed"/"new" flag.
/// An existing verification survives only if the key is unchanged.
Future<void> acceptRecipientDevice(
  String userId, {
  required String deviceId,
  required String publicKey,
  String? identityKey,
}) async {
  if (deviceId.isEmpty) return;
  final pins = await _loadPins(userId);
  final existing = pins[deviceId];
  final snapshot = RecipientDeviceSnapshot(
    deviceId: deviceId,
    publicKey: publicKey,
    identityKey: identityKey,
  );
  pins[deviceId] = PinnedDevice(
    deviceId: deviceId,
    publicKey: publicKey,
    identityKey: identityKey,
    firstSeenAt:
        existing?.firstSeenAt ?? DateTime.now().toUtc().toIso8601String(),
    verifiedAt: existing != null && existing.sameKeys(snapshot)
        ? existing.verifiedAt
        : null,
  );
  await _savePins(userId, pins);
  _verificationChanges.add(userId);
}

/// Remove a pin so the device must be re-accepted (revoke trust).
Future<void> unpinRecipientDevice(String userId, String deviceId) async {
  final pins = await _loadPins(userId);
  if (pins.remove(deviceId) == null) return;
  await _savePins(userId, pins);
  _verificationChanges.add(userId);
}

final StreamController<String> _verificationChanges =
    StreamController<String>.broadcast();

/// User ids whose verification changed on this device (badge refresh).
Stream<String> get contactVerificationChanges => _verificationChanges.stream;

/// Record every listed device of [userId] as verified (security code
/// matched). Mirrors `markContactVerified` in messageDevicePins.ts.
Future<void> markContactVerified(
  String userId,
  List<RecipientDeviceSnapshot> snapshots,
) async {
  final pins = await _loadPins(userId);
  final now = DateTime.now().toUtc().toIso8601String();
  for (final snapshot in snapshots) {
    // Same filter as the security code: only devices whose full key tuple
    // went into the compared code are marked verified.
    if (!isCodeDevice(
        snapshot.deviceId, snapshot.identityKey, snapshot.publicKey)) {
      continue;
    }
    final identityKey = snapshot.identityKey!;
    pins[snapshot.deviceId] = PinnedDevice(
      deviceId: snapshot.deviceId,
      publicKey: snapshot.publicKey,
      identityKey: identityKey,
      firstSeenAt: pins[snapshot.deviceId]?.firstSeenAt ?? now,
      verifiedAt: now,
    );
  }
  await _savePins(userId, pins);
  _verificationChanges.add(userId);
}

/// Drop the verification of every device of [userId]. In strict mode the
/// pins go too, since there a pin is what lets a device receive messages:
/// removing verification must also stop trusting the devices.
Future<void> clearContactVerification(String userId) async {
  if (await isStrictModeEnabled()) {
    await _savePins(userId, {});
    _verificationChanges.add(userId);
    return;
  }
  final pins = await _loadPins(userId);
  final cleared = pins.map((id, pin) => MapEntry(
        id,
        PinnedDevice(
          deviceId: pin.deviceId,
          publicKey: pin.publicKey,
          identityKey: pin.identityKey,
          firstSeenAt: pin.firstSeenAt,
        ),
      ));
  await _savePins(userId, cleared);
  _verificationChanges.add(userId);
}

enum ContactVerificationState { verified, unverified, changed, unavailable }

/// A device from the v3 (Olm) directory, as checked by the shared core.
class V3DeviceVoucher {
  const V3DeviceVoucher({
    required this.deviceId,
    required this.usable,
    this.vouchedBy,
  });

  final String deviceId;

  /// False when the core rejected the bundle (never encrypted to).
  final bool usable;

  /// The v2 identity key that validly signed the bundle, if any.
  final String? vouchedBy;
}

/// Whether [userId] is verified right now; same rules as
/// `contactVerificationState` in messageDevicePins.ts. Every key a message
/// could be encrypted to must be covered: every v2 row in [snapshots]
/// (legacy and incomplete ones included, with an empty device id) must be a
/// valid device whose exact keys were verified, and every usable v3 device
/// must be signed by the identity key of a verified device with the same id.
Future<ContactVerificationState> contactVerificationState(
  String userId,
  List<RecipientDeviceSnapshot> snapshots, {
  List<V3DeviceVoucher> v3Devices = const [],
}) async {
  final devices = snapshots
      .where((s) => isCodeDevice(s.deviceId, s.identityKey, s.publicKey))
      .toList();
  if (devices.isEmpty) return ContactVerificationState.unavailable;
  final pins = await _loadPins(userId);
  var everVerified = false;
  // A row that is not a valid device can never be in the code, so it blocks
  // the "verified" state.
  var allVerified = devices.length == snapshots.length;
  for (final device in devices) {
    final pin = pins[device.deviceId];
    if (pin?.verifiedAt != null) everVerified = true;
    if (pin == null || pin.verifiedAt == null || !pin.sameKeys(device)) {
      allVerified = false;
    }
  }
  for (final v3 in v3Devices) {
    if (!v3.usable) continue;
    final pin = pins[v3.deviceId];
    final current = devices.where((d) => d.deviceId == v3.deviceId).firstOrNull;
    if (pin == null ||
        pin.verifiedAt == null ||
        current == null ||
        !pin.sameKeys(current) ||
        v3.vouchedBy != pin.identityKey) {
      allVerified = false;
    }
  }
  if (allVerified) return ContactVerificationState.verified;
  return everVerified
      ? ContactVerificationState.changed
      : ContactVerificationState.unverified;
}

/// Human-comparable safety fingerprint of a device's Ed25519 identity key.
///
/// Must stay byte-for-byte identical to `deviceSafetyFingerprint` in
/// `web/src/lib/messageDevicePins.ts`: SHA-256 of the decoded key, first 30
/// bytes rendered as 6 groups of 5 decimal digits (each group mod 100000).
Future<String> deviceSafetyFingerprint(String identityKeyBase64) async {
  if (identityKeyBase64.isEmpty) return '—';
  final List<int> bytes;
  try {
    bytes = base64Decode(identityKeyBase64);
  } catch (_) {
    return '—';
  }
  final digest = await Hash.sha256.digestBytes(bytes);
  final groups = <String>[];
  for (var i = 0; i < 6; i += 1) {
    var value = 0;
    for (var j = 0; j < 5; j += 1) {
      value = (value * 256 + digest[i * 5 + j]) % 100000;
    }
    groups.add(value.toString().padLeft(5, '0'));
  }
  return groups.join(' ');
}
