import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:cryptography/cryptography.dart' as c;
import 'package:flutter/foundation.dart';

import '../network/api_client.dart';
import '../storage/device_identity_storage.dart';
import '../storage/e2ee_storage.dart';
import '../storage/secure_storage.dart';
import 'e2ee_v3/core_ffi.dart';
import 'e2ee_v3/v3_engine.dart';
import 'identity_sync.dart';
import 'message_device_pins.dart';
import 'recipient_policy.dart';
import 'stable_trust.dart' show TrustCommitLock;

/// Cross-signing for mobile (ADR 0003, option B) — the counterpart of
/// web/src/lib/e2ee/crossSigning.ts. One identity per account:
///
/// * master key: the account's identity; contacts verify it once (the v3
///   safety code is computed over master keys);
/// * self-signing key: signs each of the account's devices, so a verified
///   contact's new devices are trusted without comparing codes again;
/// * user-signing key: signs the master keys of contacts the user verified.
///
/// Trust starts from the master key this device *anchored*: one it created,
/// or confirmed by comparing a device-approval code with an approved device.
/// Everything the server lists is checked against that anchor by the shared
/// core (crates/synvora-e2ee `cross_signing`); this class only does
/// storage, networking and orchestration. The private keys live in the
/// platform keystore and travel only, over Olm, to a device the user just
/// approved.

const crossSigningSecretsKind = 'cross_signing_secrets';

/// To-device kind: a device waiting for the account's keys asks the
/// approved devices for them (empty payload).
const crossSigningSecretsRequestKind = 'cross_signing_secrets_request';

/// To-device kind: an approved device's view of the identity records
/// (version + hash). Same as web `IDENTITY_CHECKPOINT_KIND`.
const identityCheckpointKind = 'identity_records_checkpoint';

enum CrossSigningState {
  /// This device holds the account's keys and trusts them.
  ready,

  /// Approved by code comparison; waiting for the keys from the other device.
  waitingForKeys,

  /// The account has an identity this device does not trust yet.
  needsApproval,

  /// Not registered for encryption yet, or the server is unreachable.
  unavailable,
}

class CrossSigningStatus {
  const CrossSigningStatus(this.state, {this.master, this.changed = false});

  final CrossSigningState state;
  final String? master;

  /// [CrossSigningState.needsApproval] only: this device trusted a
  /// different identity before (reset elsewhere, or swapped by the server).
  final bool changed;

  static const unavailable = CrossSigningStatus(CrossSigningState.unavailable);

  // Value equality: setting the same status again does not notify (nor
  // move the trust generation, message_device_pins.dart).
  @override
  bool operator ==(Object other) =>
      other is CrossSigningStatus &&
      other.state == state &&
      other.master == master &&
      other.changed == changed;

  @override
  int get hashCode => Object.hash(state, master, changed);
}

/// A 60-digit code shown on two screens, plus its QR payload.
class ComparisonCode {
  const ComparisonCode(this.digits, this.qrPayload);

  factory ComparisonCode.fromJson(Map<String, dynamic> json) => ComparisonCode(
        [for (final group in json['digits'] as List) '$group'],
        json['qr_payload'] as String,
      );

  final List<String> digits;
  final String qrPayload;
}

/// One device of the account as the server lists it.
class ListedDevice {
  const ListedDevice({
    required this.deviceId,
    required this.identityKey,
    required this.messageKey,
  });

  final String deviceId;
  final String identityKey;
  final String messageKey;

  Map<String, dynamic> get signed => {
        'device_id': deviceId,
        'identity_key': identityKey,
        'message_key': messageKey,
      };
}

/// What a not yet approved device shows to be approved: the code, the
/// master key it covers, and the device list version it covers (null when
/// the account has none).
class ThisDeviceApproval {
  const ThisDeviceApproval(
      this.code, this.master, this.deviceList, this.approver, this.approvers);

  final ComparisonCode code;
  final String master;
  final ({int version, String hash})? deviceList;

  /// The device the user approves this one from (the code covers it), and
  /// the devices the list names to pick from. Null and empty without a
  /// device list.
  final ({String deviceId, String identityKey})? approver;
  final List<({String deviceId, String identityKey})> approvers;
}

/// Verification state of a contact through cross-signing, or the
/// per-device fallback.
enum ContactState {
  verified,
  unverified,
  changed,
  unavailable,
  untrustedDevice,

  /// Never verified, and the identity differs from the one first seen.
  identityChanged,
}

ContactState _fromLegacy(ContactVerificationState state) => switch (state) {
      ContactVerificationState.verified => ContactState.verified,
      ContactVerificationState.unverified => ContactState.unverified,
      ContactVerificationState.changed => ContactState.changed,
      ContactVerificationState.unavailable => ContactState.unavailable,
    };

class _Evaluation {
  const _Evaluation(this.report, this.entry, this.anchor, {this.listOk = true});

  final Map<String, dynamic> report;
  final Map<String, dynamic> entry;
  final String? anchor;

  /// False when the user's device list cannot be trusted (stale, invalid,
  /// or missing after one was seen): nothing about them is decided then.
  final bool listOk;

  String? get master => report['master_key'] as String?;
  bool get verified => report['verified'] == true;
  bool get previouslyVerified => report['previously_verified'] == true;
  bool get viewerReady => report['viewer_ready'] == true;

  List<Map<String, dynamic>> get devices => [
        for (final device in entry['devices'] as List? ?? const [])
          Map<String, dynamic>.from(device as Map),
      ];

  /// Listed devices the target's own identity signed, by id.
  Map<String, Map<String, dynamic>> get crossSigned {
    final listed = {for (final d in devices) '${d['device_id']}': d};
    return {
      for (final d in report['devices'] as List? ?? const [])
        if ((d as Map)['cross_signed'] == true &&
            listed.containsKey('${d['device_id']}'))
          '${d['device_id']}': listed['${d['device_id']}']!,
    };
  }
}

class CrossSigningService {
  CrossSigningService({
    required this.api,
    required this.userId,
    required this.deviceId,
  });

  final ApiClient api;
  final String userId;
  final String deviceId;

  static CrossSigningService? _active;

  static CrossSigningService? activeFor(String userId) =>
      _active?.userId == userId ? _active : null;

  /// This device just approved another one and handed it the account's
  /// keys: history goes to it next (history_transfer_flow.dart).
  static void Function(String userId, String deviceId, String identityKey)?
      onOwnDeviceApproved;

  /// The user confirmed this device's approval code.
  static void Function(String userId)? onThisDeviceConfirmed;

  /// Make this the signed-in account's service: registers the trust provider
  /// (strict mode, "new device" warnings) and the to-device handler.
  void activate() {
    _active = this;
    registerCrossSignedTrust(_crossSignedTrust);
    registerIdentityView(identityView);
    // As if the listings had reached _queryTtl: nothing about trust changed.
    registerIdentityViewExpiry((ids) => ids.forEach(_cache.remove));
    registerListedDeviceLookup(listedIdentityKey);
    revision.addListener(_announceIdentityChange);
    status.addListener(bumpTrustGeneration);
    E2eeV3Engine.toDeviceHandlers[crossSigningSecretsKind] = _onSecrets;
    E2eeV3Engine.toDeviceHandlers[crossSigningSecretsRequestKind] =
        _onSecretsRequest;
    E2eeV3Engine.toDeviceHandlers[identityCheckpointKind] = _onCheckpoint;
  }

  void _announceIdentityChange() {
    bumpTrustGeneration();
    identityStateChanges.value++;
  }

  static void deactivate() {
    _active?.revision.removeListener(_active!._announceIdentityChange);
    _active?.status.removeListener(bumpTrustGeneration);
    bumpTrustGeneration();
    _active?.dispose();
    _active = null;
    registerCrossSignedTrust(null);
    registerIdentityView(null);
    registerIdentityViewExpiry(null);
    registerListedDeviceLookup(null);
    E2eeV3Engine.toDeviceHandlers.remove(crossSigningSecretsKind);
    E2eeV3Engine.toDeviceHandlers.remove(crossSigningSecretsRequestKind);
    E2eeV3Engine.toDeviceHandlers.remove(identityCheckpointKind);
  }

  final ValueNotifier<CrossSigningStatus> status =
      ValueNotifier(CrossSigningStatus.unavailable);

  /// Bumped whenever the account's or a contact's cross-signing changes.
  final ValueNotifier<int> revision = ValueNotifier(0);

  static const _storage = appSecureStorage;
  static const _queryTtl = Duration(seconds: 30);

  String get _anchorKey => 'xsign_anchor:$userId';
  String get _secretsKey => 'xsign_secrets:$userId';
  String get _pendingKey => 'xsign_pending:$userId';

  E2eeCore? get _core => E2eeCore.instance;
  bool get isAvailable => _core != null;

  dynamic _call(String op, Map<String, dynamic> args) => _core!.call(op, args);

  /* ───────────────────────── directory ───────────────────────── */

  final Map<String, (DateTime, Map<String, dynamic>)> _cache = {};

  void invalidate([Iterable<String>? userIds]) {
    bumpTrustGeneration();
    if (userIds == null) {
      _cache.clear();
    } else {
      userIds.forEach(_cache.remove);
    }
  }

  Future<Map<String, Map<String, dynamic>>> _query(
    List<String> userIds, {
    bool force = false,
  }) async {
    final now = DateTime.now();
    final stale = userIds.toSet().where((id) {
      final cached = _cache[id];
      return force || cached == null || now.difference(cached.$1) > _queryTtl;
    }).toList();
    if (stale.isNotEmpty) {
      final users = await api.crossSigningQuery(stale);
      for (final id in stale) {
        final entry = users[id];
        _cache[id] = (
          now,
          entry is Map
              ? Map<String, dynamic>.from(entry)
              : {'keys': null, 'devices': [], 'signature': null},
        );
      }
    }
    return {
      for (final id in userIds)
        id: _cache[id]?.$2 ?? {'keys': null, 'devices': [], 'signature': null},
    };
  }

  /// The v2 identity key the server lists for [targetUserId]'s device
  /// [targetDeviceId], or null when it does not list it (refreshed once
  /// before saying so: a device linked a moment ago).
  Future<String?> listedIdentityKey(
    String targetUserId,
    String targetDeviceId,
  ) async {
    String? find(Map<String, dynamic> entry) {
      for (final d in (entry['devices'] as List? ?? const []).whereType<Map>()) {
        if ('${d['device_id']}' == targetDeviceId) return '${d['identity_key']}';
      }
      return null;
    }

    return find((await _query([targetUserId]))[targetUserId]!) ??
        find((await _query([targetUserId], force: true))[targetUserId]!);
  }

  /* ───────────────────────── this device ───────────────────────── */

  static final _ed25519 = c.Ed25519();

  Future<ListedDevice> _localDevice() async {
    final identity = await const DeviceIdentityStorage().ensureIdentity();
    final message =
        await const MessageE2eeStorage().readMessageIdentity(userId);
    return ListedDevice(
      deviceId: deviceId,
      identityKey: identity.publicKeyBase64,
      messageKey: message?.publicKeyBase64 ?? '',
    );
  }

  /// Sign with this device's v2 identity.
  Future<String> _signWithIdentity(String text) async {
    final identity = await const DeviceIdentityStorage().ensureIdentity();
    final pair = await _ed25519
        .newKeyPairFromSeed(base64Decode(identity.privateKeyBase64));
    final signature = await _ed25519.sign(utf8.encode(text), keyPair: pair);
    return base64Encode(signature.bytes);
  }

  void _setStatus(CrossSigningStatus next) {
    status.value = next;
    revision.value++;
  }

  /* ───────────────────────── setup ───────────────────────── */

  Future<CrossSigningStatus>? _ensuring;
  Future<CrossSigningStatus>? _queued;

  /// Bring this device's cross-signing up to date: create the account's
  /// identity if it has none, keep this device's signature and endorsement
  /// current, adopt keys sent by another device. A call made during a run
  /// gets one more run after it. Never throws.
  Future<CrossSigningStatus> ensure() {
    final running = _ensuring;
    if (running != null) {
      return _queued ??= running.then((_) {
        _queued = null;
        return ensure();
      });
    }
    final run = _doEnsure().catchError((Object error) {
      debugPrint('Cross-signing setup failed: $error');
      return status.value;
    }).whenComplete(() => _ensuring = null);
    _ensuring = run;
    return run;
  }

  Future<CrossSigningStatus> _doEnsure() async {
    if (!isAvailable) {
      _setStatus(CrossSigningStatus.unavailable);
      return status.value;
    }
    final local = await _localDevice();
    var entry = (await _query([userId], force: true))[userId]!;
    final anchor = await _storage.read(key: _anchorKey);
    var secrets = await _storage.read(key: _secretsKey);

    if (entry['keys'] == null) {
      final published = anchor != null && secrets != null
          ? await _publishKeys(local, secrets)
          : await _bootstrap(local);
      if (published != null) {
        _setStatus(
            CrossSigningStatus(CrossSigningState.ready, master: published));
        return status.value;
      }
      entry = (await _query([userId], force: true))[userId]!;
      secrets = await _storage.read(key: _secretsKey);
    }
    final keys = entry['keys'];
    if (keys is! Map) {
      _setStatus(CrossSigningStatus.unavailable);
      return status.value;
    }
    final master = keys['master_key'] as String;
    final anchored = await _storage.read(key: _anchorKey);
    if (anchored != master) {
      _setStatus(CrossSigningStatus(CrossSigningState.needsApproval,
          master: master, changed: anchored != null));
      return status.value;
    }
    if (secrets == null || !_secretsMatch(secrets, keys)) {
      if (!await _adoptPending(keys)) {
        _setStatus(CrossSigningStatus(CrossSigningState.waitingForKeys,
            master: master));
        _keepRequestingSecrets();
        return status.value;
      }
      secrets = await _storage.read(key: _secretsKey);
    }
    await _keepOwnDeviceSigned(
        local, Map<String, dynamic>.from(keys), entry, secrets!);
    // Signed fresh: a device approved or removed a moment ago is reflected.
    try {
      final fresh = (await _query([userId], force: true))[userId]!;
      await _keepDeviceListCurrent(
          Map<String, dynamic>.from(keys), fresh, secrets);
    } catch (_) {
      // Retried on the next run.
    }
    _setStatus(CrossSigningStatus(CrossSigningState.ready, master: master));
    unawaited(syncManifest());
    return status.value;
  }

  bool _secretsMatch(String secrets, Map keys) =>
      _call('xsign_secrets_match', {'secrets': secrets, 'public': keys}) ==
      true;

  Future<String?> _bootstrap(ListedDevice local) async {
    final generated = Map<String, dynamic>.from(
        _call('xsign_generate', {'user_id': userId}) as Map);
    final secrets = generated['secrets'] as String;
    final public = Map<String, dynamic>.from(generated['public'] as Map);
    // Persist first: keys that reach the server must never be lost here.
    await _storage.write(key: _secretsKey, value: secrets);
    await _storage.write(
        key: _anchorKey, value: public['master_key'] as String);
    final published = await _publishKeys(local, secrets);
    if (published == null) {
      await _storage.delete(key: _anchorKey);
      await _storage.delete(key: _secretsKey);
    }
    return published;
  }

  Future<String?> _publishKeys(
    ListedDevice local,
    String secrets, {
    Map<String, dynamic>? replace,
  }) async {
    final keys = Map<String, dynamic>.from(
        _call('xsign_public', {'user_id': userId, 'secrets': secrets}) as Map);
    final master = keys['master_key'] as String;
    final deviceSignature = _call('xsign_sign_device', {
      'user_id': userId,
      'secrets': secrets,
      'device': local.signed,
    }) as String;
    final endorsement =
        await _signWithIdentity(_call('xsign_endorsement_input', {
      'user_id': userId,
      'device_id': deviceId,
      'master': master,
    }) as String);
    try {
      await api.crossSigningUploadKeys({
        'keys': keys,
        'device_id': deviceId,
        'device_signature': deviceSignature,
        'endorsement': endorsement,
        if (replace != null) 'replace': replace,
      });
    } on ApiException catch (error) {
      if (error.statusCode == 409 && replace == null) return null;
      rethrow;
    }
    invalidate([userId]);
    return master;
  }

  Future<void> _keepOwnDeviceSigned(
    ListedDevice local,
    Map<String, dynamic> keys,
    Map<String, dynamic> entry,
    String secrets,
  ) async {
    final listed = (entry['devices'] as List? ?? const [])
        .whereType<Map>()
        .where((d) => '${d['device_id']}' == deviceId)
        .firstOrNull;
    // Sign only the keys this device really has, and only once the server
    // lists them (the message key upload may still be in flight).
    if (listed == null ||
        listed['identity_key'] != local.identityKey ||
        (listed['message_key'] ?? '') != local.messageKey) {
      return;
    }
    final report = Map<String, dynamic>.from(_call('xsign_evaluate', {
      'input': {
        'viewer_user_id': userId,
        'viewer_anchor': keys['master_key'],
        'viewer_keys': keys,
        'target_user_id': userId,
        'target_keys': keys,
        'devices': [listed],
      },
    }) as Map);
    final own = (report['devices'] as List).firstOrNull as Map?;
    var changed = false;
    if (own?['cross_signed'] != true) {
      await api.crossSigningSignDevice(
        deviceId,
        _call('xsign_sign_device', {
          'user_id': userId,
          'secrets': secrets,
          'device': local.signed,
        }) as String,
      );
      changed = true;
    }
    if (own?['endorses_master'] != true) {
      final master = keys['master_key'] as String;
      final endorsement =
          await _signWithIdentity(_call('xsign_endorsement_input', {
        'user_id': userId,
        'device_id': deviceId,
        'master': master,
      }) as String);
      await api.crossSigningEndorse(deviceId, master, endorsement);
      changed = true;
    }
    if (changed) invalidate([userId]);
  }

  Future<bool> _adoptPending(Map keys) async {
    final stored = await _storage.read(key: _pendingKey);
    if (stored == null) return false;
    String secrets;
    int manifestVersion;
    String? manifestHash;
    bool senderRestored;
    String senderDevice;
    String senderKey;
    ({int version, String hash})? senderList;
    try {
      final pending = Map<String, dynamic>.from(jsonDecode(stored) as Map);
      secrets = pending['secrets'] as String;
      senderDevice = pending['sender_device_id'] as String;
      senderKey = pending['sender_key'] as String;
      manifestVersion = (pending['manifest_version'] as num?)?.toInt() ?? 0;
      final hash = pending['manifest_hash'];
      manifestHash = _validHash(hash) ? hash as String : null;
      senderRestored = pending['sender_restored'] == true;
      senderList = _listPointFrom(pending['device_list']);
    } catch (_) {
      await _storage.delete(key: _pendingKey);
      return false;
    }
    if (!_secretsMatch(secrets, keys)) {
      // Not the private half of the identity this device trusts: drop them.
      await _storage.delete(key: _pendingKey);
      return false;
    }
    // Sent by a device that is (still) current in the account's device
    // list, with the key Olm authenticated: a removed device holding old
    // keys hands over nothing. Kept until the list can be checked.
    final sender = await _approvedOwnSenderEntry(senderDevice, senderKey);
    if (sender == null) return false;
    // From the device the user compared the code with, with the key
    // compared.
    final expected = await _expectedApprover();
    if (expected != null && !_sameEntry(expected, sender)) {
      await _storage.delete(key: _pendingKey);
      return false;
    }
    // And this device current in that list, through the version the sender
    // wrote when approving it: the history checked from the version its
    // approval code covered and through the sender's, so neither an older
    // one (from before a device was removed) nor another branch counts.
    if (!await _listedThrough(senderList)) return false;
    await _storage.write(key: _secretsKey, value: secrets);
    await _storage.delete(key: _expectedApproverKey);
    // The approving device's checkpoint: this device must reach that
    // version, with that content, before judging contacts.
    await _noteCheckpoint(manifestVersion, manifestHash,
        senderRestored: senderRestored);
    await _storage.delete(key: _pendingKey);
    return true;
  }

  /// The device the user compared this device's approval code with: the
  /// account keys, and the first checkpoints, are taken only from it.
  String get _expectedApproverKey => 'xsign_expected_approver:$userId';

  Future<Map?> _expectedApprover() async {
    final raw = await _storage.read(key: _expectedApproverKey);
    if (raw == null) return null;
    try {
      return jsonDecode(raw) as Map;
    } catch (_) {
      return null;
    }
  }

  /// Whether a payload from [sender] may come before the keys: from the
  /// expected approver when there is one.
  Future<bool> _fromExpectedApprover(String sender) async {
    final expected = await _expectedApprover();
    return expected == null || '${expected['device_id']}' == sender;
  }

  /// A device list version and hash, as sent with the keys.
  static ({int version, String hash})? _listPointFrom(Object? value) {
    if (value is! Map) return null;
    final version = value['version'];
    final hash = value['hash'];
    if (!_validVersion(version) || (version as int) < 1 || !_validHash(hash)) {
      return null;
    }
    return (version: version, hash: hash as String);
  }

  /// Whether this device is current, with its key, in the account's
  /// verified device list — a history that passes through [through] when
  /// given (the version the sender wrote when approving it, recorded as a
  /// required point first: a higher version alone proves nothing, it may be
  /// another branch).
  Future<bool> _listedThrough(({int version, String hash})? through) async {
    final entry = (await _query([userId], force: true))[userId]!;
    final keys = entry['keys'];
    if (keys is! Map) return false;
    if (through != null) {
      await _requireOwnListPoint('${keys['master_key']}', through);
    }
    final local = await _localDevice();
    final check = await _verifiedDeviceList(userId, entry);
    if (check['status'] == 'absent') {
      return through == null && ApiClient.level1PeersAdmitted;
    }
    if (check['status'] != 'current') return false;
    final own = {'device_id': deviceId, 'identity_key': local.identityKey};
    return ((check['list'] as Map)['devices'] as List)
        .whereType<Map>()
        .any((d) => _sameEntry(d, own));
  }

  /// The newest version of the account's device list as this device
  /// verified it, for an approval code; null when the account has none.
  /// Throws when the list cannot be trusted (no code can be compared).
  Future<
      ({
        int version,
        String hash,
        List<({String deviceId, String identityKey})> devices,
        ({String deviceId, String identityKey})? author
      })?> _approvalListPoint(Map<String, dynamic> entry) async {
    final check = await _verifiedDeviceList(userId, entry);
    if (check['status'] == 'current') {
      final list = check['list'] as Map;
      final author = list['author'];
      return (
        version: asIntSafe(list['version']),
        hash: check['hash'] as String,
        author: author is Map
            ? (
                deviceId: '${author['device_id']}',
                identityKey: '${author['identity_key']}'
              )
            : null,
        devices: [
          for (final d in (list['devices'] as List).whereType<Map>())
            (deviceId: '${d['device_id']}', identityKey: '${d['identity_key']}'),
        ],
      );
    }
    if (check['status'] == 'absent') return null;
    throw StateError(
        'Your device list could not be verified. Check your connection and try again.');
  }


  Future<void> _onSecrets(
    String senderUserId,
    String senderDeviceId,
    Object? content,
    String senderKey,
  ) async {
    // Only this account's own devices may hand over its keys; whether they
    // are the right ones is checked against the anchor before use, and the
    // sender against the device list (here when this device is anchored,
    // otherwise when it adopts them).
    if (senderUserId != userId || senderDeviceId == deviceId) return;
    // Only from the device the user compared the approval code with.
    if (!await _fromExpectedApprover(senderDeviceId)) return;
    if (content is! Map) return;
    final secrets = content['secrets'];
    if (secrets is! String || secrets.length > 4096) return;
    final version = content['manifest_version'];
    final manifestVersion = _validVersion(version) ? version as int : 0;
    final hash = content['manifest_hash'];
    final manifestHash = _validHash(hash) ? hash as String : null;
    // A version needs its hash (senders always send both).
    if (manifestVersion > 0 && manifestHash == null) return;
    // A sender itself restored from a backup (web) vouches for nothing.
    final senderRestored = content['restored'] == true;
    final anchored = await _storage.read(key: _anchorKey) != null;
    if (anchored) {
      final sender = await _approvedOwnSenderEntry(senderDeviceId, senderKey);
      final expected = await _expectedApprover();
      if (sender == null || (expected != null && !_sameEntry(expected, sender))) {
        return;
      }
    }
    if (await _storage.read(key: _secretsKey) == secrets) {
      // Keys this device already holds: the sender's records checkpoint
      // and device list version are what is new, from a device current in
      // the list. This device's list must pass through it.
      await _confirmOwnListPoint(_listPointFrom(content['device_list']));
      await _noteCheckpoint(manifestVersion, manifestHash,
          senderRestored: senderRestored);
      unawaited(syncManifest());
      return;
    }
    await _storage.write(
      key: _pendingKey,
      value: jsonEncode({
        'secrets': secrets,
        'manifest_version': manifestVersion,
        'manifest_hash': manifestHash,
        'sender_restored': senderRestored,
        'sender_device_id': senderDeviceId,
        'sender_key': senderKey,
        'device_list': switch (_listPointFrom(content['device_list'])) {
          null => null,
          final point => {'version': point.version, 'hash': point.hash},
        },
      }),
    );
    await ensure();
  }

  Future<void> _onCheckpoint(
    String senderUserId,
    String senderDeviceId,
    Object? content,
    String senderKey,
  ) async {
    if (senderUserId != userId || senderDeviceId == deviceId) return;
    // Until the keys arrive, only the device the user compared the code
    // with.
    if (!await _fromExpectedApprover(senderDeviceId)) return;
    if (content is! Map) return;
    final theirs = _checkpointFrom(content);
    if (theirs == null) return;
    // Only a device current in the account's device list speaks for its
    // records.
    final sender = await _approvedOwnSenderEntry(senderDeviceId, senderKey);
    if (sender == null) return;
    // Its device list version: this device's list must pass through it.
    await _confirmOwnListPoint(_listPointFrom(content['device_list']));
    final ack = _checkpointFrom(content['ack']);
    if (ack != null) _gossip.noteAck(senderDeviceId, checkpointTag(ack));
    await _noteCheckpoint(theirs.version, theirs.hash,
        senderRestored: content['restored'] == true);
    final synced = await syncManifest();
    final ours = await _currentCheckpoint();
    if (ours == null) return;
    // Acknowledge what was asked to be (with our checkpoint, so on a fork
    // the sender finds out too), and answer a device that is behind or
    // differs; answers ask for nothing, so the exchange ends.
    final differs = ours != theirs;
    if (content['needs_ack'] == true ||
        content['reply'] == true ||
        (synced && differs)) {
      await _sendCheckpointTo(sender, ours, needsAck: false, ack: theirs);
    }
  }

  /* ───────────────────────── approving devices ───────────────────────── */

  /// The code this (not yet approved) device shows: over the master key
  /// the server lists, this device's own keys and the newest device list
  /// version it verified (from its checkpoint, or from version 1). The
  /// approving device computes it over its own view, so the codes match
  /// only if the server showed both the same identity and the same list.
  Future<ThisDeviceApproval?> thisDeviceApprovalCode(
      {String? approverId}) async {
    final entry = (await _query([userId], force: true))[userId]!;
    final keys = entry['keys'];
    if (keys is! Map) return null;
    final master = keys['master_key'] as String;
    final deviceList = await _approvalListPoint(entry);
    final approvers = deviceList == null
        ? const <({String deviceId, String identityKey})>[]
        : [
            for (final d in deviceList.devices)
              if (d.deviceId != deviceId) d,
          ];
    // By default the device that wrote the newest list version: it runs an
    // app that computes this code (one from before device lists shows another).
    final author = deviceList?.author;
    final approver = deviceList == null
        ? null
        : approvers.where((d) => d.deviceId == approverId).firstOrNull ??
            approvers
                .where((d) =>
                    author != null &&
                    d.deviceId == author.deviceId &&
                    d.identityKey == author.identityKey)
                .firstOrNull ??
            approvers.firstOrNull;
    // A list naming no other device: nobody can approve this one.
    if (deviceList != null && approver == null) return null;
    final local = await _localDevice();
    final code = ComparisonCode.fromJson(Map<String, dynamic>.from(_call(
      'xsign_device_code',
      {
        'user_id': userId,
        'master': master,
        'device': local.signed,
        'device_list': deviceList?.hash,
        'approver': approver == null
            ? null
            : {
                'device_id': approver.deviceId,
                'identity_key': approver.identityKey,
              },
      },
    ) as Map));
    return ThisDeviceApproval(
      code,
      master,
      deviceList == null
          ? null
          : (version: deviceList.version, hash: deviceList.hash),
      approver,
      approvers,
    );
  }

  /// The user confirmed on this device that its code matches the approved
  /// device's: trust its master key from now on. The device list
  /// checkpoint already holds the version the code covered (verifying it
  /// stored it); it must still be that version or one that follows it.
  Future<CrossSigningStatus> confirmThisDeviceApproval(
      ThisDeviceApproval approval) async {
    final master = approval.master;
    final entry = (await _query([userId], force: true))[userId]!;
    final keys = entry['keys'];
    if (keys is! Map || keys['master_key'] != master) {
      throw StateError('The account identity changed. Start again.');
    }
    final check = await _verifiedDeviceList(userId, entry);
    final point = approval.deviceList;
    bool listKept;
    if (point == null) {
      listKept = check['status'] == 'absent';
    } else if (check['status'] != 'current') {
      listKept = false;
    } else {
      final version = ((check['list'] as Map)['version'] as num).toInt();
      listKept = version > point.version ||
          (version == point.version && check['hash'] == point.hash);
    }
    if (!listKept) throw StateError('Your device list changed. Start again.');
    if (point != null) await _requireOwnListPoint(master, point);
    // The keys, and the first checkpoints, only from the device the user
    // compared the code with.
    final approver = approval.approver;
    if (approver == null) {
      await _storage.delete(key: _expectedApproverKey);
    } else {
      await _storage.write(
        key: _expectedApproverKey,
        value: jsonEncode({
          'device_id': approver.deviceId,
          'identity_key': approver.identityKey,
        }),
      );
    }
    await _storage.write(key: _anchorKey, value: master);
    final stale = await _storage.read(key: _secretsKey);
    if (stale != null && !_secretsMatch(stale, keys)) {
      await _storage.delete(key: _secretsKey);
    }
    invalidate();
    onThisDeviceConfirmed?.call(userId);
    return ensure();
  }

  /// The account's devices its identity has not signed (this one excluded).
  Future<List<ListedDevice>> unapprovedOwnDevices() async {
    final anchor = await _storage.read(key: _anchorKey);
    final entry = (await _query([userId], force: true))[userId]!;
    final keys = entry['keys'];
    if (anchor == null || keys is! Map || keys['master_key'] != anchor) {
      return const [];
    }
    final report = Map<String, dynamic>.from(_call('xsign_evaluate', {
      'input': {
        'viewer_user_id': userId,
        'viewer_anchor': anchor,
        'viewer_keys': keys,
        'target_user_id': userId,
        'target_keys': keys,
        'devices': entry['devices'],
      },
    }) as Map);
    final signed = {
      for (final d in report['devices'] as List)
        if ((d as Map)['cross_signed'] == true) '${d['device_id']}',
    };
    // With a device list, approved means current in it (with that key).
    final list = await _ownDeviceList();
    bool approved(Map d) =>
        signed.contains('${d['device_id']}') &&
        (list == null ||
            (list['devices'] as List).cast<Map>().any((c) => _sameEntry(c, d)));
    return [
      for (final d in (entry['devices'] as List).whereType<Map>())
        if ('${d['device_id']}' != deviceId && !approved(d))
          ListedDevice(
            deviceId: '${d['device_id']}',
            identityKey: '${d['identity_key']}',
            messageKey: '${d['message_key'] ?? ''}',
          ),
    ];
  }

  /// The code an approved device shows for one of the account's devices:
  /// over the identity it anchored, that device's keys and the newest
  /// device list version it verified.
  Future<ComparisonCode> approvalCodeFor(ListedDevice device) async {
    final anchor = await _storage.read(key: _anchorKey);
    if (anchor == null) throw StateError('This device is not approved yet.');
    final entry = (await _query([userId], force: true))[userId]!;
    final keys = entry['keys'];
    if (keys is! Map || keys['master_key'] != anchor) {
      throw StateError('The account identity changed. Start again.');
    }
    final deviceList = await _approvalListPoint(entry);
    final local = await _localDevice();
    if (deviceList != null &&
        !deviceList.devices.any((d) =>
            d.deviceId == deviceId && d.identityKey == local.identityKey)) {
      throw StateError('This device cannot approve others yet.');
    }
    return ComparisonCode.fromJson(Map<String, dynamic>.from(_call(
      'xsign_device_code',
      {
        'user_id': userId,
        'master': anchor,
        'device': device.signed,
        'device_list': deviceList?.hash,
        // This device approves.
        'approver': deviceList == null
            ? null
            : {'device_id': deviceId, 'identity_key': local.identityKey},
      },
    ) as Map));
  }

  /// Approve one of the account's devices after the codes matched: sign it
  /// and send it the account's keys over Olm.
  Future<bool> approveOwnDevice(ListedDevice device) async {
    if (status.value.state != CrossSigningState.ready) {
      throw StateError('This device cannot approve others yet.');
    }
    final secrets = await _storage.read(key: _secretsKey);
    if (secrets == null) {
      throw StateError('This device cannot approve others yet.');
    }
    // The new device must not accept identity records older than ours: no
    // approval without records synced (and uploaded) right now.
    invalidateIdentityRecords();
    if (!await syncManifest()) {
      throw StateError(
          'Your identity records could not be synced. Check your connection and try again.');
    }
    await api.crossSigningSignDevice(
      device.deviceId,
      _call('xsign_sign_device', {
        'user_id': userId,
        'secrets': secrets,
        'device': device.signed,
      }) as String,
    );
    invalidate([userId]);
    // Approved means current in the device list: written by this device,
    // which is current in it (a signature alone makes no device current).
    // The keys go out only once the verified list names the device with
    // that key.
    await _addToOwnDeviceList(secrets, {
      'device_id': device.deviceId,
      'identity_key': device.identityKey,
    });
    final sent = await _sendSecretsTo(device.deviceId, device.identityKey);
    // A device approved right after it signed in may not have published its
    // v3 bundle yet: keep trying for a while (it also asks for them itself).
    if (sent) {
      onOwnDeviceApproved?.call(userId, device.deviceId, device.identityKey);
    } else {
      _retrySecretsTo(device);
    }
    revision.value++;
    return sent;
  }

  /// Attempts at writing the device list version that adds an approved
  /// device (another device may publish first: each conflict is retried on
  /// the new head).
  static const _deviceListAddAttempts = 3;

  /// Make [device] current in the account's device list, written by this
  /// device, and confirm it in the list as verified afterwards. Throws when
  /// it is not there: nothing may be sent to a device the list does not
  /// name.
  Future<void> _addToOwnDeviceList(
      String secrets, Map<String, dynamic> device) async {
    for (var attempt = 0;; attempt++) {
      final entry = (await _query([userId], force: true))[userId]!;
      final keys = entry['keys'];
      if (keys is! Map) break;
      final check = await _verifiedDeviceList(userId, entry);
      final current = check['status'] == 'current';
      if (current &&
          ((check['list'] as Map)['devices'] as List)
              .whereType<Map>()
              .any((c) => _sameEntry(c, device))) {
        return;
      }
      if (attempt == _deviceListAddAttempts) break;
      if (current) {
        await _publishDeviceList(
            Map<String, dynamic>.from(keys), secrets, check['list'] as Map,
            add: [device]);
      } else if (check['status'] == 'absent') {
        // No list yet: starting it lists every signed device, this one too.
        await _keepDeviceListCurrent(
            Map<String, dynamic>.from(keys), entry, secrets);
      } else {
        break;
      }
    }
    throw StateError(
        'The device list could not be updated. Check your connection and try again.');
  }

  /* ───────────────────────── delivering the keys ───────────────────────── */

  /// Waits between attempts to deliver the keys to a device that cannot
  /// receive them yet, or to ask for them.
  static const _secretsRetryDelays = [
    Duration(seconds: 2),
    Duration(seconds: 10),
    Duration(seconds: 30),
    Duration(minutes: 1),
    Duration(minutes: 2),
    Duration(minutes: 5),
  ];

  /// Send the account's keys over Olm to a device bound to [identityKey],
  /// the identity key the user compared (the send checks its v3 bundle is
  /// vouched by it). False when it cannot be reached yet.
  Future<bool> _sendSecretsTo(String targetDeviceId, String identityKey) async {
    final secrets = await _storage.read(key: _secretsKey);
    if (secrets == null) return false;
    final checkpoint = await _currentCheckpoint();
    try {
      // The device list as this device verified it, naming the receiver:
      // the receiver adopts the keys only once its own verified list is
      // that recent.
      final entry = (await _query([userId], force: true))[userId]!;
      final list = await _verifiedDeviceList(userId, entry);
      final target = {'device_id': targetDeviceId, 'identity_key': identityKey};
      final current = list['status'] == 'current';
      if (list['status'] != 'absent' &&
          (!current ||
              !((list['list'] as Map)['devices'] as List)
                  .whereType<Map>()
                  .any((d) => _sameEntry(d, target)))) {
        return false;
      }
      return await E2eeV3Engine.activeFor(userId)?.sendToOwnDevice(
            targetDeviceId,
            identityKey,
            crossSigningSecretsKind,
            {
              'secrets': secrets,
              'manifest_version': checkpoint?.version ?? 0,
              'manifest_hash': checkpoint?.hash,
              'restored': false,
              'device_list': current
                  ? {
                      'version': (list['list'] as Map)['version'],
                      'hash': list['hash'],
                    }
                  : null,
            },
          ) ??
          false;
    } catch (_) {
      return false;
    }
  }

  final Set<Timer> _secretsRetryTimers = {};

  /// Retry sending the keys to a device just approved, until it is
  /// reachable (its v3 bundle published and vouched by the compared
  /// identity key) or the attempts run out. In memory only: the device asks
  /// for them too.
  void _retrySecretsTo(ListedDevice device, [int attempt = 0]) {
    if (attempt >= _secretsRetryDelays.length) return;
    late final Timer timer;
    timer = Timer(_secretsRetryDelays[attempt], () async {
      _secretsRetryTimers.remove(timer);
      if (_active != this || status.value.state != CrossSigningState.ready) {
        return;
      }
      var sent = false;
      try {
        final approved = (await _approvedOwnDevices(force: true)).any((d) =>
            '${d['device_id']}' == device.deviceId &&
            '${d['identity_key']}' == device.identityKey);
        sent = approved &&
            await _sendSecretsTo(device.deviceId, device.identityKey);
      } catch (_) {}
      if (!sent) {
        _retrySecretsTo(device, attempt + 1);
      } else {
        onOwnDeviceApproved?.call(userId, device.deviceId, device.identityKey);
      }
    });
    _secretsRetryTimers.add(timer);
  }

  Timer? _secretsRequestTimer;
  int _secretsRequestAttempt = 0;

  bool get _waitingForKeys =>
      _active == this &&
      status.value.state == CrossSigningState.waitingForKeys;

  /// While this device is approved but has not received the account's
  /// keys, ask the approved devices for them, with backoff, until they
  /// arrive.
  void _keepRequestingSecrets() {
    if (_secretsRequestTimer != null) return;
    final delay = _secretsRetryDelays[
        min(_secretsRequestAttempt, _secretsRetryDelays.length - 1)];
    _secretsRequestTimer = Timer(delay, () async {
      _secretsRequestTimer = null;
      try {
        if (!_waitingForKeys) {
          _secretsRequestAttempt = 0;
          return;
        }
        _secretsRequestAttempt++;
        // Keys may be queued already.
        await E2eeV3Engine.activeFor(userId)?.processToDevice();
        if (!_waitingForKeys) {
          _secretsRequestAttempt = 0;
          return;
        }
        final engine = E2eeV3Engine.activeFor(userId);
        for (final d in await _approvedOwnDevices(force: true)) {
          await engine
              ?.sendToOwnDevice('${d['device_id']}', '${d['identity_key']}',
                  crossSigningSecretsRequestKind, const <String, dynamic>{})
              .catchError((Object _) => false);
        }
      } catch (_) {
        // Retried below.
      }
      if (_waitingForKeys) _keepRequestingSecrets();
    });
  }

  final Map<String, DateTime> _secretsAnsweredAt = {};

  Future<void> _onSecretsRequest(
    String senderUserId,
    String senderDeviceId,
    Object? content,
    String senderKey,
  ) async {
    if (senderUserId != userId || senderDeviceId == deviceId) return;
    if (status.value.state != CrossSigningState.ready) return;
    final last = _secretsAnsweredAt[senderDeviceId];
    if (last != null &&
        DateTime.now().difference(last) < const Duration(seconds: 20)) {
      return;
    }
    // Only to a device this account's identity approved after a code
    // comparison, whose v3 bundle that device identity vouches for.
    final device = await _approvedOwnSenderEntry(senderDeviceId, senderKey);
    if (device == null) return;
    _secretsAnsweredAt[senderDeviceId] = DateTime.now();
    // Like an approval: the device must not adopt records older than ours.
    if (!await syncManifest()) {
      _secretsAnsweredAt.remove(senderDeviceId);
      return;
    }
    await _sendSecretsTo(senderDeviceId, '${device['identity_key']}');
  }

  /// Replace the account's identity. Contacts see it as changed.
  Future<CrossSigningStatus> reset({
    String? currentPassword,
    String? totpCode,
  }) async {
    final local = await _localDevice();
    final generated = Map<String, dynamic>.from(
        _call('xsign_generate', {'user_id': userId}) as Map);
    final secrets = generated['secrets'] as String;
    await _publishKeys(local, secrets, replace: {
      if (currentPassword != null && currentPassword.isNotEmpty)
        'current_password': currentPassword,
      if (totpCode != null && totpCode.isNotEmpty) 'totp_code': totpCode,
    });
    await _storage.write(key: _secretsKey, value: secrets);
    await _storage.write(
        key: _anchorKey,
        value: (generated['public'] as Map)['master_key'] as String);
    await _storage.delete(key: _pendingKey);
    // The server dropped the manifest sealed with the old keys: re-seal this
    // device's records under the new ones.
    await _storage.write(key: _manifestFloorKey, value: '0');
    await _storage.write(key: _manifestDirtyKey, value: '1');
    // A new identity starts a new history (and clears a detected fork).
    await _storage.delete(key: _manifestHeadsKey);
    await _storage.delete(key: _manifestVerifiedKey);
    await _storage.delete(key: _manifestForkKey);
    await _storage.delete(key: _manifestPeerKey);
    await _storage.delete(key: _manifestStaleKey);
    _gossip.reset();
    invalidateIdentityRecords();
    invalidate();
    return ensure();
  }

  /* ───────────────────────── contacts ───────────────────────── */

  Future<_Evaluation> _evaluate(String targetId, {bool force = false}) async {
    final entries = await _query([userId, targetId], force: force);
    final self = entries[userId]!;
    final entry = entries[targetId]!;
    final anchor = await _storage.read(key: _anchorKey);
    final applied = await _applyDeviceList(targetId, entry);
    final report = Map<String, dynamic>.from(_call('xsign_evaluate', {
      'input': {
        'viewer_user_id': userId,
        'viewer_anchor': anchor,
        'viewer_keys': self['keys'],
        'target_user_id': targetId,
        'target_keys': entry['keys'],
        'devices': applied.devices,
        'viewer_signature': entry['signature'],
      },
    }) as Map);
    return _Evaluation(report, entry, anchor, listOk: applied.listOk);
  }

  /* ── device lists (synvora-e2ee `check_device_chain`) ──
   * The newest version of each user's device list this device verified,
   * kept whole with its hash, per (user, master key): later versions are
   * checked from it, so a fork or a rollback is noticed. Never moved back.
   * Same scheme as web/src/lib/e2ee/crossSigning.ts. */

  String _checkpointKey(String target, String master) =>
      'xsign_device_list_checkpoint:$userId:$target:$master';

  /// Bounds on fetching a device list history: pages of the server's size
  /// (500 versions), and the versions fetched for one check.
  static const _maxDeviceListFetch = 20000;

  /// Times a check is redone when the checkpoint moved meanwhile.
  static const _deviceListCheckAttempts = 3;

  Map<String, dynamic> _checkDeviceChain(
          Map keys, Map? checkpoint, Object? head, List<dynamic> chain) =>
      Map<String, dynamic>.from(_call('xsign_check_device_chain', {
        'keys': keys,
        'checkpoint': checkpoint,
        'head': head,
        'chain': chain,
      }) as Map);

  /// [head] checked from [checkpoint], fetching the versions in between
  /// page by page: each page is verified from the last one (a history of
  /// any length is checked within bounded memory), the last one against the
  /// served head.
  Future<Map<String, dynamic>> _checkFromCheckpoint(
      String target, Map keys, Map? checkpoint, Object? head) async {
    if (head is! Map ||
        (checkpoint != null &&
            asIntSafe(head['version']) <= asIntSafe(checkpoint['version']))) {
      return _checkDeviceChain(keys, checkpoint, head, const []);
    }
    final headVersion = asIntSafe(head['version']);
    var base = checkpoint;
    var fetched = 0;
    while (true) {
      final after = base == null ? 0 : asIntSafe(base['version']);
      final page = [
        for (final list in await api.crossSigningDeviceListChain(target, after))
          if (list is Map &&
              asIntSafe(list['version']) > after &&
              asIntSafe(list['version']) <= headVersion)
            list,
      ];
      final last = page.isEmpty ? null : page.last;
      // Pages are bounded in count and in bytes: keep going until the head.
      if (last == null || asIntSafe(last['version']) == headVersion) {
        // The whole rest of the history (or the server has no more of it).
        return _checkDeviceChain(keys, base, head, page);
      }
      fetched += page.length;
      if (fetched >= _maxDeviceListFetch) return const {'status': 'invalid'};
      final step = _checkDeviceChain(keys, base, last, page);
      if (step['status'] != 'current') return step;
      base = step['list'] as Map;
    }
  }

  Future<Map<String, dynamic>?> _readDeviceListCheckpoint(String slot) async {
    final raw = await _storage.read(key: slot);
    if (raw == null) return null;
    try {
      return Map<String, dynamic>.from(jsonDecode(raw) as Map);
    } catch (_) {
      return null;
    }
  }

  /// The user's device list as this device can trust it: the served head
  /// verified from the checkpoint (fetching the versions in between), and
  /// the checkpoint moved forward. `{status, list?, hash?}`.
  ///
  /// The result always holds against the checkpoint stored when it is
  /// returned: the check runs outside the trust commit lock (it fetches),
  /// and is redone when, inside it, the checkpoint is no longer the one it
  /// started from.
  Future<Map<String, dynamic>> _verifiedDeviceList(
    String target,
    Map<String, dynamic> entry,
  ) async {
    final keys = entry['keys'];
    if (keys is! Map) return const {'status': 'absent'};
    final slot = _checkpointKey(target, '${keys['master_key']}');
    final head = entry['device_list'];
    var checkpoint = await _readDeviceListCheckpoint(slot);
    for (var attempt = 0; attempt < _deviceListCheckAttempts; attempt++) {
      final check = await _checkFromCheckpoint(
          target, keys, checkpoint?['list'] as Map?, head);
      Map<String, dynamic>? moved;
      final consistent = await TrustCommitLock.run(() async {
        final stored = await _readDeviceListCheckpoint(slot);
        if (stored?['hash'] != checkpoint?['hash']) {
          moved = stored;
          return false;
        }
        // Forward only.
        final storedVersion = stored == null
            ? 0
            : asIntSafe((stored['list'] as Map?)?['version']);
        if (check['status'] == 'current' &&
            check['hash'] != stored?['hash'] &&
            storedVersion < asIntSafe((check['list'] as Map)['version'])) {
          await _storage.write(
            key: slot,
            value: jsonEncode({'list': check['list'], 'hash': check['hash']}),
          );
          bumpTrustGeneration();
        }
        return true;
      });
      if (consistent) {
        return target == userId && check['status'] == 'current'
            ? _enforceRequiredPoints(Map<String, dynamic>.from(keys), check)
            : check;
      }
      checkpoint = moved;
    }
    return const {'status': 'invalid'};
  }

  /* Own device list: points it must pass through. */

  /// Versions of this account's device list that another of its devices
  /// (authenticated over Olm, current in the list) vouched for: the
  /// verified history must pass through each — a higher version alone
  /// proves nothing, it may be another branch (one a removed device forked
  /// before its removal). Checked, and forgotten once proven.
  String _requiredPointsKey(String master) =>
      'xsign_device_list_required:$userId:$master';
  static const _maxRequiredPoints = 32;

  Future<List<({int version, String hash})>> _requiredPoints(
      String master) async {
    final raw = await _storage.read(key: _requiredPointsKey(master));
    if (raw == null) return const [];
    try {
      return [
        for (final item in jsonDecode(raw) as List)
          if (_listPointFrom(item) case final point?) point,
      ];
    } catch (_) {
      return const [];
    }
  }

  Future<void> _writeRequiredPoints(
      String master, List<({int version, String hash})> points) async {
    if (points.isEmpty) {
      await _storage.delete(key: _requiredPointsKey(master));
    } else {
      await _storage.write(
        key: _requiredPointsKey(master),
        value: jsonEncode([
          for (final p in points) {'version': p.version, 'hash': p.hash},
        ]),
      );
    }
  }

  Future<void> _requireOwnListPoint(
      String master, ({int version, String hash}) point) async {
    await TrustCommitLock.run(() async {
      final points = await _requiredPoints(master);
      if (points.contains(point)) return true;
      final next = [...points, point]
        ..sort((a, b) => b.version.compareTo(a.version));
      await _writeRequiredPoints(master, next.take(_maxRequiredPoints).toList());
      bumpTrustGeneration();
      return true;
    });
  }

  /// [check] (the verified head of this account's own list), unless it does
  /// not pass through a required point: `stale` when the point is newer
  /// than what the server shows, `fork` when the history does not hold it.
  Future<Map<String, dynamic>> _enforceRequiredPoints(
      Map<String, dynamic> keys, Map<String, dynamic> check) async {
    final master = '${keys['master_key']}';
    final points = await _requiredPoints(master);
    if (points.isEmpty) return check;
    final head = check['list'] as Map;
    final headVersion = asIntSafe(head['version']);
    for (final point in points) {
      if (point.version > headVersion) return const {'status': 'stale'};
      if (point.version == headVersion) {
        if (point.hash != check['hash']) return const {'status': 'fork'};
        continue;
      }
      // An older point: that version must be the one this history holds.
      final at = (await api.crossSigningDeviceListChain(
              userId, point.version - 1))
          .whereType<Map>()
          .where((list) => asIntSafe(list['version']) == point.version)
          .firstOrNull;
      if (at == null) return const {'status': 'invalid'};
      final own = _checkDeviceChain(keys, at, at, const []);
      if (own['status'] != 'current' || own['hash'] != point.hash) {
        return const {'status': 'fork'};
      }
      final onward = await _checkFromCheckpoint(userId, keys, at, head);
      if (onward['status'] != 'current' || onward['hash'] != check['hash']) {
        return const {'status': 'fork'};
      }
    }
    // All proven: they lie on the history the checkpoint now holds.
    await TrustCommitLock.run(() async {
      final now = await _requiredPoints(master);
      await _writeRequiredPoints(
          master, [for (final p in now) if (!points.contains(p)) p]);
      return true;
    });
    return check;
  }

  /// This account's own device list version, as this device verified it.
  Future<({int version, String hash})?> _ownListPoint() async {
    final entry = (await _query([userId]))[userId]!;
    if (entry['keys'] is! Map) return null;
    final check = await _verifiedDeviceList(userId, entry);
    if (check['status'] != 'current') return null;
    return (
      version: asIntSafe((check['list'] as Map)['version']),
      hash: check['hash'] as String,
    );
  }

  /// Another device of the account (authenticated, current in the list)
  /// vouched for [point]: this device's list must pass through it.
  Future<void> _confirmOwnListPoint(({int version, String hash})? point) async {
    if (point == null) return;
    final entry = (await _query([userId], force: true))[userId]!;
    final keys = entry['keys'];
    if (keys is! Map) return;
    await _requireOwnListPoint('${keys['master_key']}', point);
    await _verifiedDeviceList(userId, entry);
    invalidate([userId]);
  }

  static bool _sameEntry(Map a, Map b) =>
      '${a['device_id']}' == '${b['device_id']}' &&
      '${a['identity_key']}' == '${b['identity_key']}';

  /// The devices of [entry] its device list states as current, and whether
  /// the list could be trusted. A signed device the newest verified version
  /// does not name (with that exact key) is left out.
  Future<({List<dynamic> devices, bool listOk})> _applyDeviceList(
    String targetId,
    Map<String, dynamic> entry,
  ) async {
    final devices = (entry['devices'] as List?) ?? const [];
    if (entry['keys'] is! Map) return (devices: devices, listOk: true);
    final check = await _verifiedDeviceList(targetId, entry);
    if (check['status'] == 'current') {
      final current = ((check['list'] as Map)['devices'] as List).cast<Map>();
      return (
        devices: [
          for (final device in devices)
            if (device is Map && current.any((c) => _sameEntry(c, device)))
              device,
        ],
        listOk: true,
      );
    }
    // No list: an account whose apps do not publish one yet, accepted only
    // while such apps are admitted.
    if (check['status'] == 'absent' && ApiClient.level1PeersAdmitted) {
      return (devices: devices, listOk: true);
    }
    return (devices: const <dynamic>[], listOk: false);
  }

  /// Publish the next version of the account's device list, written and
  /// signed by this device (current in [parent], or starting the list).
  Future<bool> _publishDeviceList(
    Map<String, dynamic> keys,
    String secrets,
    Map? parent, {
    List<Map<String, dynamic>> add = const [],
    List<String> remove = const [],
  }) async {
    final local = await _localDevice();
    final body = _call('xsign_next_device_list', {
      'keys': keys,
      'parent': parent,
      'author': {'device_id': deviceId, 'identity_key': local.identityKey},
      'add': add,
      'remove': remove,
    });
    if (body is! Map) return false;
    final input =
        _call('xsign_device_list_input', {'keys': keys, 'body': body}) as String;
    final list = Map<String, dynamic>.from(_call('xsign_sign_device_list', {
      'user_id': userId,
      'secrets': secrets,
      'body': body,
      'author_signature': await _signWithIdentity(input),
    }) as Map);
    try {
      await api.crossSigningPutDeviceList(list);
    } on ApiException catch (error) {
      if (error.statusCode == 409) return false;
      rethrow;
    }
    invalidate([userId]);
    return true;
  }

  /// Keep the account's device list current, from a device holding its
  /// keys: start it (with the devices its identity signed) when there is
  /// none, and revoke the devices the server no longer lists. Devices are
  /// added only by an explicit approval ([approveOwnDevice]): a device
  /// holding the account keys can sign any device, so a signature alone does
  /// not make one current.
  Future<void> _keepDeviceListCurrent(
    Map<String, dynamic> keys,
    Map<String, dynamic> entry,
    String secrets,
  ) async {
    final local = await _localDevice();
    final own = {'device_id': deviceId, 'identity_key': local.identityKey};
    final check = await _verifiedDeviceList(userId, entry);
    final listed = (entry['devices'] as List? ?? const []).whereType<Map>();
    if (check['status'] == 'absent') {
      final report = Map<String, dynamic>.from(_call('xsign_evaluate', {
        'input': {
          'viewer_user_id': userId,
          'viewer_anchor': keys['master_key'],
          'viewer_keys': keys,
          'target_user_id': userId,
          'target_keys': keys,
          'devices': entry['devices'] ?? const [],
        },
      }) as Map);
      final signedIds = {
        for (final row in report['devices'] as List)
          if ((row as Map)['cross_signed'] == true) '${row['device_id']}',
      };
      final signed = [
        for (final device in listed)
          if (signedIds.contains('${device['device_id']}'))
            {
              'device_id': '${device['device_id']}',
              'identity_key': '${device['identity_key']}',
            },
      ];
      if (!signed.any((d) => _sameEntry(d, own))) return;
      await _publishDeviceList(keys, secrets, null, add: signed);
      return;
    }
    if (check['status'] != 'current') return;
    final list = check['list'] as Map;
    final current = (list['devices'] as List).cast<Map>();
    if (!current.any((d) => _sameEntry(d, own))) return;
    final listedIds = {for (final d in listed) '${d['device_id']}'};
    final remove = [
      for (final d in current)
        if (!listedIds.contains('${d['device_id']}')) '${d['device_id']}',
    ];
    if (remove.isEmpty) return;
    await _publishDeviceList(keys, secrets, list, remove: remove);
  }

  /// The account's verified device list, or null when there is none to
  /// trust.
  Future<Map?> _ownDeviceList() async {
    final entry = (await _query([userId], force: true))[userId]!;
    final check = await _verifiedDeviceList(userId, entry);
    return check['status'] == 'current' ? check['list'] as Map : null;
  }

  /* ── identity records (synvora-e2ee `identity_records`) ──
   * Per contact: the master key the user verified, the one first seen, or a
   * removed verification, with when. Kept in a manifest shared by the
   * account's approved devices: sealed with a key only they hold, versioned
   * against rollback (uploads signed by an approved device, one version at
   * a time), merged entry by entry. Same scheme as
   * web/src/lib/e2ee/crossSigning.ts. */

  String get _manifestKey => 'xsign_manifest:$userId';
  String get _manifestFloorKey => 'xsign_manifest_floor:$userId';
  String get _manifestDirtyKey => 'xsign_manifest_dirty:$userId';

  /// The last manifest version this device verified (through the chain, or
  /// its own upload), with the hash of its sealed text: where the next chain
  /// check starts, and the checkpoint it tells its other devices.
  String get _manifestVerifiedKey => 'xsign_manifest_verified:$userId';

  /// Every manifest version this device knows of (verified, or vouched for
  /// by another approved device), with the SHA-256 of its sealed text. Two
  /// different texts under one version mean the server showed devices
  /// different histories (a fork).
  String get _manifestHeadsKey => 'xsign_manifest_heads:$userId';

  /// Set once a fork was seen: every contact stays restricted until the
  /// identity is reset.
  String get _manifestForkKey => 'xsign_manifest_fork:$userId';

  /// The most recent checkpoint an established device (not itself restored
  /// from a backup) vouched for: where a device too far behind re-anchors.
  String get _manifestPeerKey => 'xsign_manifest_peer:$userId';

  /// Set when the server no longer keeps the link from this device's last
  /// verified version: contacts stay restricted until the user realigns.
  String get _manifestStaleKey => 'xsign_manifest_stale:$userId';
  static const _maxHeads = 1024;

  static bool _validVersion(Object? value) =>
      value is int && value >= 0 && value <= 9007199254740991;

  static bool _validHash(Object? value) =>
      value is String && RegExp(r'^[0-9a-f]{64}$').hasMatch(value);

  static Checkpoint? _checkpointFrom(Object? value) {
    if (value is! Map) return null;
    final version = value['version'];
    final hash = value['hash'];
    if (!_validVersion(version) || version == 0 || !_validHash(hash)) {
      return null;
    }
    return (version: version as int, hash: hash as String);
  }

  static Future<String> _sealedHash(String sealed) async {
    final digest = await c.Sha256().hash(utf8.encode(sealed));
    return digest.bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }

  Future<Map<String, String>> _heads() async {
    final raw = await _storage.read(key: _manifestHeadsKey);
    if (raw == null) return {};
    try {
      return Map<String, String>.from(jsonDecode(raw) as Map);
    } catch (_) {
      return {};
    }
  }

  /// Remember [hash] as the content of [version]. False (and the account is
  /// marked forked) when another content was already known for it.
  Future<bool> _rememberHead(int version, String hash) async {
    final heads = await _heads();
    final known = heads['$version'];
    if (known == hash) return true;
    if (known != null) {
      await _markForked();
      return false;
    }
    heads['$version'] = hash;
    final versions = heads.keys.map(int.parse).toList()
      ..sort((a, b) => b.compareTo(a));
    for (final old in versions.skip(_maxHeads)) {
      heads.remove('$old');
    }
    await _storage.write(key: _manifestHeadsKey, value: jsonEncode(heads));
    return true;
  }

  Future<void> _markForked() async {
    debugPrint(
        'Identity records: the server showed this account two different histories');
    await _storage.write(key: _manifestForkKey, value: '1');
    invalidateIdentityRecords();
    revision.value++;
  }

  /// Whether the server was caught showing this account's devices different
  /// identity records. Contacts stay restricted until the identity is reset.
  Future<bool> identityRecordsForked() async =>
      await _storage.read(key: _manifestForkKey) == '1';

  /// Whether this device was offline so long that the server no longer
  /// keeps the link from its records ([realignIdentityRecords]).
  Future<bool> identityRecordsStale() async =>
      await _storage.read(key: _manifestStaleKey) == '1';

  /// The user chose to realign this (stale) device with their other
  /// devices: it continues from the latest checkpoint an established device
  /// vouched for. Decisions known only to this device may be lost, and
  /// divergence before that point is not checked — hence explicit only.
  Future<void> realignIdentityRecords() async {
    final target = await _withManifestLock(() async {
      final remote = await api.crossSigningGetManifest();
      final verified = await _currentCheckpoint();
      final first = await api.crossSigningManifestChain(verified?.version ?? 0);
      final remoteVersion = remote?['version'];
      final oldest = first['oldest'];
      final chosen = realignTarget(
        verified: verified,
        remoteVersion: _validVersion(remoteVersion) ? remoteVersion as int : 0,
        oldest: _validVersion(oldest) ? oldest as int : null,
        peer: await _peerCheckpoint(),
      );
      if (chosen == null) return null;
      await _saveVerified(chosen);
      await _storage.delete(key: _manifestStaleKey);
      return chosen;
    });
    if (target == null) {
      throw StateError(
          'None of your other devices has reported its records yet. Open Synvora on one of them and try again.');
    }
    invalidateIdentityRecords();
    if (!await syncManifest()) {
      throw StateError(
          'Your identity records could not be synced. Check your connection and try again.');
    }
  }

  /// The records version this device verified, with its content hash.
  Future<Checkpoint?> _currentCheckpoint() async {
    final raw = await _storage.read(key: _manifestVerifiedKey);
    if (raw == null) return null;
    try {
      return _checkpointFrom(jsonDecode(raw));
    } catch (_) {
      return null;
    }
  }

  Future<Checkpoint?> _peerCheckpoint() async {
    final raw = await _storage.read(key: _manifestPeerKey);
    if (raw == null) return null;
    try {
      return _checkpointFrom(jsonDecode(raw));
    } catch (_) {
      return null;
    }
  }

  Future<void> _saveVerified(Checkpoint checkpoint) => _storage.write(
        key: _manifestVerifiedKey,
        value: jsonEncode(
            {'version': checkpoint.version, 'hash': checkpoint.hash}),
      );

  /// A checkpoint another approved device vouched for (or handed over with
  /// an approval): never accept an older manifest, nor a history that does
  /// not pass through it. One this device cannot compare vouches for
  /// nothing.
  Future<void> _noteCheckpoint(int version, String? hash,
      {bool senderRestored = false}) async {
    // Without a hash a version vouches for nothing: it could only raise the
    // floor past every real version and lock this device out of its records.
    if (!_validVersion(version) || version == 0 || !_validHash(hash)) return;
    await _withManifestLock(() async {
      final floor = await _manifestFloor();
      final verified = await _currentCheckpoint();
      final known = (await _heads())['$version'];
      if (!checkpointComparable(version, verified?.version ?? 0, known)) {
        return;
      }
      if (!await _rememberHead(version, hash!)) return;
      final next = vouchedPeer(await _peerCheckpoint(),
          (version: version, hash: hash), senderRestored);
      if (next != null) {
        await _storage.write(
          key: _manifestPeerKey,
          value: jsonEncode({'version': next.version, 'hash': next.hash}),
        );
      }
      if (version > floor) {
        await _storage.write(key: _manifestFloorKey, value: '$version');
      }
    });
    invalidateIdentityRecords();
  }

  /// The account's other devices its identity approved (see
  /// [_approvedOwnDevices]), e.g. where history may be sent.
  Future<List<ListedDevice>> approvedOwnDevices() async => [
        for (final d in await _approvedOwnDevices(force: true))
          ListedDevice(
            deviceId: '${d['device_id']}',
            identityKey: '${d['identity_key']}',
            messageKey: '${d['message_key']}',
          ),
      ];

  /// This account's devices (other than this one) its identity — the one
  /// this device anchored — approved, each with a v3 bundle signed by the
  /// approved device identity (the bundle Olm authenticates it against).
  Future<List<Map>> _approvedOwnDevices({bool force = false}) async {
    final anchor = await _storage.read(key: _anchorKey);
    final entry = (await _query([userId], force: force))[userId]!;
    final keys = entry['keys'];
    if (anchor == null || keys is! Map || keys['master_key'] != anchor) {
      return const [];
    }
    final report = Map<String, dynamic>.from(_call('xsign_evaluate', {
      'input': {
        'viewer_user_id': userId,
        'viewer_anchor': anchor,
        'viewer_keys': keys,
        'target_user_id': userId,
        'target_keys': keys,
        'devices': entry['devices'],
      },
    }) as Map);
    final signed = {
      for (final d in (report['devices'] as List).whereType<Map>())
        if (d['cross_signed'] == true) '${d['device_id']}',
    };
    // Current in the verified device list, with that key: a removed device
    // keeps its signature, but is never sent keys nor heard as this account.
    final applied = await _applyDeviceList(userId, entry);
    if (!applied.listOk) return const [];
    final engine = E2eeV3Engine.activeFor(userId);
    final approved = <Map>[];
    for (final d in applied.devices.whereType<Map>()) {
      final id = '${d['device_id']}';
      if (id == deviceId || !signed.contains(id) || engine == null) continue;
      if (await engine.vouchingIdentity(userId, id) == '${d['identity_key']}') {
        approved.add(d);
      }
    }
    return approved;
  }

  /// The approved own device (see [_approvedOwnDevices]) that sent a
  /// to-device payload Olm authenticated against [senderKey]: its current v3
  /// bundle must be that key, vouched for by the identity key the device
  /// list names. Null for anything else, a removed device included.
  Future<Map?> _approvedOwnSenderEntry(
      String senderDeviceId, String senderKey) async {
    final device = (await _approvedOwnDevices(force: true))
        .where((d) => '${d['device_id']}' == senderDeviceId)
        .firstOrNull;
    final engine = E2eeV3Engine.activeFor(userId);
    if (device == null || engine == null) return null;
    final bundle = await engine.currentBundleKey(userId, senderDeviceId);
    return bundle != null &&
            bundle.ed25519 == senderKey &&
            bundle.vouchedBy == '${device['identity_key']}'
        ? device
        : null;
  }

  /// [_approvedOwnSenderEntry], for other modules (history transfer).
  Future<ListedDevice?> approvedOwnSender(
      String senderDeviceId, String senderKey) async {
    final d = await _approvedOwnSenderEntry(senderDeviceId, senderKey);
    return d == null
        ? null
        : ListedDevice(
            deviceId: '${d['device_id']}',
            identityKey: '${d['identity_key']}',
            messageKey: '${d['message_key']}',
          );
  }

  Future<bool> _sendCheckpointTo(
    Map device,
    Checkpoint checkpoint, {
    required bool needsAck,
    Checkpoint? ack,
  }) async {
    try {
      final list = await _ownListPoint().catchError((Object _) => null);
      return await E2eeV3Engine.activeFor(userId)?.sendToOwnDevice(
            '${device['device_id']}',
            '${device['identity_key']}',
            identityCheckpointKind,
            {
              'version': checkpoint.version,
              'hash': checkpoint.hash,
              if (list != null)
                'device_list': {'version': list.version, 'hash': list.hash},
              'reply': false,
              // This app has no backup restore: always established.
              'restored': false,
              'needs_ack': needsAck,
              if (ack != null) 'ack': {'version': ack.version, 'hash': ack.hash},
            },
          ) ??
          false;
    } catch (_) {
      return false;
    }
  }

  final CheckpointGossip _gossip = CheckpointGossip();
  Timer? _gossipTimer;

  /// Tell the account's other approved devices which records version this
  /// device verified (Olm: the server can neither read nor forge it), until
  /// each acknowledges it — retried with backoff, so dropping the first
  /// copies does not stop two devices from comparing histories.
  Future<void> _broadcastCheckpoint() async {
    final checkpoint = await _currentCheckpoint();
    if (checkpoint == null || _active != this) return;
    _gossip.setCheckpoint(checkpointTag(checkpoint));
    final devices = await _approvedOwnDevices();
    final ids = [for (final d in devices) '${d['device_id']}'];
    for (final id in _gossip.due(ids)) {
      _gossip.noteSent(id);
      await _sendCheckpointTo(
        devices.firstWhere((d) => '${d['device_id']}' == id),
        checkpoint,
        needsAck: true,
      );
    }
    _gossipTimer?.cancel();
    _gossipTimer = null;
    final wait = _gossip.nextRetryIn(ids);
    if (wait != null) {
      _gossipTimer = Timer(
        wait < const Duration(seconds: 1) ? const Duration(seconds: 1) : wait,
        () => unawaited(_broadcastCheckpoint().catchError((Object _) {})),
      );
    }
  }

  /// Stop retrying deliveries (sign-out).
  void dispose() {
    _gossipTimer?.cancel();
    _gossipTimer = null;
    _secretsRequestTimer?.cancel();
    _secretsRequestTimer = null;
    for (final timer in _secretsRetryTimers) {
      timer.cancel();
    }
    _secretsRetryTimers.clear();
    _gossip.reset();
  }

  /// Whether the records were synced since the last event that may have
  /// changed them (account events, reconnects, checkpoints). Never kept
  /// across launches.
  final RecordsFreshness _freshness = RecordsFreshness();

  /// Forget that the records are fresh: the next judgement waits for a new
  /// sync, and a sync already running cannot count as that one.
  void invalidateIdentityRecords() {
    bumpTrustGeneration();
    _freshness.invalidate();
  }

  Future<int> _manifestFloor() async =>
      int.tryParse(await _storage.read(key: _manifestFloorKey) ?? '') ?? 0;

  Future<Map<String, dynamic>> _loadManifest() async {
    final raw = await _storage.read(key: _manifestKey);
    if (raw != null) {
      try {
        return Map<String, dynamic>.from(jsonDecode(raw) as Map);
      } catch (_) {}
    }
    return {
      'v': 1,
      'user_id': userId,
      'version': 0,
      'parent': null,
      'entries': {}
    };
  }

  Future<void> _saveManifest(Map<String, dynamic> manifest) =>
      _storage.write(key: _manifestKey, value: jsonEncode(manifest));

  Future<Map?> _entry(String target) async =>
      ((await _loadManifest())['entries'] as Map)[target] as Map?;

  /// Write a decision on top of the record last synced: it carries the next
  /// revision of this contact's record (clocks never decide merges).
  Future<Map<String, dynamic>> _putEntry(
      String target, String master, String state) async {
    final manifest = await _loadManifest();
    final entries = Map<String, dynamic>.from(manifest['entries'] as Map);
    final written = <String, dynamic>{
      'master': master,
      'state': state,
      'rev': nextRecordRev(entries[target] as Map?),
      'at': DateTime.now().millisecondsSinceEpoch,
    };
    entries[target] = written;
    manifest['entries'] = entries;
    await _saveManifest(manifest);
    await _storage.write(key: _manifestDirtyKey, value: '1');
    return written;
  }

  /// Every read-modify-write of the records runs in this queue, so a change
  /// made while a sync is running is never lost.
  Future<void> _manifestQueue = Future.value();

  Future<T> _withManifestLock<T>(Future<T> Function() body) {
    final completer = Completer<T>();
    _manifestQueue = _manifestQueue.then((_) async {
      try {
        completer.complete(await body());
      } catch (error, stack) {
        completer.completeError(error, stack);
      }
    });
    return completer.future;
  }

  Future<bool> _syncLocked() async {
    try {
      return await _doSyncManifest();
    } catch (error) {
      debugPrint('Identity records sync failed: $error');
      return false;
    }
  }

  /// Record a decision of the user (verified, removed, accepted) and upload
  /// it. Throws when it could not be uploaded: it stays on this device and
  /// is retried, but the user must know their other devices lack it.
  Future<void> _recordDecision(
      String target, String master, String state) async {
    final outcome = await _withManifestLock(() async {
      await _syncLocked();
      final written = await _putEntry(target, master, state);
      if (!await _syncLocked()) return 'not_uploaded';
      return decisionKept(written, await _entry(target)) ? 'kept' : 'overridden';
    });
    if (outcome == 'not_uploaded') {
      throw StateError(
          'Saved on this device, but your other devices could not be updated. Try again when online.');
    }
    if (outcome == 'overridden') {
      throw StateError(
          'Another of your devices changed this contact at the same time. Check it and try again.');
    }
  }

  /// The record for [target], creating a first-sight one for [master] when
  /// there is none — decided under the lock, against records synced just
  /// now, and only once uploaded (two devices cannot each take a different
  /// identity as "first seen"). Null when that cannot be done.
  Future<Map?> _recordOrFirstSight(String target, String master) {
    return _withManifestLock(() async {
      if (!await _syncLocked()) return null;
      final existing = await _entry(target);
      if (existing != null) return existing;
      await _putEntry(target, master, 'seen');
      if (!await _syncLocked()) return null;
      return _entry(target);
    });
  }

  Future<bool>? _queuedSync;

  /// Bring this device's records and the account's manifest in step. True
  /// once synced; false when this device cannot (not approved, server
  /// unreachable, or a manifest it must refuse).
  Future<bool> syncManifest() {
    return _queuedSync ??= _withManifestLock(() {
      _queuedSync = null;
      return _syncLocked();
    });
  }

  /// Verify the chain from the last version this device verified (or, when
  /// that is out of reach, from a checkpoint an established device vouched
  /// for) to the server's head, a page at a time: at most
  /// [maxChainDistance] versions, nothing held beyond the current page.
  /// Null on any gap, graft, or a chain the server does not provide.
  Future<({Checkpoint checkpoint, Map<String, dynamic> manifest})?>
      _followChain(String secrets, Checkpoint? verified, int remoteVersion,
          String remoteSealed) async {
    final first = await api.crossSigningManifestChain(verified?.version ?? 0);
    final oldest = first['oldest'];
    final peer = await _peerCheckpoint();
    final plan = planChain(
      verified: verified,
      remoteVersion: remoteVersion,
      oldest: _validVersion(oldest) ? oldest as int : null,
      peer: peer,
    );
    if (plan is StaleChain) {
      // The link from this device's history is no longer kept: stay
      // restricted until the user explicitly realigns (never silently adopt
      // another device's checkpoint — that could hide a fork).
      if (!await identityRecordsStale()) {
        await _storage.write(key: _manifestStaleKey, value: '1');
        revision.value++;
      }
      return null;
    }
    if (plan is! FollowChain) return null;
    await _storage.delete(key: _manifestStaleKey);
    var anchor = switch (plan.from) {
      ChainFrom.verified => verified,
      ChainFrom.peer => peer,
      ChainFrom.genesis => null,
    };
    if (anchor != null && anchor.version == remoteVersion) {
      // Re-anchored on a checkpoint at the server's head: same text or fork.
      if (await _sealedHash(remoteSealed) != anchor.hash) {
        await _markForked();
        return null;
      }
      return (
        checkpoint: anchor,
        manifest: Map<String, dynamic>.from(_call('manifest_open', {
          'secrets': secrets,
          'user_id': userId,
          'sealed': remoteSealed,
        }) as Map),
      );
    }
    List pageOf(Map body) => body['manifests'] as List? ?? const [];
    var page = plan.from == ChainFrom.peer
        ? pageOf(await api.crossSigningManifestChain(anchor!.version))
        : pageOf(first);
    Map<String, dynamic> manifest;
    String lastSealed;
    while (true) {
      final from = anchor?.version ?? 0;
      final sealedPage = <String>[];
      for (final item in page.whereType<Map>()) {
        final version = item['version'];
        final text = item['sealed'];
        if (version is int && version > remoteVersion) break;
        if (version != from + sealedPage.length + 1 || text is! String) {
          return null;
        }
        sealedPage.add(text);
      }
      if (sealedPage.isEmpty) return null;
      Map result;
      try {
        result = _call('manifest_verify_chain', {
          'secrets': secrets,
          'user_id': userId,
          'anchor': anchor == null
              ? null
              : {'version': anchor.version, 'hash': anchor.hash},
          'chain': sealedPage,
        }) as Map;
      } catch (error) {
        debugPrint(
            'Identity records: the manifest chain does not verify: $error');
        return null;
      }
      final checkpoints = [
        for (final item in result['checkpoints'] as List)
          _checkpointFrom(item),
      ];
      if (checkpoints.isEmpty || checkpoints.any((c) => c == null)) {
        return null;
      }
      for (final checkpoint in checkpoints) {
        if (!await _rememberHead(checkpoint!.version, checkpoint.hash)) {
          return null;
        }
      }
      anchor = checkpoints.last!;
      manifest = Map<String, dynamic>.from(result['manifest'] as Map);
      lastSealed = sealedPage.last;
      if (anchor.version >= remoteVersion) break;
      page = pageOf(await api.crossSigningManifestChain(anchor.version));
    }
    if (lastSealed != remoteSealed) return null;
    return (checkpoint: anchor, manifest: manifest);
  }

  /// Whether [remote], the server's newest manifest, was written by a
  /// device current in the account's verified device list (and approved):
  /// its upload signature, which the server keeps with it, verified against
  /// that device's identity key. The sealing key is shared by all of the
  /// account's devices — a removed one too — so it proves nothing about the
  /// author. [parent]: the hash the manifest names inside its sealed text.
  Future<bool> _manifestAuthorCurrent(
      Map<String, dynamic> remote, String parent) async {
    final author = remote['device_id'];
    final signature = remote['signature'];
    final version = remote['version'];
    if (author is! String || signature is! String || version is! int) {
      return false;
    }
    if (version < 1) return false;
    final entry = (await _query([userId], force: true))[userId]!;
    final keys = entry['keys'];
    if (keys is! Map) return false;
    final applied = await _applyDeviceList(userId, entry);
    final device = applied.devices
        .whereType<Map>()
        .where((d) => '${d['device_id']}' == author)
        .firstOrNull;
    if (!applied.listOk || device == null) return false;
    final report = Map<String, dynamic>.from(_call('xsign_evaluate', {
      'input': {
        'viewer_user_id': userId,
        'viewer_anchor': keys['master_key'],
        'viewer_keys': keys,
        'target_user_id': userId,
        'target_keys': keys,
        'devices': [device],
      },
    }) as Map);
    if (((report['devices'] as List).firstOrNull as Map?)?['cross_signed'] !=
        true) {
      return false;
    }
    return _call('manifest_upload_valid', {
          'identity_key': '${device['identity_key']}',
          'user_id': userId,
          'device_id': author,
          'version': version,
          'expected_version': version - 1,
          'parent': parent,
          'sealed': remote['sealed'],
          'signature': signature,
        }) ==
        true;
  }

  /// Caller holds the manifest lock.
  Future<bool> _doSyncManifest() async {
    if (status.value.state != CrossSigningState.ready || !isAvailable) {
      return false;
    }
    if (await identityRecordsForked()) return false;
    final secrets = await _storage.read(key: _secretsKey);
    if (secrets == null) return false;
    final local = await _localDevice();
    for (var attempt = 0; attempt < 3; attempt++) {
      final token = _freshness.begin();
      final floor = await _manifestFloor();
      var verified = await _currentCheckpoint();
      final localManifest = await _loadManifest();
      final remote = await api.crossSigningGetManifest();
      if (remote != null && !_validVersion(remote['version'])) return false;
      final remoteVersion = remote == null ? 0 : remote['version'] as int;
      Map<String, dynamic>? remoteManifest;
      // The newest version is one this device accepted, but its author is
      // not (or no longer) a current device: write the next one, so that
      // devices still behind can accept the account's newest version.
      var rewrite = false;
      if (remote != null) {
        // A version the server cannot back with the chain from the last one
        // this device verified — older, a gap, a graft from another
        // history, other content under a known version — is refused
        // (contacts stay restricted).
        final sealed = remote['sealed'] as String;
        if (remoteVersion < floor || remoteVersion < (verified?.version ?? 0)) {
          return false;
        }
        if (verified != null && remoteVersion == verified.version) {
          if (await _sealedHash(sealed) != verified.hash) {
            await _markForked();
            return false;
          }
          remoteManifest = Map<String, dynamic>.from(_call('manifest_open', {
            'secrets': secrets,
            'user_id': userId,
            'sealed': sealed,
          }) as Map);
          rewrite = !await _manifestAuthorCurrent(
              remote, '${remoteManifest['parent'] ?? ''}');
        } else {
          final reached =
              await _followChain(secrets, verified, remoteVersion, sealed);
          if (reached == null) return false;
          // A new newest version counts only from a current device: its
          // upload signature, or a current device vouching for exactly this
          // version (over Olm, as its checkpoint). A removed device can
          // still seal a manifest — it holds the account keys — but not get
          // it accepted.
          final peer = await _peerCheckpoint();
          final vouched = peer != null && peer == reached.checkpoint;
          final parent = '${reached.manifest['parent'] ?? ''}';
          final authored = await _manifestAuthorCurrent(remote, parent);
          if (!vouched && !authored) {
            debugPrint('Identity records: the newest version was not written '
                'by a current device of this account');
            return false;
          }
          verified = reached.checkpoint;
          remoteManifest = reached.manifest;
          await _saveVerified(verified);
          rewrite = !authored;
        }
        if (remoteManifest['version'] != remoteVersion ||
            remoteManifest['user_id'] != userId) {
          return false;
        }
      } else if (floor > 0 || verified != null) {
        // A manifest existed and is gone: the server must not be able to
        // reset the anti-rollback floor by deleting it.
        return false;
      }
      final merged = remoteManifest == null
          ? localManifest
          : Map<String, dynamic>.from(_call(
                  'manifest_merge', {'a': localManifest, 'b': remoteManifest})
              as Map);
      final dirty = await _storage.read(key: _manifestDirtyKey) == '1';
      final differs = remoteManifest == null
          ? (merged['entries'] as Map).isNotEmpty
          : jsonEncode(merged['entries']) !=
              jsonEncode(remoteManifest['entries']);
      ({Checkpoint checkpoint, Map<String, dynamic> next})? uploaded;
      if ((dirty && differs) || rewrite) {
        final version = remoteVersion + 1;
        // Chained to the version just verified: its hash, inside the sealed
        // text and in the upload signature.
        final parent = remote == null ? null : verified!.hash;
        final next = {...merged, 'version': version, 'parent': parent};
        final sealed = _call('manifest_seal', {
          'secrets': secrets,
          'manifest': next,
        }) as String;
        final signature =
            await _signWithIdentity(_call('manifest_upload_input', {
          'user_id': userId,
          'device_id': deviceId,
          'version': version,
          'expected_version': remoteVersion,
          'parent': parent ?? '',
          'sealed': sealed,
        }) as String);
        try {
          await api.crossSigningPutManifest(
            version: version,
            sealed: sealed,
            expectedVersion: remoteVersion,
            deviceId: local.deviceId,
            signature: signature,
          );
          uploaded = (
            checkpoint: (version: version, hash: await _sealedHash(sealed)),
            next: next,
          );
        } on ApiException catch (error) {
          if (error.statusCode == 409) continue;
          // Only rewriting a version this device already accepted: it stays
          // synced, and the next sync tries again.
          if (dirty && differs) rethrow;
          debugPrint('Identity records: could not rewrite the newest version');
        } catch (_) {
          if (dirty && differs) rethrow;
          debugPrint('Identity records: could not rewrite the newest version');
        }
      }
      if (uploaded != null) {
        final checkpoint = uploaded.checkpoint;
        if (!await _rememberHead(checkpoint.version, checkpoint.hash)) {
          return false;
        }
        verified = checkpoint;
        await _saveVerified(checkpoint);
        await _saveManifest(uploaded.next);
        await _storage.write(
            key: _manifestFloorKey,
            value: '${max(floor, checkpoint.version)}');
      } else {
        await _saveManifest({
          ...merged,
          'version': max((merged['version'] as num?)?.toInt() ?? 0,
              remoteVersion),
        });
        await _storage.write(
            key: _manifestFloorKey, value: '${max(floor, remoteVersion)}');
      }
      await _storage.delete(key: _manifestDirtyKey);
      // Invalidated while syncing (an account event, a reconnect): what was
      // read may already be stale, so sync again rather than count this one.
      if (!_freshness.complete(token)) continue;
      revision.value++;
      unawaited(_broadcastCheckpoint().catchError((Object _) {}));
      return true;
    }
    return false;
  }

  Map<String, CrossSignedDevice> _signedDevices(_Evaluation evaluation) => {
        for (final entry in evaluation.crossSigned.entries)
          entry.key: CrossSignedDevice(
            identityKey: '${entry.value['identity_key']}',
            publicKey: '${entry.value['message_key'] ?? ''}',
          ),
      };

  /// Whether this device may judge contacts' identities now: approved, and
  /// its records synced in this session (waits for the sync).
  Future<bool> _viewerReady() async {
    if (status.value.state == CrossSigningState.unavailable) await ensure();
    if (status.value.state != CrossSigningState.ready) return false;
    if (_freshness.isFresh) return true;
    return syncManifest();
  }

  /// What this device knows about [target]'s identity (recipient_policy).
  /// Never fails open: anything uncertain comes back unknown; `none` only for
  /// a contact the server lists without an identity and the account has no
  /// record of.
  Future<IdentityView> identityView(String viewerId, String target) async {
    const unknown = IdentityView(IdentityStatus.unknown, {});
    if (viewerId != userId || !isAvailable) return unknown;
    _Evaluation evaluation;
    try {
      evaluation = await _evaluate(target);
    } catch (_) {
      return unknown;
    }
    final master = evaluation.master;
    if (!evaluation.listOk) return unknown;
    final crossSigned = master == null
        ? const <String, CrossSignedDevice>{}
        : _signedDevices(evaluation);
    if (target == userId) {
      // Own devices: only those the identity this device anchored signed.
      final anchor = await _storage.read(key: _anchorKey);
      return anchor != null && anchor == master
          ? IdentityView(IdentityStatus.verified, crossSigned)
          : unknown;
    }
    if (!await _viewerReady()) return unknown;
    if (master == null) {
      return await _entry(target) != null ? unknown : IdentityView.none;
    }
    var record = await _entry(target);
    if (record == null) {
      // A user-signing signature the server serves never becomes a
      // verification: every approved device holds that key, a removed one
      // too. Only the records (written by current devices) say who was
      // verified.
      if (evaluation.previouslyVerified) {
        return IdentityView(IdentityStatus.previouslyVerified, crossSigned);
      } else {
        record = await _recordOrFirstSight(target, master);
      }
    }
    if (record == null) return unknown;
    final same = record['master'] == master;
    if (record['state'] == 'verified') {
      return IdentityView(
        same ? IdentityStatus.verified : IdentityStatus.previouslyVerified,
        crossSigned,
      );
    }
    return IdentityView(
      same ? IdentityStatus.tofu : IdentityStatus.tofuChanged,
      crossSigned,
    );
  }

  Future<Map<String, CrossSignedDevice>> _crossSignedTrust(
      String target) async {
    final view = await identityView(userId, target);
    return view.status == IdentityStatus.verified ? view.crossSigned : const {};
  }

  /// Accept [target]'s current identity without comparing codes: trust on
  /// first use again. The signature over the old identity goes too, or it
  /// would keep reading as changed.
  Future<void> acceptContactIdentity(String target) async {
    final evaluation = await _evaluate(target, force: true);
    final master = evaluation.master;
    if (master == null) return;
    try {
      await api.crossSigningUnsignUser(target);
    } catch (_) {}
    await _recordDecision(target, master, 'seen');
    invalidate([target]);
    await clearContactVerification(target);
    emitContactVerificationChange(target);
    revision.value++;
  }

  /// Devices of [target] their own identity signed, whether or not this
  /// user verified it. Null when they have no cross-signing identity.
  Future<Map<String, CrossSignedDevice>?> approvedDevicesOf(
      String target) async {
    if (!isAvailable) return null;
    final evaluation = await _evaluate(target);
    if (evaluation.master == null) return null;
    return {
      for (final entry in evaluation.crossSigned.entries)
        entry.key: CrossSignedDevice(
          identityKey: '${entry.value['identity_key']}',
          publicKey: '${entry.value['message_key'] ?? ''}',
        ),
    };
  }

  bool _everyDeviceCrossSigned(
    _Evaluation evaluation,
    List<RecipientDeviceSnapshot> snapshots,
    List<V3DeviceVoucher> v3Devices,
  ) {
    final signed = evaluation.crossSigned;
    if (snapshots.isEmpty) return false;
    for (final snapshot in snapshots) {
      final listed = signed[snapshot.deviceId];
      if (listed == null ||
          listed['identity_key'] != snapshot.identityKey ||
          (listed['message_key'] ?? '') != snapshot.publicKey) {
        return false;
      }
    }
    for (final v3 in v3Devices) {
      if (!v3.usable) continue;
      final listed = signed[v3.deviceId];
      if (listed == null || v3.vouchedBy != listed['identity_key']) {
        return false;
      }
    }
    return true;
  }

  Future<bool> _migrateLegacyVerification(
    String target,
    _Evaluation evaluation,
    List<RecipientDeviceSnapshot> snapshots,
    List<V3DeviceVoucher> v3Devices,
  ) async {
    final master = evaluation.master;
    if (status.value.state != CrossSigningState.ready || master == null) {
      return false;
    }
    final legacy =
        await contactVerificationState(target, snapshots, v3Devices: v3Devices);
    if (legacy != ContactVerificationState.verified) return false;
    final listed = {for (final d in evaluation.devices) '${d['device_id']}': d};
    for (final device in evaluation.report['devices'] as List) {
      if ((device as Map)['endorses_master'] != true) continue;
      final id = '${device['device_id']}';
      final pin = await getPinnedDevice(target, id);
      if (pin?.verifiedAt != null &&
          pin!.identityKey == listed[id]?['identity_key']) {
        await _signContact(target, master);
        return true;
      }
    }
    return false;
  }

  /// Verification state of a contact: through cross-signing when both sides
  /// have it, otherwise the per-device verification.
  Future<ContactState> resolveContactVerification(
    String target,
    List<RecipientDeviceSnapshot> snapshots,
    List<V3DeviceVoucher> v3Devices,
  ) async {
    if (isAvailable && target != userId) {
      var view = await identityView(userId, target);
      if (view.status == IdentityStatus.tofu &&
          await _migrateLegacyVerification(
              target, await _evaluate(target), snapshots, v3Devices)) {
        invalidate([target]);
        view = await identityView(userId, target);
      }
      switch (view.status) {
        case IdentityStatus.verified:
          return _everyDeviceCrossSigned(
                  await _evaluate(target), snapshots, v3Devices)
              ? ContactState.verified
              : ContactState.untrustedDevice;
        case IdentityStatus.previouslyVerified:
        case IdentityStatus.unknown:
          return ContactState.changed;
        case IdentityStatus.tofuChanged:
          return ContactState.identityChanged;
        case IdentityStatus.tofu:
          return ContactState.unverified;
        case IdentityStatus.none:
          break;
      }
    }
    return _fromLegacy(await contactVerificationState(target, snapshots,
        v3Devices: v3Devices));
  }

  /// The safety code (over both master keys and both device lists as this
  /// device verified them), or null when either side has no cross-signing
  /// (the per-device code applies then). Throws when a device list cannot
  /// be verified: the codes match only if both sides see the same lists.
  Future<({ComparisonCode code, String master})?> contactCode(
      String target) async {
    if (!isAvailable) return null;
    final evaluation = await _evaluate(target, force: true);
    final anchor = evaluation.anchor;
    final master = evaluation.master;
    if (!evaluation.viewerReady || anchor == null || master == null) {
      return null;
    }
    final entries = await _query([userId, target], force: true);
    Future<String?> point(String id) async {
      final check = await _verifiedDeviceList(id, entries[id]!);
      if (check['status'] == 'current') return check['hash'] as String;
      if (check['status'] == 'absent') return null;
      throw StateError(
          'A device list could not be verified. Check your connection and try again.');
    }

    final ownList = await point(userId);
    final theirList = await point(target);
    final code = ComparisonCode.fromJson(Map<String, dynamic>.from(_call(
      'xsign_contact_code',
      {
        'self_user_id': userId,
        'self_master': anchor,
        'self_list': ownList,
        'contact_user_id': target,
        'contact_master': master,
        'contact_list': theirList,
      },
    ) as Map));
    return (code: code, master: master);
  }

  bool get canSignContacts => status.value.state == CrossSigningState.ready;

  Future<void> _signContact(String target, String master) async {
    final secrets = await _storage.read(key: _secretsKey);
    if (secrets == null) {
      throw StateError('This device cannot verify contacts yet.');
    }
    final signature = _call('xsign_sign_user', {
      'secrets': secrets,
      'signer_user_id': userId,
      'target_user_id': target,
      'target_master': master,
    }) as String;
    await api.crossSigningSignUser(target, master, signature);
    // Recorded in the account's identity records too: the server cannot
    // undo it, and every approved device learns it.
    await _recordDecision(target, master, 'verified');
    invalidate([target]);
  }

  /// The v3 codes matched: record the contact's identity as verified.
  Future<void> verifyContactIdentity(String target, String master) async {
    final evaluation = await _evaluate(target, force: true);
    if (evaluation.master != master) {
      throw StateError(
          'Their identity changed while you were comparing. Compare again.');
    }
    await _signContact(target, master);
    emitContactVerificationChange(target);
    revision.value++;
  }

  /// Stop trusting a contact: drop the signature and per-device marks.
  Future<void> unverifyContactIdentity(String target) async {
    try {
      await api.crossSigningUnsignUser(target);
    } catch (_) {}
    // Back to trust on first use of the current identity. A failure to
    // record it reaches the caller: the user must know their other devices
    // still count the contact as verified.
    try {
      final master = (await _evaluate(target, force: true)).master;
      if (master != null) await _recordDecision(target, master, 'removed');
    } finally {
      invalidate([target]);
      await clearContactVerification(target);
      revision.value++;
    }
  }
}
