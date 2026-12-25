import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:cryptography/cryptography.dart' as c;
import '../../storage/secure_storage.dart';
import 'package:path_provider/path_provider.dart';

import '../../network/api_client.dart';
import '../../storage/device_identity_storage.dart';
import '../message_device_pins.dart';
import '../recipient_policy.dart';
import 'core_ffi.dart';
import 'v3_write_policy.dart';
import '../stable_trust.dart';
import '../../telemetry.dart';

/// E2EE v3 engine for mobile (ADR 0002): Olm + Megolm through the shared Rust
/// core — the counterpart of web/src/lib/e2ee/v3.ts. This class only
/// orchestrates storage and networking; every cryptographic rule lives in
/// crates/synvora-e2ee.
///
/// Rollout rules (production users):
/// * v2 stays readable forever — only v3 ciphertexts reach this engine.
/// * A conversation writes v3 only when every member device publishes a v3
///   bundle ([canWrite]).
/// * Each bundle is signed by its device's v2 identity (the key behind the
///   safety fingerprint), so verifying a device verifies its v3 keys too.
///   Strict mode writes v3 only when every device is verified that way.
///
/// All state is pickled (encrypted under a per-device key kept in the
/// platform keystore) and every operation runs under one lock, so the Olm
/// ratchets are never advanced concurrently.
class E2eeV3Engine {
  E2eeV3Engine({
    required this.api,
    required this.userId,
    required this.deviceId,
  });

  final ApiClient api;
  final String userId;
  final String deviceId;

  static E2eeV3Engine? _active;

  /// The engine of the signed-in user on this device (set by the home
  /// controller), for code paths without a controller at hand.
  static E2eeV3Engine? activeFor(String userId) =>
      _active?.userId == userId ? _active : null;

  void activate() => _active = this;

  static const _secureStorage = appSecureStorage;
  static const _oneTimeKeyTarget = 50;
  static const _deviceQueryTtl = Duration(seconds: 30);

  final StreamController<bool> _keysArrived = StreamController.broadcast();

  /// Fires after a key sync that matters to the UI: messages waiting for a
  /// key can be re-read (they now decrypt or are undecryptable). The value is
  /// true when new session keys were stored — then messages found
  /// undecryptable so far are worth retrying too (e.g. a history share).
  Stream<bool> get keysArrived => _keysArrived.stream;

  E2eeCore? get _core => E2eeCore.instance;
  bool get isAvailable => _core != null;

  String get _scope => '$userId:$deviceId';

  /* ───────────────────────── storage ───────────────────────── */

  Map<String, dynamic>? _state;
  File? _file;
  String? _pickleKey;

  Future<String> _loadPickleKey() async {
    final cached = _pickleKey;
    if (cached != null) return cached;
    final storageKey = 'e2ee_v3_pickle_key:$_scope';
    var key = await _secureStorage.read(key: storageKey);
    if (key == null || key.isEmpty) {
      final random = Random.secure();
      key = base64Encode(List<int>.generate(32, (_) => random.nextInt(256)));
      await _secureStorage.write(key: storageKey, value: key);
    }
    return _pickleKey = key;
  }

  Future<Map<String, dynamic>> _loadState() async {
    final cached = _state;
    if (cached != null) return cached;
    final dir = await getApplicationSupportDirectory();
    final safe = _scope.replaceAll(RegExp(r'[^A-Za-z0-9]'), '_');
    final file = File('${dir.path}/e2ee_v3_$safe.json');
    _file = file;
    Map<String, dynamic> state = {};
    if (await file.exists()) {
      try {
        final decoded = jsonDecode(await file.readAsString());
        if (decoded is Map) state = Map<String, dynamic>.from(decoded)..remove('guards');
      } catch (_) {
        // Corrupt state: start over (old messages stay readable via v2/backup).
      }
    }
    return _state = state;
  }

  /// Atomic write: never leave a half-written state file behind.
  Future<void> _saveState() async {
    final file = _file;
    final state = _state;
    if (file == null || state == null) return;
    final temp = File('${file.path}.tmp');
    await temp.writeAsString(jsonEncode(state), flush: true);
    await temp.rename(file.path);
  }

  /* ───────────────────────── locking ───────────────────────── */

  Future<void> _queue = Future.value();

  Future<T> _locked<T>(Future<T> Function() body) {
    final completer = Completer<T>();
    _queue = _queue.then((_) async {
      try {
        completer.complete(await body());
      } catch (error, stack) {
        completer.completeError(error, stack);
      }
    });
    return completer.future;
  }

  dynamic _call(String op, Map<String, dynamic> args) => _core!.call(op, args);

  /* ───────────────────────── account ───────────────────────── */

  Future<String> _account(Map<String, dynamic> state, String pk) async {
    final existing = state['account'] as String?;
    if (existing != null) return existing;
    final created = _call('device_new', {
      'user_id': userId,
      'device_id': deviceId,
      'pickle_key': pk,
    })['account'] as String;
    state['account'] = created;
    await _saveState();
    return created;
  }

  bool _ready = false;

  /// Publish this device's v3 bundle and keep one-time keys topped up.
  Future<bool> ensureReady() async {
    if (!isAvailable) return false;
    await _locked(() async {
      final state = await _loadState();
      final pk = await _loadPickleKey();
      var account = await _account(state, pk);
      final published = state['published'] == true;
      final signed = state['identity_signed'] == true;
      final serverCount =
          published ? await api.e2eeV3OneTimeKeyCount(deviceId) : 0;
      final keysInfo = _call('device_keys', {'account': account, 'pickle_key': pk})
          as Map<String, dynamic>;
      final maxKeys = asIntSafe(keysInfo['max_one_time_keys']);
      final missing = max(0, min(_oneTimeKeyTarget, maxKeys ~/ 2) - serverCount);
      if (published && signed && missing == 0) return;
      var oneTimeKeys = <dynamic>[];
      if (missing > 0) {
        // Keys made for an upload that failed are still unpublished (a count
        // of 0 only lists them): send them again rather than piling new ones
        // on top, and never more than the server lacks (it rejects over 100).
        Map<String, dynamic> generate(int count) =>
            _call('device_generate_one_time_keys', {
              'account': account,
              'count': count,
              'pickle_key': pk,
            }) as Map<String, dynamic>;
        var generated = generate(0);
        final pending = (generated['one_time_keys'] as List).length;
        if (pending < missing) generated = generate(missing - pending);
        account = generated['account'] as String;
        oneTimeKeys =
            (generated['one_time_keys'] as List).take(missing).toList();
        // Persist first: the private halves must survive a crash.
        state['account'] = account;
        await _saveState();
      }
      final deviceKeys = Map<String, dynamic>.from(keysInfo['device_keys'] as Map);
      final identitySignature =
          signed ? null : await _signWithDeviceIdentity(deviceKeys);
      try {
        await api.e2eeV3UploadKeys(
          deviceId,
          deviceKeys: deviceKeys,
          oneTimeKeys: oneTimeKeys,
          identitySignature: identitySignature,
        );
        if (identitySignature != null) state['identity_signed'] = true;
      } on ApiException catch (error) {
        // The server checks the signature against the identity it registered
        // for this device; if they disagree, publish unsigned (v3 still
        // works, just not in strict mode) rather than not at all.
        if (identitySignature == null || error.statusCode != 400) rethrow;
        await api.e2eeV3UploadKeys(
          deviceId,
          deviceKeys: deviceKeys,
          oneTimeKeys: oneTimeKeys,
        );
      }
      state['account'] = _call('device_mark_published', {
        'account': account,
        'pickle_key': pk,
      })['account'];
      state['published'] = true;
      await _saveState();
    });
    _ready = true;
    return true;
  }

  /* ───────────────────────── device directory + pins ───────────────────────── */

  // Which listed devices are usable, and who a conversation is encrypted to,
  // are decided by the shared core (synvora-e2ee `policy`): the same rules as
  // the web client, tested once in Rust.

  /// user → (fetched at, raw listings, checked entries `{device_id,
  /// device_keys, vouched_by}` where `device_keys` is null when unusable).
  final Map<String,
          (DateTime, List<Map<String, dynamic>>, List<Map<String, dynamic>>)>
      _deviceCache = {};

  /// The v3 directory of [user] as the core checked it, fetched fresh: who
  /// signed each bundle decides whether a verified contact stays verified.
  /// Errors propagate: an unknown directory must not count as "no devices".
  Future<List<V3DeviceVoucher>> contactV3Devices(String user) async {
    final checked =
        (await _queryDevices([user], force: true))[user] ?? const [];
    return [
      for (final entry in checked)
        V3DeviceVoucher(
          deviceId: '${entry['device_id'] ?? ''}',
          usable: entry['device_keys'] != null,
          vouchedBy: entry['vouched_by'] as String?,
        ),
    ];
  }

  Future<Map<String, List<Map<String, dynamic>>>> _queryDevices(
    Iterable<String> userIds, {
    bool force = false,
  }) async {
    final now = DateTime.now();
    final ids = userIds.toSet().toList();
    final stale = ids
        .where((id) =>
            force ||
            _deviceCache[id] == null ||
            now.difference(_deviceCache[id]!.$1) > _deviceQueryTtl)
        .toList();
    if (stale.isNotEmpty) {
      final users = await api.e2eeV3QueryDevices(stale);
      for (final id in stale) {
        final listings = (users[id] is List ? users[id] as List : const [])
            .whereType<Map>()
            .map((e) => Map<String, dynamic>.from(e))
            .toList();
        final checked = [
          for (final listing in listings)
            () {
              final out = Map<String, dynamic>.from(
                  _call('check_device', {'user_id': id, 'entry': listing}) as Map);
              return <String, dynamic>{
                'device_id': out['device_id'],
                'device_keys': out['keys'],
                'vouched_by': out['vouched_by'],
              };
            }(),
        ];
        _deviceCache[id] = (now, listings, checked);
      }
    }
    return {for (final id in ids) id: _deviceCache[id]?.$3 ?? const []};
  }

  /// Ask the core who [userIds]' conversation is encrypted to (ADR 0002
  /// rule, strict mode included): `{write_v3, blocker, members, recipients}`.
  /// A conversation is never refused on a remembered answer: someone who
  /// signed up a moment ago is listed first and publishes their keys right
  /// after, and would stay unreachable until it expired.
  Future<Map<String, dynamic>> _planConversation(Iterable<String> userIds) async {
    final plan = await _planFromDirectory(userIds);
    if (plan['write_v3'] == true && (plan['downgraded'] as List).isEmpty) {
      return plan;
    }
    return _planFromDirectory(userIds, fresh: true);
  }

  Future<Map<String, dynamic>> _planFromDirectory(
    Iterable<String> userIds, {
    bool fresh = false,
  }) async {
    final ids = userIds.toSet().toList();
    if (fresh) expireIdentityViews(ids);
    await _queryDevices(ids, force: fresh);
    final strict = await isStrictModeEnabled();
    final directory = <String, dynamic>{};
    final pins = <String, String>{};
    final capable = await _loadV3Capable();
    final newlyCapable = <String>[];
    final downgraded = <String>[];
    for (final id in ids) {
      final listings = _deviceCache[id]?.$2 ?? const <Map<String, dynamic>>[];
      // Who may receive (recipient_policy.dart), decided before encrypting:
      // the other devices are left out of the conversation entirely. This
      // device always stays.
      final allowed = await allowedRecipientDevices(userId, id, [
        for (final listing in listings)
          PolicyDevice(
            deviceId: '${listing['device_id']}',
            identityKey: '${listing['identity_key'] ?? ''}',
          ),
      ]);
      directory[id] = allowed == null
          ? listings
          : [
              for (final listing in listings)
                if ((id == userId && '${listing['device_id']}' == deviceId) ||
                    (listing['identity_key'] != null &&
                        allowed['${listing['device_id']}'] ==
                            listing['identity_key']))
                  listing,
            ];
      if (strict && allowed != null) {
        for (final entry in allowed.entries) {
          pins['$id:${entry.key}'] = entry.value;
        }
      }
      final usable = {
        for (final entry
            in _deviceCache[id]?.$3 ?? const <Map<String, dynamic>>[])
          '${entry['device_id']}': entry['device_keys'] != null,
      };
      final found = v3Downgrades([
        for (final listing in (directory[id] as List).cast<Map>())
          if (!(id == userId && '${listing['device_id']}' == deviceId))
            PlannedDevice(
              slot: '$id:${listing['device_id']}',
              usable: usable['${listing['device_id']}'] == true,
            ),
      ], capable);
      newlyCapable.addAll(found.capable);
      downgraded.addAll(found.downgraded);
    }
    await _markV3Capable(newlyCapable);
    final plan = Map<String, dynamic>.from(_call('plan_conversation', {
      'input': {
        'self_user_id': userId,
        'self_device_id': deviceId,
        'directory': directory,
        'strict': strict,
        'pins': pins,
      },
    }) as Map);
    plan['downgraded'] = downgraded;
    return plan;
  }

  /* ───────────────────────── downgrade memory ───────────────────────── */

  // Devices (`user:device`) this account saw with a valid v3 bundle, kept
  // for good: the server decides who has a bundle, and one that disappears
  // from a device that had it is no reason to write v2 (which binds no
  // conversation or message id, ADR 0002) to it again. An append-only log
  // of `slot<TAB>.` lines, outside the engine state (no lock needed).
  Set<String>? _capable;
  File? _capableFile;
  Future<void> _capableWrites = Future.value();

  Future<Set<String>> _loadV3Capable() async {
    final cached = _capable;
    if (cached != null) return cached;
    final dir = await getApplicationSupportDirectory();
    final safe = _scope.replaceAll(RegExp(r'[^A-Za-z0-9]'), '_');
    final file = File('${dir.path}/e2ee_v3_capable_$safe.log');
    final records = <String>{};
    if (await file.exists()) {
      for (final line in await file.readAsLines()) {
        final parts = line.split('\t');
        if (parts.length == 2 && parts[1] == '.' && parts[0].isNotEmpty) {
          records.add(parts[0]);
        }
      }
    }
    _capableFile = file;
    return _capable ??= records;
  }

  Future<void> _markV3Capable(Iterable<String> slots) async {
    final records = await _loadV3Capable();
    final added = slots.where(records.add).toList();
    if (added.isEmpty) return;
    final file = _capableFile!;
    _capableWrites = _capableWrites.then((_) => file.writeAsString(
          added.map((slot) => '$slot\t.\n').join(),
          mode: FileMode.append,
          flush: true,
        ));
    await _capableWrites;
  }

  /// Whether this account ever saw [user]'s device [device] with a v3 bundle.
  Future<bool> wasV3Capable(String user, String device) async =>
      (await _loadV3Capable()).contains('$user:$device');

  static final _ed25519 = c.Ed25519();

  /// Vouch for this device's v3 bundle with its v2 identity (the key behind
  /// its safety fingerprint); the signed bytes come from the core.
  Future<String?> _signWithDeviceIdentity(Map<String, dynamic> keys) async {
    try {
      final input =
          _call('identity_signing_input', {'device_keys': keys}) as String;
      final identity = await const DeviceIdentityStorage().ensureIdentity();
      final pair = await _ed25519
          .newKeyPairFromSeed(base64Decode(identity.privateKeyBase64));
      final signature = await _ed25519.sign(utf8.encode(input), keyPair: pair);
      return base64Encode(signature.bytes);
    } catch (_) {
      return null;
    }
  }

  /// TOFU for v3 identities, same policy as the v2 pins (warn on change).
  void _checkPin(Map<String, dynamic> state, Map<String, dynamic> keys) {
    final pins = Map<String, dynamic>.from(state['pins'] as Map? ?? {});
    final slot = '${keys['user_id']}:${keys['device_id']}';
    final ed25519 = keys['ed25519'] as String;
    final pinned = pins[slot] as String?;
    if (pinned == ed25519) return;
    // A device appearing next to ones we already know is announced (as v2
    // does); the very first contact with someone is not.
    final knownOthers = pinned == null &&
        pins.keys.any((key) => key.startsWith('${keys['user_id']}:'));
    if (pinned != null) {
      // A changed identity is never adopted silently: the pin keeps the old
      // key, and the change is announced once per new key.
      final notices =
          Map<String, dynamic>.from(state['pin_changes'] as Map? ?? {});
      if (notices[slot] == ed25519) return;
      notices[slot] = ed25519;
      state['pin_changes'] = notices;
    } else {
      pins[slot] = ed25519;
      state['pins'] = pins;
    }
    if (knownOthers) {
      emitRecipientDeviceChange(DeviceKeyDiff(
        userId: keys['user_id'] as String,
        added: [
          RecipientDeviceSnapshot(
            deviceId: keys['device_id'] as String,
            publicKey: keys['curve25519'] as String,
            identityKey: ed25519,
          ),
        ],
        changed: const [],
        trusted: const {},
      ));
    }
    if (pinned != null) {
      emitRecipientDeviceChange(DeviceKeyDiff(
        userId: keys['user_id'] as String,
        added: const [],
        changed: [
          RecipientDeviceSnapshot(
            deviceId: keys['device_id'] as String,
            publicKey: keys['curve25519'] as String,
            identityKey: ed25519,
          ),
        ],
        trusted: const {},
      ));
    }
  }

  /// Whether a conversation can be written in v3: every device of every
  /// member (this user's other devices included) publishes a v3 bundle.
  /// False means the caller may write v2; a conversation that must not go
  /// back to v2 throws [V3RequiredException] instead: a device that offered
  /// v3 before is now listed without it (the server can hide bundles, not
  /// forge them), the check failed while some member had v3, or this build
  /// writes no v2. Same rule as `canWriteV3` on web.
  Future<bool> canWrite(List<String> memberUserIds) async {
    final members = {...memberUserIds, userId};
    Map<String, dynamic>? plan;
    try {
      if (isAvailable && (_ready || await ensureReady())) {
        plan = await _planConversation(members);
      }
    } catch (_) {
      plan = null;
    }
    var known = false;
    if (plan == null) {
      known = true;
      try {
        final capable = await _loadV3Capable();
        known =
            capable.any((slot) => members.any((m) => slot.startsWith('$m:')));
      } catch (_) {
        // Unknown: fail closed.
      }
    }
    final decision = writeDecision(
      plan: plan == null
          ? null
          : (
              writeV3: plan['write_v3'] == true,
              downgraded: (plan['downgraded'] as List).length,
            ),
      knownV3: known,
      v2Allowed: ApiClient.v2WriteBuildAllowed,
    );
    final blocked = decision.blocked;
    if (blocked == null) return decision.v3;
    if (blocked == WriteBlocked.downgraded) {
      Telemetry.track('e2ee_v3_downgrade_refused');
    }
    throw V3RequiredException(blocked);
  }

  /// The v3 bundle of one device, refreshing the directory once when it is
  /// not known yet (a device linked a moment ago).
  Future<Map<String, dynamic>?> _deviceKeysOf(
    String user,
    String device,
  ) async {
    Map<String, dynamic>? find(Map<String, List<Map<String, dynamic>>> dir) {
      for (final entry in dir[user] ?? const <Map<String, dynamic>>[]) {
        if (entry['device_id'] == device && entry['device_keys'] is Map) {
          return Map<String, dynamic>.from(entry['device_keys'] as Map);
        }
      }
      return null;
    }

    return find(await _queryDevices([user])) ??
        find(await _queryDevices([user], force: true));
  }

  /// Accepted senders, briefly: a chat decrypts many messages of one device.
  /// A decision holds only while nothing it depends on changed (trust
  /// generation, message_device_pins.dart), and at most 30 seconds.
  final Map<String, ({SenderVerdict verdict, int generation, DateTime until})>
      _acceptedSenders = {};

  /// This device's own v3 signing key (fixed for its account).
  String? _ownSigningKey;

  Future<String?> _ownEd25519() async {
    final known = _ownSigningKey;
    if (known != null) return known;
    final state = await _loadState();
    final account = state['account'] as String?;
    if (account == null) return null;
    final info = _call('device_keys', {
      'account': account,
      'pickle_key': await _loadPickleKey(),
    }) as Map<String, dynamic>;
    return _ownSigningKey = (info['device_keys'] as Map)['ed25519'] as String?;
  }

  /// Whether content from a device's v3 key [ed25519] (as bound to an Olm
  /// channel or a Megolm session) is accepted as its user's: the recipient
  /// rule applied to the sender (recipient_policy.dart `senderVerdict`). Its
  /// current bundle must be that key and be vouched for by a v2 identity key
  /// the user's identity approved. A device no longer listed is accepted
  /// with the key this device accepted while its identity vouched for it;
  /// one only trusted on first use gets history (the caller accepts recorded
  /// content only). Same rule as the web client.
  Future<SenderVerdict> _senderVerdict(
    String senderUser,
    String senderDevice,
    String ed25519,
  ) async {
    // This very device only with its own key: the server knows both ids and
    // could pair them with a key of its own.
    if (senderUser == userId && senderDevice == deviceId) {
      return ed25519 == await _ownEd25519()
          ? SenderVerdict.accept
          : SenderVerdict.reject;
    }
    final memo = '$senderUser:$senderDevice:$ed25519';
    final remembered = _acceptedSenders[memo];
    if (remembered != null &&
        remembered.generation == currentTrustGeneration() &&
        remembered.until.isAfter(DateTime.now())) {
      return remembered.verdict;
    }
    _acceptedSenders.remove(memo);
    Map<String, dynamic>? find(Map<String, List<Map<String, dynamic>>> dir) {
      for (final entry in dir[senderUser] ?? const <Map<String, dynamic>>[]) {
        if (entry['device_id'] == senderDevice && entry['device_keys'] is Map) {
          return entry;
        }
      }
      return null;
    }

    final slot = '$senderUser:$senderDevice';
    // Evaluated and committed against one trust generation
    // (stable_trust.dart): a change meanwhile discards the verdict; the pin
    // is written as a compare-and-set under the engine lock.
    final decided = await decideAtStableTrust<
        ({SenderVerdict verdict, String? changedCurve})>(
      currentTrustGeneration,
      () async {
        final generation = currentTrustGeneration();
        final entry = find(await _queryDevices([senderUser])) ??
            find(await _queryDevices([senderUser], force: true));
        final previous = ((await _loadState())['pins'] as Map?)?[slot] as String?;
        final SenderPin pin;
        if (previous == null) {
          pin = SenderPin.none;
        } else {
          pin = previous == ed25519 ? SenderPin.same : SenderPin.different;
        }
        final keys = entry?['device_keys'] as Map?;
        final vouchedBy = entry?['vouched_by'];
        final verdict = await senderVerdictFor(
          userId,
          senderUser,
          senderDevice,
          keys?['ed25519'] == ed25519 && vouchedBy is String ? vouchedBy : null,
          listed: entry != null,
          pin: pin,
        );
        if (verdict != SenderVerdict.accept) {
          return TrustAttempt((verdict: verdict, changedCurve: null));
        }
        final write = pin != SenderPin.same;
        return TrustAttempt(
          (
            verdict: verdict,
            changedCurve: pin == SenderPin.different
                ? '${keys?['curve25519'] ?? ''}'
                : null,
          ),
          commit: () async {
            if (write) {
              final written = await _locked(() async {
                final state = await _loadState();
                final pins =
                    Map<String, dynamic>.from(state['pins'] as Map? ?? {});
                // Compare-and-set: still what this attempt read.
                if (pins[slot] != previous) return false;
                pins[slot] = ed25519;
                state['pins'] = pins;
                await _saveState();
                return true;
              });
              if (!written) return false;
            }
            _acceptedSenders[memo] = (
              verdict: verdict,
              generation: generation,
              until: DateTime.now().add(const Duration(seconds: 30)),
            );
            return true;
          },
          rollback: () async {
            _acceptedSenders.remove(memo);
            if (!write) return;
            await _locked(() async {
              final state = await _loadState();
              final pins =
                  Map<String, dynamic>.from(state['pins'] as Map? ?? {});
              // Only our own write: a value set since by someone else stays.
              if (pins[slot] != ed25519) return;
              previous == null ? pins.remove(slot) : pins[slot] = previous;
              state['pins'] = pins;
              await _saveState();
            });
          },
        );
      },
      (verdict: SenderVerdict.wait, changedCurve: null),
      lock: TrustCommitLock.run,
    );
    final changedCurve = decided.changedCurve;
    if (changedCurve != null) {
      // The identity vouches for the new key: adopted, and announced (after
      // the decision: the announcement itself moves the trust generation).
      emitRecipientDeviceChange(DeviceKeyDiff(
        userId: senderUser,
        added: const [],
        changed: [
          RecipientDeviceSnapshot(
            deviceId: senderDevice,
            publicKey: changedCurve,
            identityKey: ed25519,
          ),
        ],
        trusted: const {},
      ));
    }
    return decided.verdict;
  }

  /* ───────────────────────── Olm channels ───────────────────────── */

  /// Decrypt one Olm message from [sender]: an existing channel first, else a
  /// pre-key message opens a new one. The core checks that the payload names
  /// this device as recipient and [sender] as author. Caller holds the lock
  /// and saves the state (the returned account consumed a one-time key).
  ({String account, Map<String, dynamic>? message}) _olmDecrypt(
    Map<String, dynamic> state,
    String pk,
    String account,
    Map<String, dynamic> sender,
    Map<String, dynamic> ciphertext,
  ) {
    // No pin here: whether the sender may speak for its user is decided
    // where its content is used ([_senderVerdict]), and a device is pinned
    // only once accepted there.
    final channels = Map<String, dynamic>.from(state['channels'] as Map? ?? {});
    final slot = '${sender['user_id']}:${sender['device_id']}';
    final pickles = List<String>.from(channels[slot] as List? ?? const []);
    Map<String, dynamic>? message;
    for (var i = 0; i < pickles.length && message == null; i++) {
      try {
        final out = _call('channel_decrypt', {
          'account': account,
          'channel': pickles[i],
          'ciphertext': ciphertext,
          'pickle_key': pk,
        }) as Map<String, dynamic>;
        pickles[i] = out['channel'] as String;
        message = Map<String, dynamic>.from(out['message'] as Map);
      } on E2eeCoreException {
        // Not this channel.
      }
    }
    if (message == null && asIntSafe(ciphertext['message_type']) == 0) {
      final out = _call('channel_accept', {
        'account': account,
        'sender': sender,
        'message_type': 0,
        'body': ciphertext['body'],
        'pickle_key': pk,
      }) as Map<String, dynamic>;
      account = out['account'] as String;
      pickles.insert(0, out['channel'] as String);
      message = Map<String, dynamic>.from(out['message'] as Map);
    }
    if (message != null) {
      channels[slot] = pickles.take(3).toList();
      state['channels'] = channels;
    }
    return (account: account, message: message);
  }

  /// Encrypt [content] for each recipient device over Olm, opening channels
  /// with claimed one-time keys where needed. A device with no channel and no
  /// one-time key left is missing from the result. Caller holds the lock.
  Future<Map<String, Map<String, dynamic>>> _olmEncrypt(
    Map<String, dynamic> state,
    String pk,
    String account,
    List<Map<String, dynamic>> recipients,
    String kind,
    Object? content,
  ) async {
    final channels = Map<String, dynamic>.from(state['channels'] as Map? ?? {});
    final needChannel = recipients
        .where((k) =>
            (channels['${k['user_id']}:${k['device_id']}'] as List?)?.isEmpty ??
            true)
        .toList();
    if (needChannel.isNotEmpty) {
      final claimed = await api.e2eeV3ClaimOneTimeKeys([
        for (final k in needChannel)
          {'user_id': k['user_id'], 'device_id': k['device_id']},
      ]);
      for (final claim in claimed.whereType<Map>()) {
        final otk = claim['one_time_key'];
        if (otk == null) continue;
        final keys = needChannel.firstWhere(
          (k) =>
              k['user_id'] == claim['user_id'] &&
              k['device_id'] == claim['device_id'],
          orElse: () => const {},
        );
        if (keys.isEmpty) continue;
        final opened = _call('channel_open', {
          'account': account,
          'recipient': keys,
          'one_time_key': otk,
          'pickle_key': pk,
        }) as Map<String, dynamic>;
        channels['${keys['user_id']}:${keys['device_id']}'] = [opened['channel']];
      }
    }

    final out = <String, Map<String, dynamic>>{};
    for (final keys in recipients) {
      final slot = '${keys['user_id']}:${keys['device_id']}';
      final pickles = List<String>.from(channels[slot] as List? ?? const []);
      if (pickles.isEmpty) continue;
      final encrypted = _call('channel_encrypt', {
        'account': account,
        'channel': pickles.first,
        'kind': kind,
        'content': content,
        'pickle_key': pk,
      }) as Map<String, dynamic>;
      pickles[0] = encrypted['channel'] as String;
      channels[slot] = pickles;
      out[slot] = Map<String, dynamic>.from(encrypted['ciphertext'] as Map);
    }
    state['channels'] = channels;
    return out;
  }

  /* ───────────────────────── inbound session store ───────────────────────── */

  // A session can be held twice: the copy from its sender device (direct,
  // state['inbound']) and a forwarded copy (history share by someone else,
  // backup — state['inbound_fwd']) that may reach further back. Decrypting
  // tries the direct one first, so messages read with it are never labelled
  // "unverified history". (Earlier builds kept forwarded copies in 'inbound';
  // they are moved aside when the direct key arrives.)

  static bool _isForwardedPickle(String pickled) {
    try {
      final decoded = jsonDecode(pickled);
      return decoded is Map && decoded['authenticity'] == 'forwarded';
    } catch (_) {
      return false;
    }
  }

  /// Store a session copy in [state]; false when nothing new was kept.
  /// Caller holds the lock and saves the state.
  bool _storeInbound(
    Map<String, dynamic> state,
    String sessionId,
    String pickled, {
    required bool forwarded,
  }) {
    final direct = Map<String, dynamic>.from(state['inbound'] as Map? ?? {});
    final aside = Map<String, dynamic>.from(state['inbound_fwd'] as Map? ?? {});
    final current = direct[sessionId] as String?;
    if (forwarded) {
      if (current != null || aside.containsKey(sessionId)) return false;
      aside[sessionId] = pickled;
    } else {
      if (current != null && !_isForwardedPickle(current)) return false;
      if (current != null) aside[sessionId] = current;
      direct[sessionId] = pickled;
    }
    state['inbound'] = direct;
    state['inbound_fwd'] = aside;
    return true;
  }

  /// The held copies of a session, direct first.
  List<String> _inboundCopies(Map<String, dynamic> state, String sessionId) => [
        if ((state['inbound'] as Map?)?[sessionId] is String)
          (state['inbound'] as Map)[sessionId] as String,
        if ((state['inbound_fwd'] as Map?)?[sessionId] is String)
          (state['inbound_fwd'] as Map)[sessionId] as String,
      ];

  /* ───────────────────────── to-device ───────────────────────── */

  static const _toDevicePage = 200;
  static const _drainRetry = Duration(seconds: 15);

  /// Start of the newest key sync that completed. A Megolm key is always
  /// queued *before* the message it unlocks is posted, so once a sync that
  /// started after we first saw a message has finished without its key, the
  /// key is never coming (the message predates this device or this member):
  /// it is undecryptable, not pending.
  DateTime _lastDrainStartedAt = DateTime.fromMillisecondsSinceEpoch(0);

  /// Messages waiting for a key → when they were first seen.
  final Map<String, DateTime> _awaitingKeys = {};

  /// Bumped whenever new session keys are stored; a message found
  /// undecryptable is re-checked only after that (no retry loops).
  int _keysGeneration = 0;
  final Map<String, int> _failedAtGeneration = {};

  Future<void>? _drainQueued;
  Future<void> _drainChain = Future.value();
  Timer? _drainRetryTimer;

  void _emitKeys(bool newKeys) {
    if (newKeys) _keysGeneration++;
    _keysArrived.add(newKeys);
  }

  /// Drain this device's to-device queue (room keys arrive here). Completes
  /// once a sync that started after this call has finished; never throws.
  Future<void> processToDevice() {
    if (!isAvailable) return Future.value();
    final queued = _drainQueued;
    if (queued != null) return queued;
    final run = _drainChain.then((_) {
      _drainQueued = null;
      return _doProcessToDevice();
    });
    _drainQueued = run;
    _drainChain = run;
    return run;
  }

  /// Handlers for to-device payload kinds other than room keys (e.g.
  /// `cross_signing_secrets`). They run after the drain, outside the lock.
  /// `senderKey` is the v3 signing key Olm authenticated the payload
  /// against: a handler accepts it only from a device whose current bundle
  /// is that key (see [currentBundleKey]).
  static final Map<
      String,
      Future<void> Function(String senderUserId, String senderDeviceId,
          Object? content, String senderKey)> toDeviceHandlers = {};

  Future<void> _doProcessToDevice() async {
    final startedAt = DateTime.now();
    var receivedKeys = false;
    var completed = false;
    final handled = <Future<void> Function()>[];
    try {
      for (var page = 0; page < 25; page++) {
        final fetched = await _locked(() async {
          final messages = (await api.e2eeV3FetchToDevice(deviceId))
              .whereType<Map>()
              .toList();
          if (messages.isEmpty) return 0;
          final state = await _loadState();
          final pk = await _loadPickleKey();
          var account = await _account(state, pk);

          for (final raw in messages) {
            try {
              final sender = await _deviceKeysOf(
                '${raw['sender_user_id']}',
                '${raw['sender_device_id']}',
              );
              if (sender == null) continue;
              final result = _olmDecrypt(state, pk, account, sender, {
                'message_type': raw['message_type'],
                'body': raw['body'],
              });
              account = result.account;
              final message = result.message;
              if (message == null) continue;
              if (message['kind'] != 'room_key') {
                final handler = toDeviceHandlers['${message['kind']}'];
                final senderUser = '${raw['sender_user_id']}';
                final senderDevice = '${raw['sender_device_id']}';
                final content = message['content'];
                final senderKey = '${sender['ed25519']}';
                if (handler != null) {
                  handled.add(() =>
                      handler(senderUser, senderDevice, content, senderKey));
                }
                continue;
              }
              final created = _call('inbound_from_room_key', {
                'message': message,
                'sender': sender,
                'pickle_key': pk,
              }) as Map<String, dynamic>;
              final sessionId = created['session_id'] as String;
              // A direct key never replaces a direct copy (that one reaches
              // further back) but takes over from a forwarded one.
              if (_storeInbound(state, sessionId, created['inbound'] as String,
                  forwarded: false)) {
                receivedKeys = true;
              }
            } catch (_) {
              // Undecryptable or malformed: drop it (acked below).
            }
          }
          state['account'] = account;
          await _saveState();
          await api.e2eeV3AckToDevice(deviceId, '${messages.last['id']}');
          return messages.length;
        });
        if (fetched < _toDevicePage) break;
      }
      completed = true;
      if (startedAt.isAfter(_lastDrainStartedAt)) _lastDrainStartedAt = startedAt;
      // Accepted channels consumed one-time keys: top up.
      try {
        await ensureReady();
      } catch (_) {}
    } catch (_) {
      // Network or server error: retried below while messages wait.
    } finally {
      for (final handle in handled) {
        try {
          await handle();
        } catch (_) {}
      }
      if (receivedKeys || _awaitingKeys.isNotEmpty) _emitKeys(receivedKeys);
      if (!completed && _awaitingKeys.isNotEmpty && _drainRetryTimer == null) {
        _drainRetryTimer = Timer(_drainRetry, () {
          _drainRetryTimer = null;
          unawaited(processToDevice());
        });
      }
    }
  }

  /* ───────────────────────── encrypt ───────────────────────── */

  /// Encrypt [body] for a conversation in v3 (only after [canWrite]).
  /// Returns the value for `messages.ciphertext`.
  Future<String> encrypt({
    required String channelId,
    required List<String> memberUserIds,
    required String body,
    required String nonce,
  }) {
    return _locked(() async {
      final state = await _loadState();
      final pk = await _loadPickleKey();
      final account = await _account(state, pk);
      final plan = await _planConversation([...memberUserIds, userId]);
      if (plan['write_v3'] != true) {
        throw StateError(
            'This conversation cannot be written in v3 (${plan['blocker']}).');
      }
      final members = [
        for (final pair in plan['members'] as List)
          ['${(pair as List)[0]}', '${pair[1]}'],
      ];
      final recipients = [
        for (final keys in plan['recipients'] as List)
          Map<String, dynamic>.from(keys as Map),
      ];
      for (final keys in recipients) {
        _checkPin(state, keys);
      }

      final now = DateTime.now().millisecondsSinceEpoch;
      final outbounds = Map<String, dynamic>.from(state['outbound'] as Map? ?? {});
      final inbound = Map<String, dynamic>.from(state['inbound'] as Map? ?? {});
      var outbound = outbounds[channelId] as String?;
      Map<String, dynamic>? status;
      if (outbound != null) {
        status = _call('outbound_status', {
          'outbound': outbound,
          'members': members,
          'now_ms': now,
          'pickle_key': pk,
        }) as Map<String, dynamic>;
      }
      if (outbound == null || status!['needs_rotation'] == true) {
        final created = _call('outbound_new', {
          'account': account,
          'channel_id': channelId,
          'now_ms': now,
          'pickle_key': pk,
        }) as Map<String, dynamic>;
        outbound = created['outbound'] as String;
        inbound[created['session_id'] as String] = created['own_inbound'];
        status = _call('outbound_status', {
          'outbound': outbound,
          'members': members,
          'now_ms': now,
          'pickle_key': pk,
        }) as Map<String, dynamic>;
      }
      state['inbound'] = inbound;

      final unshared = (status['unshared'] as List)
          .map((pair) => '${(pair as List)[0]}:${pair[1]}')
          .toSet();
      final pending = recipients
          .where((k) => unshared.contains('${k['user_id']}:${k['device_id']}'))
          .toList();
      if (pending.isNotEmpty) {
        // The key goes out before the message: receivers rely on that order.
        final encrypted = await _olmEncrypt(
          state,
          pk,
          account,
          pending,
          'room_key',
          status['room_key'],
        );
        if (encrypted.isNotEmpty) {
          await api.e2eeV3SendToDevice(deviceId, [
            for (final keys in pending)
              if (encrypted.containsKey('${keys['user_id']}:${keys['device_id']}'))
                {
                  'user_id': keys['user_id'],
                  'device_id': keys['device_id'],
                  ...encrypted['${keys['user_id']}:${keys['device_id']}']!,
                },
          ]);
          outbound = _call('outbound_mark_shared', {
            'outbound': outbound,
            'devices': [
              for (final keys in pending)
                if (encrypted.containsKey('${keys['user_id']}:${keys['device_id']}'))
                  ['${keys['user_id']}', '${keys['device_id']}'],
            ],
            'pickle_key': pk,
          })['outbound'] as String;
        }
      }

      final encrypted = _call('outbound_encrypt', {
        'account': account,
        'outbound': outbound,
        'body': body,
        'nonce': nonce,
        'now_ms': now,
        'pickle_key': pk,
      }) as Map<String, dynamic>;
      outbounds[channelId] = encrypted['outbound'];
      state['outbound'] = outbounds;
      await _saveState();
      return encrypted['wire'] as String;
    });
  }

  /* ───────────────────────── decrypt ───────────────────────── */

  /// Returns the plaintext, `null` while the session key may still arrive
  /// (pending), or throws when the message cannot be read.
  Future<String?> decrypt({
    required String channelId,
    required String authorId,
    required String messageId,
    required String ciphertext,
  }) async =>
      (await decryptDetailed(
        channelId: channelId,
        authorId: authorId,
        messageId: messageId,
        ciphertext: ciphertext,
      ))
          ?.text;

  /// [decrypt] that also reports the Megolm session and index (history
  /// sharing needs them).
  Future<V3Decrypted?> decryptDetailed({
    required String channelId,
    required String authorId,
    required String messageId,
    required String ciphertext,
  }) async {
    if (!isAvailable) throw StateError('E2EE v3 is not available');
    final info = _call('inspect', {'wire': ciphertext}) as Map<String, dynamic>;
    final sessionId = info['session_id'] as String;
    final state = await _loadState();
    final copies = _inboundCopies(state, sessionId);
    if (copies.isEmpty) {
      if (_failedAtGeneration[messageId] == _keysGeneration) {
        throw const V3UndecryptableException();
      }
      final firstSeen = _awaitingKeys[messageId] ?? DateTime.now();
      if (_lastDrainStartedAt.isAfter(firstSeen)) {
        _awaitingKeys.remove(messageId);
        _failedAtGeneration[messageId] = _keysGeneration;
        Telemetry.track('e2ee_v3_key_never_arrived');
        throw const V3UndecryptableException();
      }
      _awaitingKeys[messageId] = firstSeen;
      unawaited(processToDevice());
      return null;
    }
    _awaitingKeys.remove(messageId);
    _failedAtGeneration.remove(messageId);
    // Reading never mutates stored state: no lock and no state write.
    final pk = await _loadPickleKey();
    // Direct copy first; the forwarded one only for indices it alone reaches.
    Map<String, dynamic>? out;
    String? used;
    for (final inbound in copies) {
      used = inbound;
      try {
        out = _call('inbound_decrypt', {
          'inbound': inbound,
          'wire': ciphertext,
          'channel_id': channelId,
          'author_id': authorId,
          'message_id': messageId,
          'guard': null,
          'pickle_key': pk,
        }) as Map<String, dynamic>;
        break;
      } on E2eeCoreException {
        // Not reachable with this copy: try the next one.
      }
    }
    if (out == null) {
      Telemetry.track('e2ee_decrypt_failed_v3');
      throw const V3UndecryptableException();
    }
    final message = out['message'] as Map;
    // A key sent by its device itself: that device must be one its user
    // approved (a device the server added cannot author messages). A
    // forwarded copy is shown as such ("unverified history"): the device
    // that forwarded it was checked when the share was opened.
    if (message['authenticity'] != 'forwarded') {
      final sender = _sessionSender(used!);
      final verdict = sender == null
          ? SenderVerdict.reject
          : await _senderVerdict(sender.$1, sender.$2, sender.$3);
      if (verdict == SenderVerdict.wait) return null;
      // A removed device only ever trusted on first use: a message this
      // device accepted before (its replay record) stays readable, nothing
      // new.
      final recorded = verdict == SenderVerdict.history &&
          (await _loadReplay())[
                  '$sessionId:${asIntSafe(message['message_index'])}'] ==
              messageId;
      if (verdict == SenderVerdict.reject ||
          (verdict == SenderVerdict.history && !recorded)) {
        Telemetry.track('e2ee_v3_sender_refused');
        throw const V3UndecryptableException();
      }
    }
    final index = asIntSafe(message['message_index']);
    // Replay protection (the core's ReplayGuard rule): a (session, index)
    // pair belongs to one message id forever, so the server cannot show an
    // old ciphertext again as a different message.
    if (!await _claimReplay('$sessionId:$index', messageId)) {
      throw const V3UndecryptableException();
    }
    return V3Decrypted(
      text: message['body'] as String,
      sessionId: sessionId,
      messageIndex: index,
      forwarded: message['authenticity'] == 'forwarded',
    );
  }

  /// The sender recorded in a stored session copy (user, device, ed25519).
  static (String, String, String)? _sessionSender(String pickled) {
    try {
      final value = jsonDecode(pickled);
      if (value is! Map) return null;
      final user = value['sender_user_id'];
      final device = value['sender_device_id'];
      final key = value['sender_ed25519'];
      return user is String && device is String && key is String
          ? (user, device, key)
          : null;
    } catch (_) {
      return null;
    }
  }

  /* ───────────────────────── replay records ───────────────────────── */

  // An append-only log of `session:index<TAB>message id<TAB>.` lines: one small
  // append per newly read message instead of rewriting a map that grows with
  // the chat. Never compacted — records are never removed.
  Map<String, String>? _replay;
  File? _replayFile;
  Future<void> _replayWrites = Future.value();

  Future<Map<String, String>> _loadReplay() async {
    final cached = _replay;
    if (cached != null) return cached;
    final dir = await getApplicationSupportDirectory();
    final safe = _scope.replaceAll(RegExp(r'[^A-Za-z0-9]'), '_');
    final file = File('${dir.path}/e2ee_v3_replay_$safe.log');
    final records = <String, String>{};
    if (await file.exists()) {
      for (final line in await file.readAsLines()) {
        // `slot<TAB>id<TAB>.` — the end marker rejects a line torn by a crash.
        final parts = line.split('\t');
        if (parts.length != 3 || parts[2] != '.' || parts[0].isEmpty) continue;
        records.putIfAbsent(parts[0], () => parts[1]);
      }
    }
    _replayFile = file;
    return _replay ??= records;
  }

  /// Record that [slot] belongs to [messageId]; false when it already belongs
  /// to another message (a replay).
  Future<bool> _claimReplay(String slot, String messageId) async {
    final records = await _loadReplay();
    final owner = records[slot];
    if (owner != null) return owner == messageId;
    records[slot] = messageId; // synchronous with the check: no race
    final file = _replayFile!;
    _replayWrites = _replayWrites.then((_) => file.writeAsString(
          '$slot\t$messageId\t.\n',
          mode: FileMode.append,
          flush: true,
        ));
    await _replayWrites;
    return true;
  }

  /// One-shot variant for callers that do not listen to [keysArrived]
  /// (previews, attachments, gallery): waits for one key sync when the key
  /// is missing, then returns the text or throws.
  Future<String> decryptSettled({
    required String channelId,
    required String authorId,
    required String messageId,
    required String ciphertext,
  }) async {
    for (var attempt = 0; attempt < 2; attempt++) {
      final text = await decrypt(
        channelId: channelId,
        authorId: authorId,
        messageId: messageId,
        ciphertext: ciphertext,
      );
      if (text != null) return text;
      await processToDevice();
    }
    throw const V3UndecryptableException();
  }

  /* ───────────────────────── direct device messages ───────────────────────── */

  /// Encrypt a small payload for specific devices over Olm (e.g. a voice room
  /// key). Returns one ciphertext per `user:device`; devices without a v3
  /// bundle or reachable one-time key are absent — callers use v2 for them.
  Future<Map<String, Map<String, dynamic>>> encryptForDevices(
    List<({String userId, String deviceId})> targets,
    String kind,
    Map<String, dynamic> content,
  ) async {
    if (!isAvailable || targets.isEmpty) return {};
    if (!_ready && !await ensureReady()) return {};
    // The plan's recipients are every individually usable device (valid
    // bundle; verified, in strict mode); the rest get the v2 path.
    final plan = await _planConversation(targets.map((t) => t.userId));
    final wanted = {for (final t in targets) '${t.userId}:${t.deviceId}'};
    final recipients = [
      for (final keys in plan['recipients'] as List)
        if (wanted.contains('${(keys as Map)['user_id']}:${keys['device_id']}'))
          Map<String, dynamic>.from(keys),
    ];
    if (recipients.isEmpty) return {};
    return _locked(() async {
      final state = await _loadState();
      final pk = await _loadPickleKey();
      final account = await _account(state, pk);
      for (final keys in recipients) {
        _checkPin(state, keys);
      }
      final out = await _olmEncrypt(state, pk, account, recipients, kind, content);
      await _saveState();
      return out;
    });
  }

  /// The identity key that signed [targetUserId]'s v3 bundle for
  /// [targetDeviceId] (the bundle Olm authenticates its messages against),
  /// or null.
  Future<String?> vouchingIdentity(
      String targetUserId, String targetDeviceId) async {
    final checked =
        (await _queryDevices([targetUserId]))[targetUserId] ?? const [];
    final entry = checked
        .where((e) => '${e['device_id']}' == targetDeviceId)
        .firstOrNull;
    final vouchedBy = entry?['vouched_by'];
    return vouchedBy is String ? vouchedBy : null;
  }

  /// The v3 signing key of [targetUserId]'s current bundle for
  /// [targetDeviceId], with the identity key that vouches for it; null when
  /// there is none.
  Future<({String ed25519, String? vouchedBy})?> currentBundleKey(
      String targetUserId, String targetDeviceId) async {
    final checked = (await _queryDevices([targetUserId], force: true))[
            targetUserId] ??
        const [];
    final entry = checked
        .where((e) => '${e['device_id']}' == targetDeviceId)
        .firstOrNull;
    final keys = entry?['device_keys'];
    if (keys is! Map || keys['ed25519'] is! String) return null;
    final vouchedBy = entry?['vouched_by'];
    return (
      ed25519: keys['ed25519'] as String,
      vouchedBy: vouchedBy is String ? vouchedBy : null,
    );
  }

  /// Send a payload over Olm to one of this account's own devices through
  /// the server's to-device queue — only to the v3 bundle signed by
  /// [identityKey] (the v2 identity the user just compared), so the server
  /// cannot redirect it to a bundle of its own. Returns whether it was queued.
  Future<bool> sendToOwnDevice(
    String targetDeviceId,
    String identityKey,
    String kind,
    Map<String, dynamic> content,
  ) async {
    if (!isAvailable || targetDeviceId == deviceId) return false;
    if (!_ready && !await ensureReady()) return false;
    final checked =
        (await _queryDevices([userId], force: true))[userId] ?? const [];
    final entry = checked
        .where((e) => '${e['device_id']}' == targetDeviceId)
        .firstOrNull;
    final keys = entry?['device_keys'];
    if (keys is! Map || entry?['vouched_by'] != identityKey) return false;
    final recipient = Map<String, dynamic>.from(keys);
    return _locked(() async {
      final state = await _loadState();
      final pk = await _loadPickleKey();
      final account = await _account(state, pk);
      final out =
          await _olmEncrypt(state, pk, account, [recipient], kind, content);
      await _saveState();
      final ciphertext = out['$userId:$targetDeviceId'];
      if (ciphertext == null) return false;
      await api.e2eeV3SendToDevice(deviceId, [
        {'user_id': userId, 'device_id': targetDeviceId, ...ciphertext},
      ]);
      return true;
    });
  }

  /// Send a payload over Olm to the devices of another user that may receive
  /// this account's encrypted content: the recipient rule of a conversation
  /// with them (strict mode included). Devices without a v3 bundle get
  /// nothing. Returns how many devices it was queued for. Same as
  /// `sendToUserDevicesV3` on web.
  Future<int> sendToUserDevices(
    String targetUserId,
    String kind,
    Map<String, dynamic> content,
  ) async {
    if (!isAvailable || targetUserId == userId) return 0;
    if (!_ready && !await ensureReady()) return 0;
    final plan = await _planConversation([targetUserId]);
    final recipients = [
      for (final keys in plan['recipients'] as List)
        if ((keys as Map)['user_id'] == targetUserId)
          Map<String, dynamic>.from(keys),
    ];
    if (recipients.isEmpty) return 0;
    return _locked(() async {
      final state = await _loadState();
      final pk = await _loadPickleKey();
      final account = await _account(state, pk);
      for (final keys in recipients) {
        _checkPin(state, keys);
      }
      final out =
          await _olmEncrypt(state, pk, account, recipients, kind, content);
      await _saveState();
      final messages = [
        for (final keys in recipients)
          if (out['${keys['user_id']}:${keys['device_id']}'] != null)
            {
              'user_id': keys['user_id'],
              'device_id': keys['device_id'],
              ...out['${keys['user_id']}:${keys['device_id']}']!,
            },
      ];
      if (messages.isNotEmpty) await api.e2eeV3SendToDevice(deviceId, messages);
      return messages.length;
    });
  }

  /// Whether a to-device payload Olm authenticated against [senderKey] (the
  /// sending device's v3 signing key) is accepted as [senderUserId]'s: the
  /// sender rule. A removed device sends nothing new, so history counts as
  /// reject; wait means its records are still syncing.
  Future<SenderVerdict> deviceSenderVerdict(
    String senderUserId,
    String senderDeviceId,
    String senderKey,
  ) async {
    final verdict = await _senderVerdict(senderUserId, senderDeviceId, senderKey);
    return verdict == SenderVerdict.history ? SenderVerdict.reject : verdict;
  }

  /// Decrypt a payload sent with [encryptForDevices]. Olm authenticates the
  /// sending device.
  Future<({String kind, Object? content})> decryptFromDevice(
    String senderUserId,
    String senderDeviceId,
    Map<String, dynamic> ciphertext,
  ) async {
    if (!isAvailable) throw StateError('E2EE v3 is not available');
    final sender = await _deviceKeysOf(senderUserId, senderDeviceId);
    if (sender == null) throw StateError('Unknown sender device');
    // Only a device its user approved may send this (e.g. a call room key).
    final verdict = await _senderVerdict(
        senderUserId, senderDeviceId, sender['ed25519'] as String);
    if (verdict == SenderVerdict.wait) throw const SenderPendingException();
    // History too: a removed device sends nothing new.
    if (verdict == SenderVerdict.reject || verdict == SenderVerdict.history) {
      throw StateError('Sender device is not approved by its owner');
    }
    return _locked(() async {
      final state = await _loadState();
      final pk = await _loadPickleKey();
      final account = await _account(state, pk);
      final result = _olmDecrypt(state, pk, account, sender, ciphertext);
      state['account'] = result.account;
      await _saveState();
      final message = result.message;
      if (message == null) throw const V3UndecryptableException();
      return (kind: '${message['kind']}', content: message['content']);
    });
  }

  /* ───────────────────────── history sharing ───────────────────────── */

  static const maxSharedSessions = 64;

  /// Export the Megolm sessions behind [messages] (v3 ones this device can
  /// read), each from the oldest shared message on — never earlier.
  Future<({List<Map<String, dynamic>> sessions, int messageCount})>
      exportSessionsForHistory(
    String channelId,
    List<({String id, String authorId, String ciphertext})> messages,
  ) async {
    final firstIndex = <String, int>{};
    final sessionOf = <String, String>{};
    for (final message in messages) {
      if (!isV3Ciphertext(message.ciphertext)) continue;
      try {
        final result = await decryptDetailed(
          channelId: channelId,
          authorId: message.authorId,
          messageId: message.id,
          ciphertext: message.ciphertext,
        );
        if (result == null) continue;
        sessionOf[message.id] = result.sessionId;
        final known = firstIndex[result.sessionId];
        if (known == null || result.messageIndex < known) {
          firstIndex[result.sessionId] = result.messageIndex;
        }
      } catch (_) {
        // Not readable here: cannot be shared from this device.
      }
    }
    if (firstIndex.isEmpty) return (sessions: <Map<String, dynamic>>[], messageCount: 0);
    return _locked(() async {
      final state = await _loadState();
      final pk = await _loadPickleKey();
      final sessions = <Map<String, dynamic>>[];
      for (final entry in firstIndex.entries.take(maxSharedSessions)) {
        for (final pickled in _inboundCopies(state, entry.key)) {
          final out = _call('inbound_export_from', {
            'inbound': pickled,
            'index': entry.value,
            'pickle_key': pk,
          }) as Map<String, dynamic>;
          final exported = out['export'];
          if (exported is Map) {
            sessions.add(Map<String, dynamic>.from(exported));
            break;
          }
        }
      }
      final exportedIds = sessions.map((s) => s['session_id']).toSet();
      final count = sessionOf.values.where(exportedIds.contains).length;
      return (sessions: sessions, messageCount: count);
    });
  }

  /// Import sessions from a (verified) history share for [channelId]. A
  /// session shared by its own sender device ([sharedBy], from the share's
  /// verified signature) counts as direct; others are forwarded ("unverified
  /// history"). Copies already held are kept. When the original sender device
  /// is still listed, its Ed25519 key must match.
  Future<int> importSharedSessions(
    String channelId,
    List<dynamic> exports, {
    ({String userId, String deviceId})? sharedBy,
  }) =>
      _importExports(exports.take(maxSharedSessions),
          channelId: channelId, sharedBy: sharedBy);

  /// Max sessions in one transfer between the account's own devices.
  static const maxTransferredSessions = 2500;

  /// Export the sessions in [firstIndex] (session id → the oldest message
  /// index to share from), for a history transfer to another of the
  /// account's devices. Sessions this device cannot reach that far back in
  /// are left out.
  Future<List<Map<String, dynamic>>> exportSessionsAt(
      Map<String, int> firstIndex) async {
    if (!isAvailable || firstIndex.isEmpty) return const [];
    return _locked(() async {
      final state = await _loadState();
      final pk = await _loadPickleKey();
      final sessions = <Map<String, dynamic>>[];
      for (final entry in firstIndex.entries.take(maxTransferredSessions)) {
        for (final pickled in _inboundCopies(state, entry.key)) {
          try {
            final out = _call('inbound_export_from', {
              'inbound': pickled,
              'index': entry.value,
              'pickle_key': pk,
            }) as Map<String, dynamic>;
            final exported = out['export'];
            if (exported is Map) {
              sessions.add(Map<String, dynamic>.from(exported));
              break;
            }
          } on E2eeCoreException {
            // Unreadable copy: try the other one.
          }
        }
      }
      return sessions;
    });
  }

  /// Import the sessions another device of this account sent with a history
  /// transfer (the caller checked it is approved and Olm authenticated it).
  /// Sessions that device created itself count as direct; the rest are
  /// forwarded ("unverified history"). Copies already held are kept.
  Future<int> importSessionsFromOwnDevice(
          String senderDeviceId, List<dynamic> exports) =>
      _importExports(exports.take(maxTransferredSessions),
          sharedBy: (userId: userId, deviceId: senderDeviceId));

  Future<int> _importExports(
    Iterable<dynamic> exports, {
    String? channelId,
    ({String userId, String deviceId})? sharedBy,
  }) async {
    if (!isAvailable) return 0;
    final candidates = <Map<String, dynamic>>[];
    for (final raw in exports) {
      if (raw is! Map) continue;
      final exported = Map<String, dynamic>.from(raw);
      if (exported['session_id'] is! String || exported['channel_id'] is! String) {
        continue;
      }
      if (channelId != null && exported['channel_id'] != channelId) continue;
      try {
        final listed = await _deviceKeysOf(
          '${exported['sender_user_id']}',
          '${exported['sender_device_id']}',
        );
        if (listed != null && listed['ed25519'] != exported['sender_ed25519']) {
          continue;
        }
        // Shared by its own author device: judge that key now, while the
        // device is listed, so its messages stay readable once it is removed
        // if its owner's identity vouches for it (the verdict pins it).
        if (sharedBy != null &&
            sharedBy.userId == exported['sender_user_id'] &&
            sharedBy.deviceId == exported['sender_device_id'] &&
            exported['sender_ed25519'] is String) {
          await _senderVerdict(sharedBy.userId, sharedBy.deviceId,
                  exported['sender_ed25519'] as String)
              .catchError((_) => SenderVerdict.reject);
        }
      } catch (_) {
        continue;
      }
      candidates.add(exported);
    }
    if (candidates.isEmpty) return 0;
    final imported = await _locked(() async {
      final state = await _loadState();
      final pk = await _loadPickleKey();
      var count = 0;
      var pinned = false;
      for (final exported in candidates) {
        try {
          final out = _call('inbound_from_export', {
            'export': exported,
            'pickle_key': pk,
            if (sharedBy != null) 'shared_by_user': sharedBy.userId,
            if (sharedBy != null) 'shared_by_device': sharedBy.deviceId,
          }) as Map<String, dynamic>;
          if (_storeInbound(
            state,
            out['session_id'] as String,
            out['inbound'] as String,
            forwarded: out['forwarded'] == true,
          )) {
            count++;
          }
          // Shared by its own author device, whose signed share was
          // accepted (v2 sender rule): remember that key, so its messages
          // stay readable once the device is removed.
          if (out['forwarded'] != true) {
            final pins = Map<String, dynamic>.from(state['pins'] as Map? ?? {});
            final slot =
                '${exported['sender_user_id']}:${exported['sender_device_id']}';
            if (pins[slot] == null && exported['sender_ed25519'] is String) {
              pins[slot] = exported['sender_ed25519'];
              state['pins'] = pins;
              pinned = true;
            }
          }
        } on E2eeCoreException {
          // Malformed entry: skip it.
        }
      }
      if (count > 0 || pinned) await _saveState();
      return count;
    });
    if (imported > 0) _emitKeys(true);
    return imported;
  }
}

/// Thrown by [E2eeV3Engine.canWrite] instead of falling back to v2.
class V3RequiredException implements Exception {
  const V3RequiredException(this.reason);

  final WriteBlocked reason;

  @override
  String toString() => switch (reason) {
        WriteBlocked.unchecked =>
          'Not sent: the encryption keys of this conversation could not be checked. Try again in a moment.',
        WriteBlocked.downgraded =>
          'Not sent: a device in this conversation no longer offers the current encryption (v3) it used before. The server may be trying to force the older protocol; check the devices from the shield icon.',
        WriteBlocked.v2Only =>
          'Not sent: a device in this conversation only supports the older encryption, which this app no longer writes. It must be updated first.',
      };
}

/// A decrypted v3 message.
class V3Decrypted {
  const V3Decrypted({
    required this.text,
    required this.sessionId,
    required this.messageIndex,
    required this.forwarded,
  });

  final String text;
  final String sessionId;
  final int messageIndex;

  /// The key came from a history share, not from the author's device.
  final bool forwarded;
}

/// This device cannot read the message (and never will, unless new keys
/// arrive — e.g. a history share).
class V3UndecryptableException implements Exception {
  const V3UndecryptableException();

  @override
  String toString() => 'Undecryptable E2EE v3 message';
}

/// Olm payload kind of a server-voice room key (same as the web client).
const voiceRoomKeyKind = 'voice_room_key';

/// True when a stored `ciphertext` is a v3 (Megolm) message. Pure Dart.
bool isV3Ciphertext(String? ciphertext) {
  if (ciphertext == null || ciphertext.isEmpty) return false;
  try {
    final decoded = jsonDecode(utf8.decode(base64Decode(ciphertext)));
    return decoded is Map && decoded['v'] == 3;
  } catch (_) {
    return false;
  }
}

int asIntSafe(Object? value) =>
    value is num ? value.toInt() : int.tryParse('$value') ?? 0;
