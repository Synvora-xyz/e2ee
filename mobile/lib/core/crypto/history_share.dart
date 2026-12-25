import 'dart:convert';

import '../models/synvora_models.dart';
import '../network/api_client.dart';
import '../storage/device_identity_storage.dart';
import '../storage/e2ee_storage.dart';
import '../storage/imported_history_store.dart';
import 'e2ee_v3/v3_engine.dart';
import 'history_share_seal.dart';
import 'message_device_pins.dart';
import 'message_e2ee.dart';
import 'recipient_policy.dart';

/// "Share message history" with someone who joined an encrypted chat later
/// (WhatsApp-style: up to 100 messages from the last 14 days) — the mobile
/// counterpart of web/src/lib/historyShare.ts.
///
/// Security model: the sharer sends *keys*, never text — per-message AES keys
/// for v2 messages, Megolm sessions exported from the oldest shared message on
/// for v3 ones. The new member reads the original ciphertexts from the server:
/// v2 authors' signatures are verified, v3 sessions are imported as
/// "forwarded" (labelled in the UI). History can be revealed, never forged.
/// The server posts a notice everyone in the chat sees.
///
/// The share itself is sealed under a fresh key bound to the chat, the
/// sharing device and the recipient (history_share_seal.dart); the key goes
/// over Olm to the recipient's devices before the share is stored. Shares
/// from before 2026-11 are signed v2 envelopes: still read, never written.
class HistoryShareService {
  HistoryShareService({
    required this.api,
    required this.messageStorage,
    required this.deviceIdentityStorage,
    required this.v3Engine,
  });

  final ApiClient api;
  final MessageE2eeStorage messageStorage;
  final DeviceIdentityStorage deviceIdentityStorage;
  final Future<E2eeV3Engine?> Function() v3Engine;

  static const int maxMessages = 100;
  static const Duration window = Duration(days: 14);

  /// How long a new share may wait for its key: it is queued before the
  /// share is stored, so after that this device was not one of its
  /// recipients.
  static const Duration _shareKeyWait = Duration(minutes: 10);

  /// Keys of shares never listed (expired, or not stored) go after the
  /// share's own lifetime.
  static const Duration _shareKeyTtl = Duration(days: 31);

  /// Keep the keys of sealed shares that arrive over Olm for [userId]. Call
  /// as soon as the account's v3 engine exists, before any to-device sync:
  /// a payload with no handler is acknowledged and lost.
  static void installKeyReceiver(String userId) {
    E2eeV3Engine.toDeviceHandlers[historyShareKeyKind] =
        (senderUserId, senderDeviceId, content, senderKey) async {
      if (senderUserId == userId) return;
      final message = parseShareKeyMessage(content);
      if (message == null) return;
      await ImportedHistoryStore.instance.updateShareKeys(userId, (keys) {
        keys[message.sha256] = {
          ...message.toJson(),
          'sender_user_id': senderUserId,
          'sender_device_id': senderDeviceId,
          'sender_key': senderKey,
          'at': DateTime.now().millisecondsSinceEpoch,
        };
      });
    };
  }

  /// Stop keeping share keys (sign-out).
  static void uninstallKeyReceiver() =>
      E2eeV3Engine.toDeviceHandlers.remove(historyShareKeyKind);

  /// Share what this device can read of [channelId]'s recent history with
  /// [recipientId]. Returns how many messages were shared.
  Future<int> share({
    required User currentUser,
    required String channelId,
    required String recipientId,
  }) async {
    final deviceId =
        (await deviceIdentityStorage.readDeviceId(currentUser.id))?.trim();
    final engine = await v3Engine();
    if (deviceId == null || deviceId.isEmpty || engine == null) {
      throw const ApiException(0, 'NO_DEVICE',
          'This device is not registered for encryption yet. Try again in a moment.');
    }

    final cutoff = DateTime.now().subtract(window);
    final recent = (await api.channelMessages(channelId, limit: maxMessages))
        .where((m) => m.isEncrypted && m.createdAt.isAfter(cutoff))
        .toList()
      ..sort((a, b) => b.createdAt.compareTo(a.createdAt));
    final shared = recent.take(maxMessages).toList();

    final v3 = await engine.exportSessionsForHistory(channelId, [
      for (final m in shared)
        if (isV3Ciphertext(m.ciphertext))
          (id: m.id, authorId: m.authorId, ciphertext: m.ciphertext!),
    ]);

    final privateKey =
        await importMessagePrivateKey(messageStorage, currentUser.id);
    final items = <Map<String, String>>[];
    for (final message in shared) {
      if (isV3Ciphertext(message.ciphertext)) continue;
      try {
        items.add({
          'm': message.id,
          'k': await exportMessageContentKey(
            messageStorage,
            currentUser.id,
            message.ciphertext!,
            deviceId: deviceId,
            senderUserId: message.authorId,
            privateKey: privateKey,
          ),
        });
      } catch (_) {
        // Not readable on this device: cannot be shared from here.
      }
    }
    if (items.isEmpty && v3.sessions.isEmpty) {
      throw const ApiException(
          0, 'NOTHING_TO_SHARE', 'There are no recent messages you can share.');
    }
    final count = items.length + v3.messageCount;
    final sealed = await sealShare(
      jsonEncode({
        'v': 1,
        'channel_id': channelId,
        'items': items,
        // Optional field: older clients keep importing `items`.
        if (v3.sessions.isNotEmpty) 'sessions': v3.sessions,
      }),
      ShareContext(
        channelId: channelId,
        senderUserId: currentUser.id,
        senderDeviceId: deviceId,
        recipientUserId: recipientId,
      ),
    );
    // The key goes out before the share is stored (as a room key before its
    // message): a recipient that sees the share already has it, or never will.
    final key = ShareKeyMessage(
      channelId: channelId,
      key: sealed.key,
      sha256: sealed.sha256,
      itemCount: count,
    );
    if (await engine.sendToUserDevices(
            recipientId, historyShareKeyKind, key.toJson()) ==
        0) {
      throw const ApiException(0, 'NO_KEYS',
          'This person has no encryption keys yet. Ask them to open Synvora first.');
    }
    await api.createHistoryShare(
      channelId,
      recipientId: recipientId,
      ciphertext: sealed.blob,
      itemCount: count,
    );
    return count;
  }

  /// Import every share addressed to [currentUser] that this device has not
  /// processed yet. Returns how many messages became readable.
  Future<int> importPending(User currentUser) async {
    final store = ImportedHistoryStore.instance;
    final processed = await store.processedShareIds(currentUser.id);
    List<JsonMap> shares;
    try {
      shares = await api.historyShares();
    } catch (_) {
      return 0;
    }
    // Keys of sealed shares come over Olm: take what is queued first.
    final pending = shares.where((share) =>
        !processed.contains(asString(share['id'])) &&
        isSealedShare(asString(share['ciphertext']) ?? ''));
    if (pending.isNotEmpty) await (await v3Engine())?.processToDevice();
    var imported = 0;
    final openedKeys = <String>[];
    for (final share in shares) {
      final shareId = asString(share['id']);
      final channelId = asString(share['channel_id']);
      final senderId = asString(share['sender_id']);
      final ciphertext = asString(share['ciphertext']);
      if (shareId == null || processed.contains(shareId)) continue;
      if (channelId == null || senderId == null || ciphertext == null) {
        processed.add(shareId);
        continue;
      }
      final sealed = isSealedShare(ciphertext);
      try {
        final count = await _importOne(
          currentUser,
          channelId,
          senderId,
          ciphertext,
          store,
          sealed: sealed,
          createdAt: DateTime.tryParse(asString(share['created_at']) ?? ''),
        );
        // Not decidable yet (key or sender records still on the way).
        if (count == null) continue;
        imported += count;
      } on SenderPendingException {
        // The sharer's device cannot be judged yet (this device was just
        // approved, its records still syncing): try again on the next run.
        continue;
      } on ApiException catch (error) {
        // Busy or failing server: also again on the next run.
        if (error.statusCode == 429 || error.statusCode >= 500) continue;
      } catch (_) {
        // Not addressed to this device (linked after the share) or malformed.
      }
      processed.add(shareId);
      if (sealed) openedKeys.add(await shareBlobHash(ciphertext));
    }
    await store.saveProcessedShareIds(currentUser.id, processed);
    final now = DateTime.now().millisecondsSinceEpoch;
    await store.updateShareKeys(currentUser.id, (keys) {
      keys.removeWhere((sha256, held) =>
          openedKeys.contains(sha256) ||
          held['at'] is! int ||
          now - (held['at'] as int) > _shareKeyTtl.inMilliseconds);
    }).catchError((Object _) {});
    return imported;
  }

  /// Open a share in the sealed format with the key that came over Olm.
  /// Null: not decidable yet (key or sender records still on the way).
  /// Throws when this device cannot open it (not a recipient, or a sender
  /// refused).
  Future<({String bundle, ({String userId, String deviceId}) sharer})?>
      _openSealed(
    User currentUser,
    String channelId,
    String senderId,
    String ciphertext,
    DateTime? createdAt,
  ) async {
    final sha256 = await shareBlobHash(ciphertext);
    final held =
        (await ImportedHistoryStore.instance.shareKeys(currentUser.id))[sha256];
    final message = parseShareKeyMessage(held);
    if (held == null || message == null) {
      final age = createdAt == null ? null : DateTime.now().difference(createdAt);
      if (age != null && age < _shareKeyWait) return null;
      throw StateError('This device cannot open this history share');
    }
    final senderUser = held['sender_user_id'];
    final senderDevice = held['sender_device_id'];
    final senderKey = held['sender_key'];
    // The server's record must name the device's own user and the chat the
    // key was sent for.
    if (senderUser is! String ||
        senderDevice is! String ||
        senderKey is! String ||
        senderUser != senderId ||
        message.channelId != channelId) {
      throw StateError('History share key does not match the share');
    }
    final engine = await v3Engine();
    if (engine == null) return null;
    // Only a device its user approved may share (as for its messages).
    final verdict =
        await engine.deviceSenderVerdict(senderUser, senderDevice, senderKey);
    if (verdict == SenderVerdict.wait) return null;
    if (verdict != SenderVerdict.accept) {
      throw StateError('The sharing device is not approved by its owner');
    }
    final bundle = await openShare(
      ciphertext,
      message,
      ShareContext(
        channelId: channelId,
        senderUserId: senderUser,
        senderDeviceId: senderDevice,
        recipientUserId: currentUser.id,
      ),
    );
    return (bundle: bundle, sharer: (userId: senderUser, deviceId: senderDevice));
  }

  /// Null when the share cannot be judged yet.
  Future<int?> _importOne(
    User currentUser,
    String channelId,
    String senderId,
    String ciphertext,
    ImportedHistoryStore store, {
    required bool sealed,
    required DateTime? createdAt,
  }) async {
    final String content;
    final ({String userId, String deviceId})? sharer;
    if (sealed) {
      final opened = await _openSealed(
          currentUser, channelId, senderId, ciphertext, createdAt);
      if (opened == null) return null;
      content = opened.bundle;
      sharer = opened.sharer;
    } else {
      // A v2 envelope (shares written before 2026-11), signed by the
      // sharing device.
      content = await decryptMessageCiphertext(
        messageStorage,
        currentUser.id,
        ciphertext,
        senderUserId: senderId,
      );
      sharer = _signedShareSender(ciphertext);
    }
    final bundle = jsonDecode(content);
    // The channel inside must match what the server recorded, so a bundle
    // cannot be replayed into another chat.
    if (bundle is! Map ||
        bundle['v'] != 1 ||
        bundle['channel_id'] != channelId ||
        bundle['items'] is! List) {
      return 0;
    }
    var imported = 0;
    final keys = <String, String>{};
    for (final item in (bundle['items'] as List).take(maxMessages)) {
      if (item is Map && item['m'] is String && item['k'] is String) {
        keys[item['m'] as String] = item['k'] as String;
      }
    }
    // v3: import the forwarded Megolm sessions; the chat then decrypts the
    // original messages itself.
    final sessions = bundle['sessions'];
    if (sessions is List && sessions.isNotEmpty) {
      final engine = await v3Engine();
      if (engine != null) {
        // A session shared by its own author's device is not "unverified".
        imported += await engine.importSharedSessions(
          channelId,
          sessions,
          sharedBy: sharer != null && sharer.userId == senderId ? sharer : null,
        );
      }
    }
    final transfer = <Map<String, dynamic>>[];
    for (final message in await _fetchOriginals(channelId, keys)) {
      // Imported only under the chat the share names (its own signed bundle
      // and the server record agree on it) and the message's author.
      if (message.channelId != channelId) continue;
      try {
        transfer.add({
          'channelId': channelId,
          'messageId': message.id,
          'authorId': message.authorId,
          'content': await decryptMessageWithSharedKey(
            message.ciphertext!,
            keys[message.id]!,
            senderUserId: message.authorId,
          ),
        });
      } catch (_) {
        // Signature or authentication failed: never import it.
      }
    }
    return imported + await store.importItems(currentUser.id, transfer);
  }

  /// The device that signed a share envelope (its signature was verified when
  /// the envelope was decrypted); null for an unsigned (legacy) envelope.
  static ({String userId, String deviceId})? _signedShareSender(String ciphertext) {
    try {
      final envelope = jsonDecode(utf8.decode(base64Decode(ciphertext)));
      if (envelope is! Map) return null;
      final user = envelope['sender_user_id'];
      final device = envelope['sender_device_id'];
      return envelope['signature'] is String && user is String && device is String
          ? (userId: user, deviceId: device)
          : null;
    } catch (_) {
      return null;
    }
  }

  /// The shared messages as stored on the server (signed ciphertexts).
  Future<List<Message>> _fetchOriginals(
    String channelId,
    Map<String, String> keys,
  ) async {
    final found = <Message>[];
    String? before;
    for (var page = 0; page < 10 && found.length < keys.length; page++) {
      final messages =
          await api.channelMessages(channelId, before: before, limit: 100);
      found.addAll(
          messages.where((m) => keys.containsKey(m.id) && m.isEncrypted));
      if (messages.length < 100) break;
      before = messages.first.id; // sorted oldest first
    }
    return found;
  }
}
