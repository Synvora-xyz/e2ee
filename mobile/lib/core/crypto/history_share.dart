import 'dart:convert';

import '../models/synvora_models.dart';
import '../network/api_client.dart';
import '../storage/device_identity_storage.dart';
import '../storage/e2ee_storage.dart';
import '../storage/imported_history_store.dart';
import 'e2ee_v3/v3_engine.dart';
import 'message_device_pins.dart';
import 'message_e2ee.dart';

/// "Share message history" with someone who joined an encrypted chat later
/// (WhatsApp-style: up to 100 messages from the last 14 days) — the mobile
/// counterpart of web/src/lib/historyShare.ts.
///
/// Security model: the sharer sends *keys*, never text, inside a signed E2EE
/// envelope addressed only to the new member's devices — per-message AES keys
/// for v2 messages, Megolm sessions exported from the oldest shared message on
/// for v3 ones. The new member reads the original ciphertexts from the server:
/// v2 authors' signatures are verified, v3 sessions are imported as
/// "forwarded" (labelled in the UI). History can be revealed, never forged.
/// The server posts a notice everyone in the chat sees.
class HistoryShareService {
  HistoryShareService({
    required this.api,
    required this.messageStorage,
    required this.deviceIdentityStorage,
    required this.signingContext,
    required this.v3Engine,
  });

  final ApiClient api;
  final MessageE2eeStorage messageStorage;
  final DeviceIdentityStorage deviceIdentityStorage;
  final Future<MessageSigningContext?> Function(String userId) signingContext;
  final Future<E2eeV3Engine?> Function() v3Engine;

  static const int maxMessages = 100;
  static const Duration window = Duration(days: 14);

  /// Share what this device can read of [channelId]'s recent history with
  /// [recipientId]. Returns how many messages were shared.
  Future<int> share({
    required User currentUser,
    required String channelId,
    required String recipientId,
  }) async {
    final ready = await resolveDmRecipientPublicKeys(
      api,
      messageStorage,
      currentUser,
      [recipientId],
    );
    final recipients = ready.recipients
        .where((recipient) => recipient.userId == recipientId)
        .toList();
    if (recipients.isEmpty) {
      throw const ApiException(0, 'NO_KEYS',
          'This person has no encryption keys yet. Ask them to open Synvora first.');
    }
    final signing = await signingContext(ready.user.id);
    if (signing == null) {
      throw const ApiException(0, 'NO_DEVICE',
          'This device is not registered for encryption yet. Try again in a moment.');
    }

    final cutoff = DateTime.now().subtract(window);
    final recent = (await api.channelMessages(channelId, limit: maxMessages))
        .where((m) => m.isEncrypted && m.createdAt.isAfter(cutoff))
        .toList()
      ..sort((a, b) => b.createdAt.compareTo(a.createdAt));
    final shared = recent.take(maxMessages).toList();

    final engine = await v3Engine();
    final v3 = engine == null
        ? (sessions: <Map<String, dynamic>>[], messageCount: 0)
        : await engine.exportSessionsForHistory(channelId, [
            for (final m in shared)
              if (isV3Ciphertext(m.ciphertext))
                (id: m.id, authorId: m.authorId, ciphertext: m.ciphertext!),
          ]);

    final privateKey =
        await importMessagePrivateKey(messageStorage, ready.user.id);
    final deviceId = await deviceIdentityStorage.readDeviceId(ready.user.id);
    final items = <Map<String, String>>[];
    for (final message in shared) {
      if (isV3Ciphertext(message.ciphertext)) continue;
      try {
        items.add({
          'm': message.id,
          'k': await exportMessageContentKey(
            messageStorage,
            ready.user.id,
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
    // The share travels as a v2 envelope (bound to this chat and
    // recipient): not written at all once this build writes no v2.
    if (!ApiClient.v2WriteBuildAllowed) {
      throw const ApiException(0, 'V2_WRITES_DISABLED',
          'Sharing history is not available in this version of the app.');
    }
    final ciphertext = await encryptMessageForRecipients(
      jsonEncode({
        'v': 1,
        'channel_id': channelId,
        'items': items,
        // Optional field: older clients keep importing `items`.
        if (v3.sessions.isNotEmpty) 'sessions': v3.sessions,
      }),
      recipients,
      senderUserId: ready.user.id,
      signing: signing,
    );
    final count = items.length + v3.messageCount;
    await api.createHistoryShare(
      channelId,
      recipientId: recipientId,
      ciphertext: ciphertext,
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
    var imported = 0;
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
      try {
        imported += await _importOne(
            currentUser, channelId, senderId, ciphertext, store);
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
    }
    await store.saveProcessedShareIds(currentUser.id, processed);
    return imported;
  }

  Future<int> _importOne(
    User currentUser,
    String channelId,
    String senderId,
    String ciphertext,
    ImportedHistoryStore store,
  ) async {
    final bundle = jsonDecode(await decryptMessageCiphertext(
      messageStorage,
      currentUser.id,
      ciphertext,
      senderUserId: senderId,
    ));
    // Signed by the sharer; the channel inside must match what the server
    // recorded, so a bundle cannot be replayed into another chat.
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
        final sharer = _signedShareSender(ciphertext);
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
