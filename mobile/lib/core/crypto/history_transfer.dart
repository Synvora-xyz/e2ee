import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:webcrypto/webcrypto.dart';

/// History transfer between two devices of the same account (v2): the
/// encryption. The flow is in history_transfer_flow.dart.
///
/// Same wire format as web/src/lib/deviceHistoryTransfer.ts (shared vector:
/// test-vectors/history-transfer-vectors.json). The sender encrypts the history under
/// a fresh AES-GCM-256 key, with the account, the transfer and both device
/// ids as additional data, and leaves the blob on the server's relay; the
/// key and the blob's SHA-256 go over Olm to an approved device of the same
/// account only. The server can neither read nor replace the history, and
/// there is no code for people to compare.
///
/// (v1 — an ECDH key published through the server and a 24-bit code — let a
/// hostile relay substitute its own key or seal a forged history. Gone.)

const historyTransferKind = 'history_transfer';
const maxTransferItems = 20000;

/// Megolm sessions in one transfer (as many as a key backup holds).
const maxTransferSessions = 2500;
const _maxSessionChars = 8000;
const _maxContentChars = 100000;
const _maxIdChars = 64;
const _algorithm = 'AES-GCM-256';
const _formatVersion = 2;

/// Who and what a transfer is bound to: part of the AES-GCM additional data.
class TransferContext {
  const TransferContext({
    required this.userId,
    required this.transferId,
    required this.senderDeviceId,
    required this.receiverDeviceId,
  });

  final String userId;
  final String transferId;
  final String senderDeviceId;
  final String receiverDeviceId;
}

/// What the sending device sends over Olm to the receiving one.
class TransferKeyMessage {
  const TransferKeyMessage({
    required this.transferId,
    required this.key,
    required this.sha256,
    required this.itemCount,
  });

  final String transferId;
  final String key;
  final String sha256;
  final int itemCount;

  Map<String, dynamic> toJson() => {
        'transfer_id': transferId,
        'key': key,
        'sha256': sha256,
        'item_count': itemCount,
      };
}

class SealedHistory {
  const SealedHistory({required this.blob, required this.key, required this.sha256});

  final String blob;
  final String key;
  final String sha256;
}

Uint8List transferAdditionalData(TransferContext context) =>
    Uint8List.fromList(utf8.encode([
      'synvora-history-transfer-v2',
      context.userId,
      context.transferId,
      context.senderDeviceId,
      context.receiverDeviceId,
    ].join('\n')));

/// Sender side: encrypt the history for one transfer.
///
/// [sessions]: the Megolm sessions (E2EE v3) the sender holds for these
/// conversations, as exported for a key backup: with them the receiver reads
/// the v3 messages and their attachments (photos) from the server itself.
/// Optional in the bundle, so older receivers keep reading `items`.
Future<SealedHistory> sealHistory(
  List<Map<String, dynamic>> items,
  TransferContext context, {
  List<Map<String, dynamic>> sessions = const [],
}) {
  final random = Random.secure();
  final key = Uint8List.fromList(List.generate(32, (_) => random.nextInt(256)));
  final iv = Uint8List.fromList(List.generate(12, (_) => random.nextInt(256)));
  return sealWith(key, iv, items, context, sessions: sessions);
}

/// [sealHistory] with a given key and IV (tests and vectors only).
Future<SealedHistory> sealWith(
  Uint8List rawKey,
  Uint8List iv,
  List<Map<String, dynamic>> items,
  TransferContext context, {
  List<Map<String, dynamic>> sessions = const [],
}) async {
  final canonical = validateItems(items);
  validateSessions(sessions);
  final aes = await AesGcmSecretKey.importRawKey(rawKey);
  // Same key order as the web client, so both produce identical bytes;
  // `sessions` only when there are some (the bundle is unchanged otherwise).
  final plaintext = utf8.encode(jsonEncode({
    'v': _formatVersion,
    'items': canonical,
    if (sessions.isNotEmpty) 'sessions': sessions,
  }));
  final ct = await aes.encryptBytes(plaintext, iv,
      additionalData: transferAdditionalData(context));
  final envelope = jsonEncode({
    'v': _formatVersion,
    'alg': _algorithm,
    'iv': base64Encode(iv),
    'ct': base64Encode(ct),
  });
  final blob = base64Encode(utf8.encode(envelope));
  return SealedHistory(
    blob: blob,
    key: base64Encode(rawKey),
    sha256: await _sha256Base64(blob),
  );
}

/// Receiver side: check the blob against the hash that came over Olm, then
/// decrypt it. Throws on any mismatch, a wrong context or invalid items.
Future<List<Map<String, dynamic>>> openHistory(
  String blob,
  TransferKeyMessage message,
  TransferContext context,
) async =>
    (await openHistoryBundle(blob, message, context)).items;

/// [openHistory], with the Megolm sessions the transfer carries too.
Future<({List<Map<String, dynamic>> items, List<Map<String, dynamic>> sessions})>
    openHistoryBundle(
  String blob,
  TransferKeyMessage message,
  TransferContext context,
) async {
  if (message.transferId != context.transferId) {
    throw const FormatException('Transfer id mismatch');
  }
  if (await _sha256Base64(blob) != message.sha256) {
    throw const FormatException('History transfer blob does not match its hash');
  }
  final envelope = jsonDecode(utf8.decode(base64Decode(blob)));
  if (envelope is! Map ||
      envelope['v'] != _formatVersion ||
      envelope['alg'] != _algorithm ||
      envelope['iv'] is! String ||
      envelope['ct'] is! String) {
    throw const FormatException('Unsupported history transfer format');
  }
  final aes = await AesGcmSecretKey.importRawKey(base64Decode(message.key));
  final plaintext = await aes.decryptBytes(
    base64Decode(envelope['ct'] as String),
    base64Decode(envelope['iv'] as String),
    additionalData: transferAdditionalData(context),
  );
  final bundle = jsonDecode(utf8.decode(plaintext));
  if (bundle is! Map || bundle['v'] != _formatVersion) {
    throw const FormatException('Unsupported history transfer bundle');
  }
  return (
    items: validateItems(bundle['items']),
    sessions: validateSessions(bundle['sessions'] ?? const []),
  );
}

/// The sessions as maps, or a [FormatException]. Only the shape is checked
/// here; the v3 engine checks each key when importing it.
List<Map<String, dynamic>> validateSessions(Object? sessions) {
  if (sessions is! List || sessions.length > maxTransferSessions) {
    throw const FormatException('Invalid history transfer sessions');
  }
  return [
    for (final session in sessions)
      if (session is Map &&
          _isId(session['session_id']) &&
          _isId(session['channel_id']) &&
          jsonEncode(session).length <= _maxSessionChars)
        Map<String, dynamic>.from(session)
      else
        throw const FormatException('Invalid history transfer session'),
  ];
}

/// The Olm payload as sent, or null when it is not a well-formed one.
TransferKeyMessage? parseTransferKeyMessage(Object? content) {
  if (content is! Map) return null;
  final transferId = content['transfer_id'];
  final key = content['key'];
  final sha256 = content['sha256'];
  final itemCount = content['item_count'];
  if (transferId is! String || transferId.isEmpty || transferId.length > _maxIdChars) {
    return null;
  }
  if (key is! String || _decodedLength(key) != 32) return null;
  if (sha256 is! String || _decodedLength(sha256) != 32) return null;
  if (itemCount is! int || itemCount < 0 || itemCount > maxTransferItems) return null;
  return TransferKeyMessage(
    transferId: transferId,
    key: key,
    sha256: sha256,
    itemCount: itemCount,
  );
}

/// A random label for the relay record (the server requires one).
String randomTransferLabel() {
  final random = Random.secure();
  return base64Encode(List.generate(16, (_) => random.nextInt(256)));
}

/// The items in canonical form (fixed key order), or a [FormatException].
List<Map<String, dynamic>> validateItems(Object? items) {
  if (items is! List || items.length > maxTransferItems) {
    throw const FormatException('Invalid history transfer items');
  }
  return [
    for (final item in items)
      if (item is Map &&
          _isId(item['channelId']) &&
          _isId(item['messageId']) &&
          _isId(item['authorId']) &&
          item['content'] is String &&
          (item['content'] as String).length <= _maxContentChars &&
          item['createdAt'] is String &&
          (item['createdAt'] as String).length <= _maxIdChars)
        {
          'channelId': item['channelId'],
          'messageId': item['messageId'],
          'authorId': item['authorId'],
          'content': item['content'],
          'createdAt': item['createdAt'],
        }
      else
        throw const FormatException('Invalid history transfer item'),
  ];
}

bool _isId(Object? value) =>
    value is String && value.isNotEmpty && value.length <= _maxIdChars;

int _decodedLength(String value) {
  try {
    return base64Decode(value).length;
  } catch (_) {
    return -1;
  }
}

Future<String> _sha256Base64(String text) async =>
    base64Encode(await Hash.sha256.digestBytes(utf8.encode(text)));
