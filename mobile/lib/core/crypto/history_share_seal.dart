import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:webcrypto/webcrypto.dart';

/// History shares with someone who joined a chat later (history_share.dart):
/// the encryption, E2EE v3 style.
///
/// Same wire format as web/src/lib/historyShareSeal.ts (shared vector:
/// test-vectors/history-share-vectors.json). The sharing device encrypts the share
/// under a fresh AES-GCM-256 key, with the chat, itself and the recipient as
/// additional data, and stores the blob on the server. The key and the
/// blob's SHA-256 go over Olm to the recipient's devices that this account's
/// recipient rules allow; a recipient opens only a blob matching that hash,
/// with the key from a device Olm authenticated.
///
/// Shares written before 2026-11 are signed v2 envelopes; they stay
/// readable, and nothing writes them any more (S-60).

/// Olm payload kind carrying a share's key (see [ShareKeyMessage]).
const historyShareKeyKind = 'history_share_key';

/// Messages in one share (the server's limit).
const maxShareItems = 100;

const _blobKind = 'history_share';
const _formatVersion = 1;
const _algorithm = 'AES-GCM-256';
const _maxIdChars = 64;

/// Who and what a share is bound to: part of the AES-GCM additional data.
class ShareContext {
  const ShareContext({
    required this.channelId,
    required this.senderUserId,
    required this.senderDeviceId,
    required this.recipientUserId,
  });

  final String channelId;
  final String senderUserId;
  final String senderDeviceId;
  final String recipientUserId;
}

/// What the sharing device sends over Olm to each recipient device.
class ShareKeyMessage {
  const ShareKeyMessage({
    required this.channelId,
    required this.key,
    required this.sha256,
    required this.itemCount,
  });

  final String channelId;

  /// AES-256 key, base64.
  final String key;

  /// SHA-256 of the blob as stored (UTF-8 of its base64 text), base64.
  final String sha256;
  final int itemCount;

  Map<String, dynamic> toJson() => {
        'channel_id': channelId,
        'key': key,
        'sha256': sha256,
        'item_count': itemCount,
      };
}

class SealedShare {
  const SealedShare({required this.blob, required this.key, required this.sha256});

  /// The stored blob: base64 of `{"kind":"history_share","v":1,"alg","iv","ct"}`.
  final String blob;
  final String key;
  final String sha256;
}

Uint8List shareAdditionalData(ShareContext context) =>
    Uint8List.fromList(utf8.encode([
      'synvora-history-share-v1',
      context.channelId,
      context.senderUserId,
      context.senderDeviceId,
      context.recipientUserId,
    ].join('\n')));

/// Sender side: encrypt [bundleJson] (the share's content) for one recipient.
Future<SealedShare> sealShare(String bundleJson, ShareContext context) {
  final random = Random.secure();
  final key = Uint8List.fromList(List.generate(32, (_) => random.nextInt(256)));
  final iv = Uint8List.fromList(List.generate(12, (_) => random.nextInt(256)));
  return sealShareWith(key, iv, bundleJson, context);
}

/// [sealShare] with a given key and IV (tests and vectors only).
Future<SealedShare> sealShareWith(
  Uint8List rawKey,
  Uint8List iv,
  String bundleJson,
  ShareContext context,
) async {
  _validateContext(context);
  final aes = await AesGcmSecretKey.importRawKey(rawKey);
  final ct = await aes.encryptBytes(utf8.encode(bundleJson), iv,
      additionalData: shareAdditionalData(context));
  // Same key order as the web client, so both produce identical bytes.
  final envelope = jsonEncode({
    'kind': _blobKind,
    'v': _formatVersion,
    'alg': _algorithm,
    'iv': base64Encode(iv),
    'ct': base64Encode(ct),
  });
  final blob = base64Encode(utf8.encode(envelope));
  return SealedShare(
    blob: blob,
    key: base64Encode(rawKey),
    sha256: await shareBlobHash(blob),
  );
}

/// Whether a stored share is in this format (else: a v2 envelope).
bool isSealedShare(String ciphertext) {
  try {
    final envelope = jsonDecode(utf8.decode(base64Decode(ciphertext)));
    return envelope is Map && envelope['kind'] == _blobKind;
  } catch (_) {
    return false;
  }
}

/// Receiver side: check the blob against the hash that came over Olm, then
/// decrypt it. Returns the share's content (JSON text). Throws on any
/// mismatch or a wrong context.
Future<String> openShare(
  String blob,
  ShareKeyMessage message,
  ShareContext context,
) async {
  _validateContext(context);
  if (message.channelId != context.channelId) {
    throw const FormatException('History share chat mismatch');
  }
  if (await shareBlobHash(blob) != message.sha256) {
    throw const FormatException('History share blob does not match its hash');
  }
  final envelope = jsonDecode(utf8.decode(base64Decode(blob)));
  if (envelope is! Map ||
      envelope['kind'] != _blobKind ||
      envelope['v'] != _formatVersion ||
      envelope['alg'] != _algorithm ||
      envelope['iv'] is! String ||
      envelope['ct'] is! String) {
    throw const FormatException('Unsupported history share format');
  }
  final aes = await AesGcmSecretKey.importRawKey(base64Decode(message.key));
  final plaintext = await aes.decryptBytes(
    base64Decode(envelope['ct'] as String),
    base64Decode(envelope['iv'] as String),
    additionalData: shareAdditionalData(context),
  );
  return utf8.decode(plaintext);
}

/// The Olm payload as sent, or null when it is not a well-formed one.
ShareKeyMessage? parseShareKeyMessage(Object? content) {
  if (content is! Map) return null;
  final channelId = content['channel_id'];
  final key = content['key'];
  final sha256 = content['sha256'];
  final itemCount = content['item_count'];
  if (!_isId(channelId)) return null;
  if (key is! String || _decodedLength(key) != 32) return null;
  if (sha256 is! String || _decodedLength(sha256) != 32) return null;
  if (itemCount is! int || itemCount < 0 || itemCount > maxShareItems) {
    return null;
  }
  return ShareKeyMessage(
    channelId: channelId as String,
    key: key,
    sha256: sha256,
    itemCount: itemCount,
  );
}

/// SHA-256 of a stored blob (UTF-8 of its base64 text), base64.
Future<String> shareBlobHash(String blob) async =>
    base64Encode(await Hash.sha256.digestBytes(utf8.encode(blob)));

void _validateContext(ShareContext context) {
  if (!_isId(context.channelId) ||
      !_isId(context.senderUserId) ||
      !_isId(context.senderDeviceId) ||
      !_isId(context.recipientUserId)) {
    throw const FormatException('Invalid history share context');
  }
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
