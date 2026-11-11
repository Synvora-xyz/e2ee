import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as c;
import 'package:flutter/foundation.dart' show visibleForTesting;
import '../storage/secure_storage.dart';
import 'package:webcrypto/webcrypto.dart';

import '../models/synvora_models.dart';
import '../network/api_client.dart';
import '../storage/accepted_content_store.dart';
import '../storage/device_identity_storage.dart';
import '../storage/e2ee_storage.dart';
import 'recipient_policy.dart';
import 'stable_trust.dart';
import 'message_device_pins.dart';
import 'e2ee_viewer.dart';
import '../telemetry.dart';

const _messageAlg = 'RSA-OAEP-256/AES-GCM-256';
// Envelopes carry a mandatory Ed25519 sender signature; the decrypt path
// rejects any envelope without a valid one, which blocks a malicious server
// from stripping the signature (or back-dating an unsigned v1 payload) to
// forge authorship.
const _currentEnvelopeVersion = 2;
// Scoped to the signed-in account (`viewer:sender:device`), like the
// recipient pins in message_device_pins.dart.
const _senderIdentityPinPrefix = 'synvora_mobile_sender_identity_pin:v2:';
const _unscopedSenderIdentityPinPrefix = 'synvora_mobile_sender_identity_pin:';
final _ed25519 = c.Ed25519();
const _pinStorage = appSecureStorage;

/// Signing material for outgoing encrypted payloads: the device's registered id
/// plus its Ed25519 identity keypair. Required: nothing is sent unsigned.
class MessageSigningContext {
  const MessageSigningContext({
    required this.deviceId,
    required this.identityPublicKeyBase64,
    required this.identityPrivateKeyBase64,
  });

  final String deviceId;
  final String identityPublicKeyBase64;
  final String identityPrivateKeyBase64;
}
const _channelPermissionTargetRole = 0;
const _channelPermissionTargetUser = 1;
final BigInt _permissionViewChannel = BigInt.one << 0;
final BigInt _permissionAdministrator = BigInt.one << 29;

class MessageRecipientPublicKey {
  const MessageRecipientPublicKey({
    required this.userId,
    required this.publicKeyBase64,
    this.deviceId,
  });

  final String userId;
  final String publicKeyBase64;
  final String? deviceId;
}

class EnsureMessageE2eeReadyResult {
  const EnsureMessageE2eeReadyResult({
    required this.identity,
    required this.user,
  });

  final StoredMessageIdentity identity;
  final User user;
}

/// The sending device must always be able to read what it sends. The server
/// only lists keys it has recorded; when this device's key is missing there
/// (no device id yet — e.g. push registration failed, as on the iOS
/// simulator — or its upload is still in flight) while the account has other
/// per-device keys, the account-level key is filtered out and this device got
/// no copy: its own messages and attachments showed as "encrypted". Adding a
/// device-less copy wrapped to our own key closes that gap; decryption tries
/// every copy addressed to this user.
void _ensureSelfRecipient(
  List<MessageRecipientPublicKey> recipients,
  String selfUserId,
  StoredMessageIdentity identity,
) {
  final alreadyCovered = recipients.any(
    (recipient) =>
        recipient.userId == selfUserId &&
        recipient.publicKeyBase64 == identity.publicKeyBase64,
  );
  if (alreadyCovered) return;
  recipients.add(MessageRecipientPublicKey(
    userId: selfUserId,
    publicKeyBase64: identity.publicKeyBase64,
  ));
}

class ResolveRecipientPublicKeysResult {
  const ResolveRecipientPublicKeysResult({
    required this.identity,
    required this.user,
    required this.recipients,
    required this.missingUserIds,
  });

  final StoredMessageIdentity identity;
  final User user;
  final List<MessageRecipientPublicKey> recipients;
  final List<String> missingUserIds;
}

Future<EnsureMessageE2eeReadyResult> ensureCurrentUserMessageE2eeReady(
  ApiClient api,
  MessageE2eeStorage storage,
  User user,
) async {
  var identity = await storage.readMessageIdentity(user.id);
  identity ??= await _generateMessageIdentity(storage, user.id);

  // The key is published per device only (ensureDeviceMessageKeyRegistered):
  // the account-level key is one value any session could swap, so it is no
  // longer written or encrypted to (S-4).
  return EnsureMessageE2eeReadyResult(
    identity: identity,
    user: user,
  );
}

/// Publish this device's RSA message key as a per-device recipient key.
///
/// Senders (including this device itself) drop the account-level legacy key
/// whenever any per-device key is registered, so without this a phone whose
/// account also has web/desktop device keys can never decrypt its own sent
/// copies — the DM list and chat then show the "Encrypted message"
/// placeholder for every message the user sends.
Future<void> ensureDeviceMessageKeyRegistered(
  ApiClient api,
  MessageE2eeStorage storage,
  User user,
  String? deviceId,
) async {
  final normalizedDeviceId = deviceId?.trim();
  if (normalizedDeviceId == null || normalizedDeviceId.isEmpty) return;

  final identity = await storage.readMessageIdentity(user.id) ??
      await _generateMessageIdentity(storage, user.id);

  try {
    final keys = await api.getMessageRecipientKeys(user.id);
    final alreadyRegistered = keys.any(
      (key) =>
          key.deviceId == normalizedDeviceId &&
          key.publicKey == identity.publicKeyBase64,
    );
    if (alreadyRegistered) return;
  } on ApiException {
    // Listing failed — attempt the upsert anyway.
  }

  await api.upsertDeviceMessageE2eePublicKey(
    normalizedDeviceId,
    identity.publicKeyBase64,
  );
}

Future<ResolveRecipientPublicKeysResult> resolveDmRecipientPublicKeys(
  ApiClient api,
  MessageE2eeStorage storage,
  User user,
  List<String> participantIds,
) async {
  final ready = await ensureCurrentUserMessageE2eeReady(api, storage, user);
  final uniqueIds = {
    ready.user.id,
    ...participantIds.where((id) => id.trim().isNotEmpty),
  }.toList();

  final recipients = <MessageRecipientPublicKey>[];
  final missingUserIds = <String>[];

  for (final userId in uniqueIds) {
    final keys = await _fetchMessageRecipientKeys(api, userId);
    if (keys.isEmpty) {
      missingUserIds.add(userId);
      continue;
    }
    final usableKeys = await _trustedRecipientKeys(userId, keys,
        selfUserId: ready.user.id);
    if (usableKeys.isEmpty) {
      // Strict mode filtered every device out: unreachable until verified.
      missingUserIds.add(userId);
      continue;
    }
    for (final key in usableKeys) {
      recipients.add(
        MessageRecipientPublicKey(
          userId: userId,
          publicKeyBase64: key.publicKey,
          deviceId: key.deviceId,
        ),
      );
    }
  }

  _ensureSelfRecipient(recipients, ready.user.id, ready.identity);
  final deduped = Map<String, MessageRecipientPublicKey>.fromEntries(
    recipients.map(
      (recipient) => MapEntry(
        recipient.deviceId == null
            ? 'legacy:${recipient.userId}:${recipient.publicKeyBase64}'
            : 'device:${recipient.userId}:${recipient.deviceId}',
        recipient,
      ),
    ),
  ).values.toList();

  return ResolveRecipientPublicKeysResult(
    identity: ready.identity,
    user: ready.user,
    recipients: deduped,
    // Our own copy is always added above, so never report ourselves.
    missingUserIds: missingUserIds
        .where((id) => id != ready.user.id)
        .toList(growable: false),
  );
}

/// The keys a message may be encrypted to: the trust policy
/// (recipient_policy.dart) decides, after the server's list is reconciled
/// with our pins (which only warn about new or changed devices).
Future<List<MessageRecipientKeyInfo>> _trustedRecipientKeys(
  String userId,
  List<MessageRecipientKeyInfo> keys, {
  required String selfUserId,
}) async {
  final usable = _selectUsableRecipientKeys(keys)
      .where((key) => key.publicKey.trim().isNotEmpty)
      .toList();
  final strict = await isStrictModeEnabled();
  final snapshots = usable
      .where((key) => key.deviceId?.isNotEmpty ?? false)
      .map((key) => RecipientDeviceSnapshot(
            deviceId: key.deviceId!,
            publicKey: key.publicKey,
            identityKey: key.identityKey,
          ))
      .toList();
  // Pins record what was seen (and warn about new or changed devices);
  // they do not decide who receives.
  if (snapshots.isNotEmpty) {
    try {
      await reconcileRecipientDevices(userId, snapshots, autoPin: !strict);
    } catch (_) {}
  }
  // Who may receive (recipient_policy.dart), decided before anything is
  // encrypted: a device added behind the user's back never gets a copy.
  final allowed = await allowedRecipientDevices(selfUserId, userId, [
    for (final snapshot in snapshots)
      PolicyDevice(
        deviceId: snapshot.deviceId,
        identityKey: snapshot.identityKey ?? '',
        publicKey: snapshot.publicKey,
      ),
  ]);
  if (allowed == null) return usable;
  final filtered = usable
      .where((key) =>
          key.deviceId != null &&
          key.identityKey != null &&
          allowed[key.deviceId] == key.identityKey)
      .toList();
  // This user is never blocked: the sending device keeps its own copy.
  if (filtered.isEmpty && userId != selfUserId) {
    throw RecipientNotVerifiedException(userId);
  }
  return filtered;
}

/// A verified contact has no verified device: the message is not sent
/// rather than encrypted to a device they did not approve.
class RecipientNotVerifiedException implements Exception {
  const RecipientNotVerifiedException(this.userId);

  final String userId;

  @override
  String toString() => 'RecipientNotVerifiedException($userId)';
}

/// Per-device keys only. The account-level ("legacy") key is a single
/// server-controlled value an operator could swap to inject a readable copy,
/// so it is never encrypted to (S-4); ApiClient.getMessageRecipientKeys
/// already drops it, this is the second guard.
List<MessageRecipientKeyInfo> _selectUsableRecipientKeys(
  List<MessageRecipientKeyInfo> keys,
) =>
    keys
        .where((key) =>
            !key.legacy && key.deviceId != null && key.deviceId!.isNotEmpty)
        .toList();

Future<ResolveRecipientPublicKeysResult>
    resolveServerChannelRecipientPublicKeys(
  ApiClient api,
  MessageE2eeStorage storage,
  User user, {
  required String ownerId,
  required List<Member> members,
  required List<Role> roles,
  required List<ChannelPermission> overrides,
}) async {
  final ready = await ensureCurrentUserMessageE2eeReady(api, storage, user);
  final recipientIds = {
    ready.user.id,
    ..._resolveServerChannelRecipientIds(
      ownerId: ownerId,
      members: members,
      roles: roles,
      overrides: overrides,
    ),
  }.toList();

  final recipients = <MessageRecipientPublicKey>[];
  final missingUserIds = <String>[];
  for (final userId in recipientIds) {
    final keys = await _fetchMessageRecipientKeys(api, userId);
    if (keys.isEmpty) {
      missingUserIds.add(userId);
      continue;
    }
    final usableKeys = await _trustedRecipientKeys(userId, keys,
        selfUserId: ready.user.id);
    if (usableKeys.isEmpty) {
      // Strict mode filtered every device out: unreachable until verified.
      missingUserIds.add(userId);
      continue;
    }
    for (final key in usableKeys) {
      recipients.add(
        MessageRecipientPublicKey(
          userId: userId,
          publicKeyBase64: key.publicKey,
          deviceId: key.deviceId,
        ),
      );
    }
  }

  _ensureSelfRecipient(recipients, ready.user.id, ready.identity);
  final deduped = Map<String, MessageRecipientPublicKey>.fromEntries(
    recipients.map(
      (recipient) => MapEntry(
        recipient.deviceId == null
            ? 'legacy:${recipient.userId}:${recipient.publicKeyBase64}'
            : 'device:${recipient.userId}:${recipient.deviceId}',
        recipient,
      ),
    ),
  ).values.toList();

  return ResolveRecipientPublicKeysResult(
    identity: ready.identity,
    user: ready.user,
    recipients: deduped,
    // Our own copy is always added above, so never report ourselves.
    missingUserIds: missingUserIds
        .where((id) => id != ready.user.id)
        .toList(growable: false),
  );
}

/// Encrypt and sign (v2) a message for its recipients' devices. Always
/// signed: receivers reject unsigned envelopes (K-17), and an
/// unsigned one is exactly what a forging server would send.
Future<String> encryptMessageForRecipients(
  String content,
  List<MessageRecipientPublicKey> recipients, {
  String? senderUserId,
  MessageSigningContext? signing,
}) {
  if (signing == null || senderUserId == null || senderUserId.trim().isEmpty) {
    throw StateError(
        'This device is not registered for encryption yet. Try again in a moment.');
  }
  return _encryptMessageEnvelope(content, recipients,
      senderUserId: senderUserId, signing: signing);
}

/// A legacy unsigned (v1) envelope, for tests of the reading side only (it
/// must be rejected) — the app never writes these any more.
@visibleForTesting
Future<String> encryptLegacyUnsignedMessageForTesting(
  String content,
  List<MessageRecipientPublicKey> recipients,
) =>
    _encryptMessageEnvelope(content, recipients);

Future<String> _encryptMessageEnvelope(
  String content,
  List<MessageRecipientPublicKey> recipients, {
  String? senderUserId,
  MessageSigningContext? signing,
}) async {
  final uniqueRecipients = Map<String, MessageRecipientPublicKey>.fromEntries(
    recipients.map(
      (recipient) => MapEntry(
        recipient.deviceId == null
            ? 'legacy:${recipient.userId}:${recipient.publicKeyBase64}'
            : 'device:${recipient.userId}:${recipient.deviceId}',
        recipient,
      ),
    ),
  ).values.toList();
  if (uniqueRecipients.isEmpty) {
    throw Exception('No recipients available for encrypted message.');
  }

  final aesKey = await AesGcmSecretKey.generateKey(256);
  final rawAesKey = await aesKey.exportRawKey();
  final iv = Uint8List(12);
  fillRandomBytes(iv);
  final ciphertext = await aesKey.encryptBytes(utf8.encode(content), iv);

  final keys = <Map<String, dynamic>>[];
  for (final recipient in uniqueRecipients) {
    final publicKey = await RsaOaepPublicKey.importSpkiKey(
      base64Decode(recipient.publicKeyBase64),
      Hash.sha256,
    );
    final wrappedKey = await publicKey.encryptBytes(rawAesKey);
    keys.add({
      'user_id': recipient.userId,
      if (recipient.deviceId != null) 'device_id': recipient.deviceId,
      'wrapped_key': base64Encode(wrappedKey),
    });
  }

  final ivB64 = base64Encode(iv);
  final ciphertextB64 = base64Encode(ciphertext);

  if (signing != null && senderUserId != null) {
    final payload = _serializeMessageEnvelopeForSignature(
      version: _currentEnvelopeVersion,
      iv: ivB64,
      ciphertext: ciphertextB64,
      keys: keys,
      senderUserId: senderUserId,
      senderDeviceId: signing.deviceId,
      senderIdentityKey: signing.identityPublicKeyBase64,
    );
    final signature = await _signEnvelope(signing.identityPrivateKeyBase64, payload);
    final envelope = <String, dynamic>{
      'v': _currentEnvelopeVersion,
      'alg': _messageAlg,
      'iv': ivB64,
      'ciphertext': ciphertextB64,
      'keys': keys,
      'sender_user_id': senderUserId,
      'sender_device_id': signing.deviceId,
      'sender_identity_key': signing.identityPublicKeyBase64,
      'sig_alg': 'Ed25519',
      'signature': signature,
    };
    return base64Encode(utf8.encode(jsonEncode(envelope)));
  }

  final envelope = <String, dynamic>{
    'v': 1,
    'alg': _messageAlg,
    'iv': ivB64,
    'ciphertext': ciphertextB64,
    'keys': keys,
  };
  return base64Encode(utf8.encode(jsonEncode(envelope)));
}

/// Import this device's RSA-OAEP private key once so a batch of decryptions can
/// reuse it. Re-reading secure storage (Keychain) and re-parsing the PKCS#8 key
/// on every message is the dominant cost when decrypting a channel's backlog;
/// callers that decrypt many items should hoist this and pass the result via the
/// `privateKey` parameter of [decryptMessageCiphertext] / [decryptAttachmentBytes].
Future<RsaOaepPrivateKey?> importMessagePrivateKey(
  MessageE2eeStorage storage,
  String userId,
) async {
  final identity = await storage.readMessageIdentity(userId);
  if (identity == null) return null;
  return RsaOaepPrivateKey.importPkcs8Key(
    base64Decode(identity.privateKeyPkcs8Base64),
    Hash.sha256,
  );
}

/// Unsigned (v1) envelopes carry no proof of who wrote them, so a malicious
/// server could forge one, and the message id that would date it is the
/// server's to choose. They are never accepted (same rule as
/// web/src/lib/messageE2ee.ts): a v1 payload without a signature is
/// unreadable, like any other message this device cannot authenticate.
void _rejectUnsignedEnvelope(String? signature) {
  if (signature != null && signature.isNotEmpty) return;
  Telemetry.track('e2ee_unsigned_envelope_rejected');
  throw Exception('Unsigned encrypted payload rejected.');
}

Future<String> decryptMessageCiphertext(
  MessageE2eeStorage storage,
  String userId,
  String ciphertextBase64, {
  String? deviceId,
  String? senderUserId,
  RsaOaepPrivateKey? privateKey,
  /// Server id of the message (not used by v2 reads).
  String? messageId,
}) async {
  final resolvedPrivateKey =
      privateKey ?? await importMessagePrivateKey(storage, userId);
  if (resolvedPrivateKey == null) {
    throw Exception(
      'Encrypted messages are unavailable on this device until you initialize mobile E2EE.',
    );
  }

  final envelope = _parseEnvelope(ciphertextBase64);
  await _enforceMessageSignature(envelope, senderUserId);

  // Every copy addressed to this user is a candidate: the entry matching the
  // passed device id first, then the legacy (device-less) entry, then any
  // other device-bound entry. Trying them all keeps messages readable when
  // this device's RSA key is recorded under a different slot than expected
  // (e.g. wrapped to the legacy key but stored as a device key, or vice
  // versa) — only the copy actually wrapped to our key will unwrap.
  final candidates = _wrappedKeyCandidates(envelope.keys, userId, deviceId);
  if (candidates.isEmpty) {
    throw Exception(
        'This encrypted message was not addressed to this mobile identity.');
  }

  for (final wrappedKey in candidates) {
    try {
      final rawAesKey =
          await resolvedPrivateKey.decryptBytes(base64Decode(wrappedKey));
      final aesKey = await AesGcmSecretKey.importRawKey(rawAesKey);
      final plaintext = await aesKey.decryptBytes(
        base64Decode(envelope.ciphertext),
        base64Decode(envelope.iv),
      );
      return utf8.decode(plaintext);
    } catch (_) {
      // Wrapped for a different key of ours — try the next copy.
    }
  }
  throw Exception(
      'This encrypted message was not addressed to this mobile identity.');
}

/// Decrypt an envelope that MUST carry a valid sender signature bound to
/// [senderUserId]. Used where an unsigned (v1) envelope would let a relay
/// substitute its own payload — e.g. server-voice room keys, which a
/// compromised server could otherwise generate and distribute itself.
Future<String> decryptSignedMessageCiphertext(
  MessageE2eeStorage storage,
  String userId,
  String ciphertextBase64, {
  required String senderUserId,
  String? deviceId,
  String? senderDeviceId,
}) async {
  final envelope = _parseEnvelope(ciphertextBase64);
  if (envelope.signature == null || envelope.signature!.isEmpty) {
    throw Exception('Unsigned envelope rejected.');
  }
  // The sender device is covered by the signature checked on decryption.
  if (senderDeviceId != null && envelope.senderDeviceId != senderDeviceId) {
    throw Exception('Envelope signed by another device.');
  }
  return decryptMessageCiphertext(
    storage,
    userId,
    ciphertextBase64,
    deviceId: deviceId,
    senderUserId: senderUserId,
  );
}

/// History sharing, sender side: the per-message AES key (base64) of a
/// message this device can read, after checking the author's signature.
/// Sharing the key — not the text — lets the recipient verify the original,
/// signed ciphertext from the server instead of trusting the sharer.
Future<String> exportMessageContentKey(
  MessageE2eeStorage storage,
  String userId,
  String ciphertextBase64, {
  String? deviceId,
  String? senderUserId,
  RsaOaepPrivateKey? privateKey,
}) async {
  final resolvedPrivateKey =
      privateKey ?? await importMessagePrivateKey(storage, userId);
  if (resolvedPrivateKey == null) {
    throw Exception('No message key on this device.');
  }
  final envelope = _parseEnvelope(ciphertextBase64);
  await _enforceMessageSignature(envelope, senderUserId);
  for (final wrappedKey
      in _wrappedKeyCandidates(envelope.keys, userId, deviceId)) {
    try {
      final rawAesKey =
          await resolvedPrivateKey.decryptBytes(base64Decode(wrappedKey));
      // Prove it is the right key before handing it to anyone.
      final aesKey = await AesGcmSecretKey.importRawKey(rawAesKey);
      await aesKey.decryptBytes(
        base64Decode(envelope.ciphertext),
        base64Decode(envelope.iv),
      );
      return base64Encode(rawAesKey);
    } catch (_) {
      // Wrapped for a different key of ours — try the next copy.
    }
  }
  throw Exception('This message is not readable on this device.');
}

/// History sharing, recipient side: decrypt an original message (as stored on
/// the server) with a key someone shared. The author's Ed25519 signature is
/// required and verified, and AES-GCM authenticates the ciphertext, so a
/// forged or altered message throws.
Future<String> decryptMessageWithSharedKey(
  String ciphertextBase64,
  String keyBase64, {
  required String senderUserId,
}) async {
  final envelope = _parseEnvelope(ciphertextBase64);
  if (envelope.signature == null || envelope.signature!.isEmpty) {
    throw Exception('Shared history requires signed messages.');
  }
  await _enforceMessageSignature(envelope, senderUserId);
  final rawKey = base64Decode(keyBase64);
  if (rawKey.length != 32) throw Exception('Invalid shared message key.');
  final aesKey = await AesGcmSecretKey.importRawKey(rawKey);
  final plaintext = await aesKey.decryptBytes(
    base64Decode(envelope.ciphertext),
    base64Decode(envelope.iv),
  );
  return utf8.decode(plaintext);
}

/// Wrapped-key copies addressed to [userId], ordered by how likely they are
/// to unwrap with this device's key: explicit [deviceId] match, then the
/// legacy device-less entry, then everything else.
List<String> _wrappedKeyCandidates(
  List<_ParsedEnvelopeKey> keys,
  String userId,
  String? deviceId,
) {
  final normalizedDeviceId = deviceId?.trim();
  final candidates = <String>[];
  void collect(bool Function(_ParsedEnvelopeKey entry) matches) {
    for (final entry in keys) {
      if (entry.userId != userId || !matches(entry)) continue;
      final wrapped = entry.wrappedKey.trim();
      if (wrapped.isEmpty || candidates.contains(wrapped)) continue;
      candidates.add(wrapped);
    }
  }

  if (normalizedDeviceId != null && normalizedDeviceId.isNotEmpty) {
    collect((entry) => entry.deviceId == normalizedDeviceId);
  }
  collect((entry) => entry.deviceId == null);
  collect((_) => true);
  return candidates;
}

Future<EncryptedAttachmentUpload> encryptAttachmentBytesForRecipients(
  Uint8List bytes, {
  required String filename,
  required String contentType,
  String? title,
  String? description,
  Uint8List? thumbnail,
  int? width,
  int? height,
  int? durationMs,
  required List<MessageRecipientPublicKey> recipients,
  String? senderUserId,
  MessageSigningContext? signing,
}) async {
  final uniqueRecipients = Map<String, MessageRecipientPublicKey>.fromEntries(
    recipients.map(
      (recipient) => MapEntry(
        recipient.deviceId == null
            ? 'legacy:${recipient.userId}:${recipient.publicKeyBase64}'
            : 'device:${recipient.userId}:${recipient.deviceId}',
        recipient,
      ),
    ),
  ).values.toList();
  if (uniqueRecipients.isEmpty) {
    throw Exception('No recipients available for encrypted attachment.');
  }

  final aesKey = await AesGcmSecretKey.generateKey(256);
  final rawAesKey = await aesKey.exportRawKey();
  final fileIv = Uint8List(12);
  fillRandomBytes(fileIv);
  final fileCiphertext = await aesKey.encryptBytes(bytes, fileIv);

  final metadataIv = Uint8List(12);
  fillRandomBytes(metadataIv);
  final metadataCiphertext = await aesKey.encryptBytes(
    utf8.encode(
      jsonEncode({
        'filename': filename,
        'contentType': contentType,
        'size': bytes.length,
        if (title?.trim().isNotEmpty == true) 'title': title!.trim(),
        if (description?.trim().isNotEmpty == true)
          'description': description!.trim(),
        if (thumbnail != null && thumbnail.isNotEmpty)
          'thumbnail': base64Encode(thumbnail),
        if (width != null && width > 0) 'width': width,
        if (height != null && height > 0) 'height': height,
        if (durationMs != null && durationMs > 0) 'durationMs': durationMs,
      }),
    ),
    metadataIv,
  );

  final keys = <Map<String, dynamic>>[];
  for (final recipient in uniqueRecipients) {
    final publicKey = await RsaOaepPublicKey.importSpkiKey(
      base64Decode(recipient.publicKeyBase64),
      Hash.sha256,
    );
    final wrappedKey = await publicKey.encryptBytes(rawAesKey);
    keys.add({
      'user_id': recipient.userId,
      if (recipient.deviceId != null) 'device_id': recipient.deviceId,
      'wrapped_key': base64Encode(wrappedKey),
    });
  }

  final metaIvB64 = base64Encode(metadataIv);
  final metaCiphertextB64 = base64Encode(metadataCiphertext);

  // Always signed (v2), like messages (K-17).
  if (signing == null || senderUserId == null || senderUserId.trim().isEmpty) {
    throw StateError(
        'This device is not registered for encryption yet. Try again in a moment.');
  }
  final Map<String, dynamic> envelope;
  {
    final payload = _serializeAttachmentEnvelopeForSignature(
      version: _currentEnvelopeVersion,
      metaIv: metaIvB64,
      metaCiphertext: metaCiphertextB64,
      keys: keys,
      senderUserId: senderUserId,
      senderDeviceId: signing.deviceId,
      senderIdentityKey: signing.identityPublicKeyBase64,
    );
    final signature = await _signEnvelope(signing.identityPrivateKeyBase64, payload);
    envelope = <String, dynamic>{
      'v': _currentEnvelopeVersion,
      'alg': _messageAlg,
      'meta_iv': metaIvB64,
      'meta_ciphertext': metaCiphertextB64,
      'keys': keys,
      'sender_user_id': senderUserId,
      'sender_device_id': signing.deviceId,
      'sender_identity_key': signing.identityPublicKeyBase64,
      'sig_alg': 'Ed25519',
      'signature': signature,
    };
  }

  return EncryptedAttachmentUpload(
    ciphertext: Uint8List.fromList(fileCiphertext),
    e2eeKeyCiphertext: base64Encode(utf8.encode(jsonEncode(envelope))),
    e2eeIv: base64Encode(fileIv),
    metadata: EncryptedAttachmentMetadata(
      filename: filename,
      contentType: contentType,
      size: bytes.length,
      title: title?.trim().isNotEmpty == true ? title!.trim() : null,
      description:
          description?.trim().isNotEmpty == true ? description!.trim() : null,
      thumbnail: thumbnail,
      width: width,
      height: height,
      durationMs: durationMs,
    ),
  );
}

Future<EncryptedAttachmentMetadata> decryptAttachmentMetadata(
  MessageE2eeStorage storage,
  String userId,
  String keyCiphertextBase64, {
  RsaOaepPrivateKey? privateKey,
  /// Server id of the attachment (not used by v2 reads).
  String? attachmentId,
  /// Author of the message the attachment belongs to: the envelope's signer
  /// must be this user, so the server cannot move it into someone else's
  /// message.
  String? messageAuthorId,
}) async {
  final unwrapped = await _unwrapAttachmentKey(
    storage,
    userId,
    keyCiphertextBase64,
    privateKey: privateKey,
    attachmentId: attachmentId,
    messageAuthorId: messageAuthorId,
  );
  final metadataPlaintext = await unwrapped.aesKey.decryptBytes(
    base64Decode(unwrapped.envelope.metaCiphertext),
    base64Decode(unwrapped.envelope.metaIv),
  );
  return EncryptedAttachmentMetadata.fromJson(
    Map<String, dynamic>.from(
        jsonDecode(utf8.decode(metadataPlaintext)) as Map),
  );
}

Future<DecryptedAttachmentPayload> decryptAttachmentBytes(
  MessageE2eeStorage storage,
  String userId,
  String keyCiphertextBase64,
  String ivBase64,
  Uint8List ciphertextBytes, {
  RsaOaepPrivateKey? privateKey,
  String? attachmentId,
  String? messageAuthorId,
}) async {
  final unwrapped = await _unwrapAttachmentKey(
    storage,
    userId,
    keyCiphertextBase64,
    privateKey: privateKey,
    attachmentId: attachmentId,
    messageAuthorId: messageAuthorId,
  );
  final metadataPlaintext = await unwrapped.aesKey.decryptBytes(
    base64Decode(unwrapped.envelope.metaCiphertext),
    base64Decode(unwrapped.envelope.metaIv),
  );
  final metadata = EncryptedAttachmentMetadata.fromJson(
    Map<String, dynamic>.from(
        jsonDecode(utf8.decode(metadataPlaintext)) as Map),
  );
  final plaintext = await unwrapped.aesKey.decryptBytes(
    ciphertextBytes,
    base64Decode(ivBase64),
  );
  return DecryptedAttachmentPayload(
    bytes: Uint8List.fromList(plaintext),
    metadata: metadata,
  );
}

Future<StoredMessageIdentity> _generateMessageIdentity(
  MessageE2eeStorage storage,
  String userId,
) async {
  final keyPair = await RsaOaepPrivateKey.generateKey(
    2048,
    BigInt.from(65537),
    Hash.sha256,
  );
  final identity = StoredMessageIdentity(
    publicKeyBase64: base64Encode(await keyPair.publicKey.exportSpkiKey()),
    privateKeyPkcs8Base64:
        base64Encode(await keyPair.privateKey.exportPkcs8Key()),
  );
  await storage.writeMessageIdentity(userId, identity);
  return identity;
}

Future<List<MessageRecipientKeyInfo>> _fetchMessageRecipientKeys(
  ApiClient api,
  String userId,
) async {
  return api.getMessageRecipientKeys(userId);
}

/// Members of an encrypted server channel who can read it (shared by the v2
/// recipient resolution and the v3 engine).
List<String> serverChannelRecipientUserIds({
  required String ownerId,
  required List<Member> members,
  required List<Role> roles,
  required List<ChannelPermission> overrides,
}) =>
    _resolveServerChannelRecipientIds(
      ownerId: ownerId,
      members: members,
      roles: roles,
      overrides: overrides,
    );

List<String> _resolveServerChannelRecipientIds({
  required String ownerId,
  required List<Member> members,
  required List<Role> roles,
  required List<ChannelPermission> overrides,
}) {
  final everyoneRole = roles.firstWhere(
    (role) => role.isDefault || role.name.startsWith('@'),
    orElse: () => const Role(
      id: '',
      serverId: '',
      name: '@everyone',
      permissions: '0',
      position: 0,
    ),
  );
  final everyoneRoleId = everyoneRole.id.isEmpty ? null : everyoneRole.id;
  final everyonePerms = _parsePermissionMask(everyoneRole.permissions);
  final rolePermissionMap = {
    for (final role in roles) role.id: _parsePermissionMask(role.permissions),
  };

  return members
      .where((member) {
        if (ownerId.isNotEmpty && member.userId == ownerId) return true;

        final memberRoleIds = {
          ...member.roleIds,
          if (everyoneRoleId != null) everyoneRoleId,
        }.toList();
        var perms = everyonePerms;
        var memberRoleBits = BigInt.zero;
        for (final roleId in member.roleIds) {
          memberRoleBits |= rolePermissionMap[roleId] ?? BigInt.zero;
        }
        perms |= memberRoleBits;

        if ((perms & _permissionAdministrator) == _permissionAdministrator) {
          return true;
        }

        for (final override in overrides) {
          if (override.targetType != _channelPermissionTargetRole ||
              !memberRoleIds.contains(override.targetId)) {
            continue;
          }
          perms &= ~_parsePermissionMask(override.deny.toString());
          perms |= _parsePermissionMask(override.allow.toString());
        }

        ChannelPermission? userOverride;
        for (final override in overrides) {
          if (override.targetType == _channelPermissionTargetUser &&
              override.targetId == member.userId) {
            userOverride = override;
            break;
          }
        }
        if (userOverride != null) {
          perms &= ~_parsePermissionMask(userOverride.deny.toString());
          perms |= _parsePermissionMask(userOverride.allow.toString());
        }

        return (perms & _permissionViewChannel) == _permissionViewChannel;
      })
      .map((member) => member.userId)
      .toList();
}

BigInt _parsePermissionMask(String? raw) {
  if (raw == null || raw.trim().isEmpty) return BigInt.zero;
  return BigInt.tryParse(raw.trim()) ?? BigInt.zero;
}

/// Canonical byte string signed for a message envelope. Field order MUST match
/// the web client's serializeMessageEnvelopeForSignature so signatures verify
/// across platforms.
String _serializeMessageEnvelopeForSignature({
  required int version,
  required String iv,
  required String ciphertext,
  required List<Map<String, dynamic>> keys,
  required String senderUserId,
  required String senderDeviceId,
  required String senderIdentityKey,
}) {
  return jsonEncode(<String, dynamic>{
    'v': version,
    'alg': _messageAlg,
    'iv': iv,
    'ciphertext': ciphertext,
    'keys': keys,
    'sender_user_id': senderUserId,
    'sender_device_id': senderDeviceId,
    'sender_identity_key': senderIdentityKey,
    'sig_alg': 'Ed25519',
  });
}

/// Canonical byte string signed for an attachment envelope. Field order MUST
/// match the web client's serializeAttachmentEnvelopeForSignature.
String _serializeAttachmentEnvelopeForSignature({
  required int version,
  required String metaIv,
  required String metaCiphertext,
  required List<Map<String, dynamic>> keys,
  required String senderUserId,
  required String senderDeviceId,
  required String senderIdentityKey,
}) {
  return jsonEncode(<String, dynamic>{
    'v': version,
    'alg': _messageAlg,
    'meta_iv': metaIv,
    'meta_ciphertext': metaCiphertext,
    'keys': keys,
    'sender_user_id': senderUserId,
    'sender_device_id': senderDeviceId,
    'sender_identity_key': senderIdentityKey,
    'sig_alg': 'Ed25519',
  });
}

Future<String> _signEnvelope(String privateKeyBase64, String payload) async {
  final keyPair = await _ed25519.newKeyPairFromSeed(base64Decode(privateKeyBase64));
  final signature = await _ed25519.sign(utf8.encode(payload), keyPair: keyPair);
  return base64Encode(signature.bytes);
}

/// Sign [statement] (e.g. a call offer, voice_key_rules.dart
/// `callSdpStatement`) as this device, with its v2 identity key.
Future<String> signDeviceStatement(
  MessageSigningContext signing,
  String statement,
) =>
    _signEnvelope(signing.identityPrivateKeyBase64, statement);

/// Check that [statement] was signed with [identityKey] by [senderUserId]'s
/// device [senderDeviceId], and that this device is one its user approved:
/// the same sender rule as for messages (listed key, pins, cross-signing;
/// an unlisted device signs nothing new). Throws otherwise —
/// [SenderPendingException] while trust cannot be judged yet.
Future<void> verifyDeviceStatement({
  required String senderUserId,
  required String senderDeviceId,
  required String identityKey,
  required String statement,
  required String signature,
}) async {
  if (!await _verifyEnvelopeSignature(identityKey, statement, signature)) {
    throw Exception('Device statement signature is invalid.');
  }
  await _verifyAndPinSender(
    messageAuthorId: senderUserId,
    senderUserId: senderUserId,
    senderDeviceId: senderDeviceId,
    senderIdentityKey: identityKey,
    contentSignature: signature,
    live: true,
  );
}

Future<bool> _verifyEnvelopeSignature(
  String identityKeyBase64,
  String payload,
  String signatureBase64,
) async {
  final publicKey = c.SimplePublicKey(
    base64Decode(identityKeyBase64),
    type: c.KeyPairType.ed25519,
  );
  final signature = c.Signature(
    base64Decode(signatureBase64),
    publicKey: publicKey,
  );
  return _ed25519.verify(utf8.encode(payload), signature: signature);
}

String _senderPinKey(String userId, String deviceId) =>
    '$_senderIdentityPinPrefix${E2eeViewer.current}:$userId:$deviceId';

/// This phone's device id for [viewer] (a Keychain read, kept once known).
final Map<String, String> _ownDeviceIds = {};

Future<String?> _ownDeviceId(String viewer) async {
  final known = _ownDeviceIds[viewer];
  if (known != null) return known;
  final read = await appSecureStorage.read(key: 'synvora_mobile_device_id:$viewer');
  if (read != null) _ownDeviceIds[viewer] = read;
  return read;
}

/// This phone's device identity key (fixed once created), kept once read.
String? _ownIdentityKey;

/// Forget the cached key after this phone's device identity changed.
void forgetOwnIdentityKey() => _ownIdentityKey = null;

Future<String?> _ownIdentityPublicKey() async => _ownIdentityKey ??=
    (await const DeviceIdentityStorage().readIdentity())?.publicKeyBase64;

Future<void> _verifyAndPinSender({
  required String? messageAuthorId,
  required String senderUserId,
  required String senderDeviceId,
  required String senderIdentityKey,

  /// The envelope's signature: names this exact content.
  required String contentSignature,

  /// A live statement (call offer): never accepted from an unlisted device.
  bool live = false,
}) async {
  if (messageAuthorId != null &&
      messageAuthorId.isNotEmpty &&
      messageAuthorId != senderUserId) {
    throw Exception('Encrypted payload sender does not match the message author.');
  }

  // This very phone: only with its own key. The server knows both ids and
  // could pair them with a key of its own; that is refused outright, never
  // judged as another device would be.
  final viewer = E2eeViewer.current;
  if (senderUserId == viewer && senderDeviceId == await _ownDeviceId(viewer)) {
    if (senderIdentityKey != await _ownIdentityPublicKey()) {
      throw Exception('Encrypted payload claims this device with another key.');
    }
    return;
  }

  // Whose device it is: the recipient rule applied to the sender
  // (recipient_policy.dart `senderVerdict`). A device the server added
  // under the user is refused even with a valid signature of its own.
  // Evaluated and committed against one trust generation
  // (stable_trust.dart): a reset or revocation meanwhile discards the
  // verdict and its writes, and everything it depends on (pin, listed key,
  // identity) is read inside.
  final pinKey = _senderPinKey(senderUserId, senderDeviceId);
  final outcome = await decideAtStableTrust<String>(currentTrustGeneration,
      () async {
    final pinned = await readViewerScoped(pinKey,
        '$_unscopedSenderIdentityPinPrefix$senderUserId:$senderDeviceId');
    if (pinned != null && pinned != senderIdentityKey) {
      return const TrustAttempt('pin_mismatch');
    }
    // The server-listed key must agree; a device it no longer lists has none.
    var listed = true;
    String? listedKey;
    try {
      listedKey = await listedDeviceIdentityKey(senderUserId, senderDeviceId);
      listed = listedKey != null;
    } catch (_) {
      // No directory (yet): counted as listed, so nothing is accepted as
      // "accepted before"; the verdict decides (it waits while unknown).
    }
    if (listedKey != null && listedKey != senderIdentityKey) {
      return const TrustAttempt('listed_mismatch');
    }
    final recorded =
        await AcceptedContentStore.instance.contains(viewer, contentSignature);
    final verdict = await senderVerdictFor(
      viewer,
      senderUserId,
      senderDeviceId,
      senderIdentityKey,
      listed: listed,
      pin: pinned == null ? SenderPin.none : SenderPin.same,
    );
    switch (verdict) {
      case SenderVerdict.wait:
        return const TrustAttempt('wait');
      case SenderVerdict.reject:
        return const TrustAttempt('reject');
      case SenderVerdict.history:
        // No longer listed: what was accepted from it before stays
        // readable, nothing new, and no live statement (a call offer).
        return TrustAttempt(recorded && !live ? 'history' : 'unlisted');
      case SenderVerdict.accept:
        break;
    }
    // Pinned only once accepted (a device refused today is not let in
    // later as "accepted before"), and the content recorded for when the
    // device is gone.
    final pinNew = pinned == null;
    final recordNew = !recorded && !live;
    return TrustAttempt(
      'accept',
      commit: () async {
        // Compare-and-set: still what this attempt read.
        if (await readViewerScoped(pinKey,
                '$_unscopedSenderIdentityPinPrefix$senderUserId:$senderDeviceId') !=
            pinned) {
          return false;
        }
        if (pinNew) {
          await _pinStorage.write(key: pinKey, value: senderIdentityKey);
        }
        if (recordNew) {
          await AcceptedContentStore.instance.add(viewer, contentSignature);
        }
        return true;
      },
      rollback: () async {
        // Only our own writes: a value set since by someone else stays.
        if (pinNew &&
            await _pinStorage.read(key: pinKey) == senderIdentityKey) {
          await _pinStorage.delete(key: pinKey);
        }
        if (recordNew) {
          await AcceptedContentStore.instance.remove(viewer, contentSignature);
        }
      },
    );
  }, 'wait', lock: TrustCommitLock.run);
  switch (outcome) {
    case 'accept':
    case 'history':
      return;
    case 'wait':
      throw const SenderPendingException();
    case 'pin_mismatch':
      throw Exception(
        'Encrypted payload sender identity does not match the pinned device key.',
      );
    case 'listed_mismatch':
      throw Exception(
        'Encrypted payload sender identity does not match the registered device.',
      );
    case 'unlisted':
      throw Exception(
        'Encrypted payload sender is no longer listed by its owner.',
      );
    default:
      throw Exception(
        'Encrypted payload sender is not a device approved by its owner.',
      );
  }
}

/// Enforce the signature policy on a parsed envelope: every envelope must
/// carry a valid sender signature (see [_rejectUnsignedEnvelope]).
Future<void> _enforceMessageSignature(
  _ParsedEnvelope envelope,
  String? messageAuthorId,
) async {
  _rejectUnsignedEnvelope(envelope.signature);
  if (envelope.sigAlg != 'Ed25519' ||
      (envelope.senderUserId?.isEmpty ?? true) ||
      (envelope.senderDeviceId?.isEmpty ?? true) ||
      (envelope.senderIdentityKey?.isEmpty ?? true)) {
    throw Exception('Encrypted payload signature metadata is invalid.');
  }

  final payload = _serializeMessageEnvelopeForSignature(
    version: envelope.version,
    iv: envelope.iv,
    ciphertext: envelope.ciphertext,
    keys: envelope.rawKeys,
    senderUserId: envelope.senderUserId!,
    senderDeviceId: envelope.senderDeviceId!,
    senderIdentityKey: envelope.senderIdentityKey!,
  );
  final ok = await _verifyEnvelopeSignature(
    envelope.senderIdentityKey!,
    payload,
    envelope.signature!,
  );
  if (!ok) {
    throw Exception('Encrypted payload sender verification failed.');
  }
  await _verifyAndPinSender(
    messageAuthorId: messageAuthorId,
    senderUserId: envelope.senderUserId!,
    senderDeviceId: envelope.senderDeviceId!,
    senderIdentityKey: envelope.senderIdentityKey!,
    contentSignature: envelope.signature!,
  );
}

Future<void> _enforceAttachmentSignature(
  _ParsedAttachmentEnvelope envelope,
  String? messageAuthorId,
) async {
  _rejectUnsignedEnvelope(envelope.signature);
  if (envelope.sigAlg != 'Ed25519' ||
      (envelope.senderUserId?.isEmpty ?? true) ||
      (envelope.senderDeviceId?.isEmpty ?? true) ||
      (envelope.senderIdentityKey?.isEmpty ?? true)) {
    throw Exception('Encrypted attachment signature metadata is invalid.');
  }

  final payload = _serializeAttachmentEnvelopeForSignature(
    version: envelope.version,
    metaIv: envelope.metaIv,
    metaCiphertext: envelope.metaCiphertext,
    keys: envelope.rawKeys,
    senderUserId: envelope.senderUserId!,
    senderDeviceId: envelope.senderDeviceId!,
    senderIdentityKey: envelope.senderIdentityKey!,
  );
  final ok = await _verifyEnvelopeSignature(
    envelope.senderIdentityKey!,
    payload,
    envelope.signature!,
  );
  if (!ok) {
    throw Exception('Encrypted attachment sender verification failed.');
  }
  await _verifyAndPinSender(
    messageAuthorId: messageAuthorId,
    senderUserId: envelope.senderUserId!,
    senderDeviceId: envelope.senderDeviceId!,
    senderIdentityKey: envelope.senderIdentityKey!,
    contentSignature: envelope.signature!,
  );
}

_ParsedEnvelope _parseEnvelope(String ciphertextBase64) {
  final decoded = jsonDecode(
    utf8.decode(base64Decode(ciphertextBase64)),
  );
  if (decoded is! Map<String, dynamic>) {
    throw Exception('Unsupported encrypted message format.');
  }

  final version = asInt(decoded['v']);
  final alg = asString(decoded['alg']) ?? '';
  final iv = asString(decoded['iv']) ?? '';
  final ciphertext = asString(decoded['ciphertext']) ?? '';
  final rawKeys = decoded['keys'];
  if ((version != 1 && version != 2) ||
      alg != _messageAlg ||
      iv.isEmpty ||
      ciphertext.isEmpty ||
      rawKeys is! List) {
    throw Exception('Unsupported encrypted message format.');
  }

  final normalizedKeys = rawKeys
      .whereType<Map>()
      .map((item) => Map<String, dynamic>.from(item))
      .toList();

  return _ParsedEnvelope(
    version: version,
    iv: iv,
    ciphertext: ciphertext,
    rawKeys: normalizedKeys,
    keys: normalizedKeys.map(_ParsedEnvelopeKey.fromJson).toList(),
    senderUserId: asString(decoded['sender_user_id']),
    senderDeviceId: asString(decoded['sender_device_id']),
    senderIdentityKey: asString(decoded['sender_identity_key']),
    sigAlg: asString(decoded['sig_alg']),
    signature: asString(decoded['signature']),
  );
}

class _ParsedEnvelope {
  const _ParsedEnvelope({
    required this.version,
    required this.iv,
    required this.ciphertext,
    required this.rawKeys,
    required this.keys,
    this.senderUserId,
    this.senderDeviceId,
    this.senderIdentityKey,
    this.sigAlg,
    this.signature,
  });

  final int version;
  final String iv;
  final String ciphertext;
  // Kept verbatim so the signed byte string can be reproduced exactly.
  final List<Map<String, dynamic>> rawKeys;
  final List<_ParsedEnvelopeKey> keys;
  final String? senderUserId;
  final String? senderDeviceId;
  final String? senderIdentityKey;
  final String? sigAlg;
  final String? signature;
}

/// Largest accepted poster (base64 characters); anything bigger is ignored.
const int maxAttachmentThumbnailBase64Length = 200 * 1024;

Uint8List? _decodeMetadataThumbnail(Object? raw) {
  if (raw is! String || raw.isEmpty) return null;
  if (raw.length > maxAttachmentThumbnailBase64Length) return null;
  try {
    return base64Decode(raw);
  } catch (_) {
    return null;
  }
}

int? _positiveIntOrNull(Object? raw) {
  final value = raw is num ? raw.toInt() : int.tryParse('$raw');
  return value != null && value > 0 ? value : null;
}

class EncryptedAttachmentMetadata {
  const EncryptedAttachmentMetadata({
    required this.filename,
    required this.contentType,
    required this.size,
    this.title,
    this.description,
    this.thumbnail,
    this.width,
    this.height,
    this.durationMs,
  });

  final String filename;
  final String contentType;
  final int size;
  final String? title;
  final String? description;

  /// Small JPEG poster for videos, made by the sender and carried inside the
  /// encrypted metadata (so it is as private as the file itself).
  final Uint8List? thumbnail;
  final int? width;
  final int? height;
  final int? durationMs;

  factory EncryptedAttachmentMetadata.fromJson(Map<String, dynamic> json) =>
      EncryptedAttachmentMetadata(
        thumbnail: _decodeMetadataThumbnail(json['thumbnail']),
        width: _positiveIntOrNull(json['width']),
        height: _positiveIntOrNull(json['height']),
        durationMs: _positiveIntOrNull(json['durationMs']),
        filename: asString(json['filename'])?.trim().isNotEmpty == true
            ? asString(json['filename'])!.trim()
            : 'encrypted-attachment',
        contentType: asString(json['contentType'])?.trim().isNotEmpty == true
            ? asString(json['contentType'])!.trim()
            : 'application/octet-stream',
        size: asInt(json['size']),
        title: asString(json['title'])?.trim().isNotEmpty == true
            ? asString(json['title'])!.trim()
            : null,
        description: asString(json['description'])?.trim().isNotEmpty == true
            ? asString(json['description'])!.trim()
            : null,
      );
}

class EncryptedAttachmentUpload {
  const EncryptedAttachmentUpload({
    required this.ciphertext,
    required this.e2eeKeyCiphertext,
    required this.e2eeIv,
    required this.metadata,
  });

  final Uint8List ciphertext;
  final String e2eeKeyCiphertext;
  final String e2eeIv;
  final EncryptedAttachmentMetadata metadata;
}

class DecryptedAttachmentPayload {
  const DecryptedAttachmentPayload({
    required this.bytes,
    required this.metadata,
  });

  final Uint8List bytes;
  final EncryptedAttachmentMetadata metadata;
}

class _ParsedAttachmentEnvelope {
  const _ParsedAttachmentEnvelope({
    required this.version,
    required this.metaIv,
    required this.metaCiphertext,
    required this.rawKeys,
    required this.keys,
    this.senderUserId,
    this.senderDeviceId,
    this.senderIdentityKey,
    this.sigAlg,
    this.signature,
  });

  final int version;
  final String metaIv;
  final String metaCiphertext;
  final List<Map<String, dynamic>> rawKeys;
  final List<_ParsedEnvelopeKey> keys;
  final String? senderUserId;
  final String? senderDeviceId;
  final String? senderIdentityKey;
  final String? sigAlg;
  final String? signature;
}

class _UnwrappedAttachmentKey {
  const _UnwrappedAttachmentKey({
    required this.aesKey,
    required this.envelope,
  });

  final AesGcmSecretKey aesKey;
  final _ParsedAttachmentEnvelope envelope;
}

Future<_UnwrappedAttachmentKey> _unwrapAttachmentKey(
  MessageE2eeStorage storage,
  String userId,
  String keyCiphertextBase64, {
  RsaOaepPrivateKey? privateKey,
  String? attachmentId,
  String? messageAuthorId,
}) async {
  final resolvedPrivateKey =
      privateKey ?? await importMessagePrivateKey(storage, userId);
  if (resolvedPrivateKey == null) {
    throw Exception(
      'Encrypted attachments are unavailable on this device until you initialize mobile E2EE.',
    );
  }

  final envelope = _parseAttachmentEnvelope(keyCiphertextBase64);
  await _enforceAttachmentSignature(envelope, messageAuthorId);
  final candidates = _wrappedKeyCandidates(envelope.keys, userId, null);
  if (candidates.isEmpty) {
    throw Exception(
      'This encrypted attachment was not addressed to this mobile identity.',
    );
  }

  for (final wrappedKey in candidates) {
    try {
      final rawAesKey =
          await resolvedPrivateKey.decryptBytes(base64Decode(wrappedKey));
      final aesKey = await AesGcmSecretKey.importRawKey(rawAesKey);
      return _UnwrappedAttachmentKey(aesKey: aesKey, envelope: envelope);
    } catch (_) {
      // Wrapped for a different key of ours — try the next copy.
    }
  }
  throw Exception(
    'This encrypted attachment was not addressed to this mobile identity.',
  );
}

_ParsedAttachmentEnvelope _parseAttachmentEnvelope(String ciphertextBase64) {
  final decoded = jsonDecode(
    utf8.decode(base64Decode(ciphertextBase64)),
  );
  if (decoded is! Map<String, dynamic>) {
    throw Exception('Unsupported encrypted attachment format.');
  }
  final version = asInt(decoded['v']);
  final alg = asString(decoded['alg']) ?? '';
  final metaIv = asString(decoded['meta_iv']) ?? '';
  final metaCiphertext = asString(decoded['meta_ciphertext']) ?? '';
  final rawKeys = decoded['keys'];
  if ((version != 1 && version != 2) ||
      alg != _messageAlg ||
      metaIv.isEmpty ||
      metaCiphertext.isEmpty ||
      rawKeys is! List) {
    throw Exception('Unsupported encrypted attachment format.');
  }

  final normalizedKeys = rawKeys
      .whereType<Map>()
      .map((item) => Map<String, dynamic>.from(item))
      .toList();

  return _ParsedAttachmentEnvelope(
    version: version,
    metaIv: metaIv,
    metaCiphertext: metaCiphertext,
    rawKeys: normalizedKeys,
    keys: normalizedKeys.map(_ParsedEnvelopeKey.fromJson).toList(),
    senderUserId: asString(decoded['sender_user_id']),
    senderDeviceId: asString(decoded['sender_device_id']),
    senderIdentityKey: asString(decoded['sender_identity_key']),
    sigAlg: asString(decoded['sig_alg']),
    signature: asString(decoded['signature']),
  );
}

class _ParsedEnvelopeKey {
  const _ParsedEnvelopeKey({
    required this.userId,
    required this.wrappedKey,
    this.deviceId,
  });

  final String userId;
  final String wrappedKey;
  final String? deviceId;

  factory _ParsedEnvelopeKey.fromJson(Map<String, dynamic> json) =>
      _ParsedEnvelopeKey(
        userId: asString(json['user_id']) ?? '',
        wrappedKey: asString(json['wrapped_key']) ?? '',
        deviceId: asString(json['device_id']),
      );
}
