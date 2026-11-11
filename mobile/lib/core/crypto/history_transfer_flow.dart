import 'dart:async';

import 'package:flutter/foundation.dart';

import '../models/synvora_models.dart';
import '../network/api_client.dart';
import '../storage/e2ee_storage.dart';
import '../storage/imported_history_store.dart';
import 'cross_signing.dart';
import 'e2ee_v3/v3_engine.dart';
import 'history_transfer.dart';
import 'message_e2ee.dart';

/// History transfer between the account's own devices: the flow (same as
/// web/src/lib/e2ee/historyTransfer.ts). The encryption is in
/// history_transfer.dart.
///
/// 1. The receiving device accepts a transfer only for a few minutes: after
///    the user opened "Receive history" on it, or right after they
///    confirmed its approval code (the approving device then sends the
///    history by itself, with no further step).
/// 2. The sending device lists the account's devices its cross-signing
///    identity approved; the history is sealed under a fresh key and left on
///    the server's relay. It holds the plaintext of the recent messages and
///    the Megolm sessions behind them, so the receiver also reads the v3
///    messages and attachments (photos) from the server itself.
/// 3. The key and the blob's hash go over Olm to that device only. The
///    receiver takes them only from another approved device of the same
///    account, checks the hash and the bound context, and imports.
///
/// Both devices must be approved (cross-signing, ADR 0003); anything else
/// fails closed. A transfer that arrives before this device trusts the
/// approving one (the approval finishes a moment later) waits in memory and
/// is checked again once it does.

const _receiveWindow = Duration(minutes: 10);
const _autoReceiveWindow = Duration(minutes: 30);
const _messagesPerChannel = 200;
const _autoMaxChannels = 60;
const _maxDeferred = 4;

class HistoryTarget {
  const HistoryTarget({
    required this.deviceId,
    required this.identityKey,
    required this.name,
  });

  final String deviceId;

  /// The device's v2 identity key, which signs its v3 bundle.
  final String identityKey;
  final String name;
}

class HistoryReceiveEvent {
  const HistoryReceiveEvent.received(this.count, this.fromDeviceId,
      {this.automatic = false})
      : ok = true;
  const HistoryReceiveEvent.failed(this.fromDeviceId, {this.automatic = false})
      : ok = false,
        count = 0;

  final bool ok;
  final int count;
  final String fromDeviceId;

  /// Sent by the approving device by itself (not via "Receive history").
  final bool automatic;
}

/// One conversation's history, as collected for a transfer.
class ChannelHistory {
  ChannelHistory(this.channelId, this.items, this.sessionFirstIndex);

  final String channelId;
  final List<Map<String, dynamic>> items;

  /// Megolm session id → the oldest message index read in it.
  final Map<String, int> sessionFirstIndex;

  String get lastSnippet => items.isEmpty ? '' : items.last['content'] as String;
}

/// The signed-in account's history sync (receiving and the automatic send).
class _HistorySync {
  _HistorySync(this.api, this.storage, this.userId);

  final ApiClient api;
  final MessageE2eeStorage storage;
  final String userId;

  DateTime? armedUntil;
  void Function(HistoryReceiveEvent event)? armedListener;
  DateTime? autoUntil;
  final deferred = <({String deviceId, Object? content, String key, DateTime at})>[];
  final autoSent = <String>{};
  bool retrying = false;
  CrossSigningService? watched;
}

_HistorySync? _sync;

/// Every received transfer, for app-wide notices (e.g. a snackbar when the
/// automatic one arrives).
final ValueNotifier<HistoryReceiveEvent?> historyReceived =
    ValueNotifier<HistoryReceiveEvent?>(null);

/// Start receiving transfers and sending the automatic one for [userId].
/// Call once the account's v3 engine and cross-signing service are active.
void installHistorySync({
  required ApiClient api,
  required MessageE2eeStorage storage,
  required String userId,
}) {
  if (_sync?.userId == userId) return;
  final sync = _HistorySync(api, storage, userId);
  _sync = sync;
  E2eeV3Engine.toDeviceHandlers[historyTransferKind] =
      (senderUserId, senderDeviceId, content, senderKey) async {
    if (senderUserId != userId) return;
    await _receive(sync, senderDeviceId, content, senderKey, retry: false);
  };
  CrossSigningService.onThisDeviceConfirmed = (confirmedUser) {
    if (confirmedUser != userId || _sync != sync) return;
    sync.autoUntil = DateTime.now().add(_autoReceiveWindow);
    unawaited(_retryDeferred(sync));
  };
  CrossSigningService.onOwnDeviceApproved = (approver, deviceId, identityKey) {
    if (approver != userId || _sync != sync || !sync.autoSent.add(deviceId)) {
      return;
    }
    unawaited(_autoSend(sync, deviceId, identityKey).catchError((Object error) {
      sync.autoSent.remove(deviceId);
      debugPrint('Automatic history transfer failed: $error');
    }));
  };
  _watchIdentity(sync);
}

/// Stop history sync (sign-out).
void uninstallHistorySync() {
  final sync = _sync;
  if (sync == null) return;
  sync.watched?.status.removeListener(_onIdentityChanged);
  _sync = null;
  E2eeV3Engine.toDeviceHandlers.remove(historyTransferKind);
  CrossSigningService.onThisDeviceConfirmed = null;
  CrossSigningService.onOwnDeviceApproved = null;
}

void _watchIdentity(_HistorySync sync) {
  final service = CrossSigningService.activeFor(sync.userId);
  if (service == null || identical(service, sync.watched)) return;
  sync.watched?.status.removeListener(_onIdentityChanged);
  sync.watched = service;
  service.status.addListener(_onIdentityChanged);
}

void _onIdentityChanged() {
  final sync = _sync;
  if (sync != null) unawaited(_retryDeferred(sync));
}

Future<void> _retryDeferred(_HistorySync sync) async {
  if (sync.retrying || sync.deferred.isEmpty) return;
  sync.retrying = true;
  try {
    final pending = List.of(sync.deferred);
    sync.deferred.clear();
    for (final incoming in pending) {
      if (DateTime.now().difference(incoming.at) > _autoReceiveWindow) continue;
      await _receive(sync, incoming.deviceId, incoming.content, incoming.key,
          retry: true);
    }
  } finally {
    sync.retrying = false;
  }
}

Future<void> _receive(
  _HistorySync sync,
  String senderDeviceId,
  Object? content,
  String senderKey, {
  required bool retry,
}) async {
  final engine = E2eeV3Engine.activeFor(sync.userId);
  final crossSigning = CrossSigningService.activeFor(sync.userId);
  if (engine == null || senderDeviceId == engine.deviceId) return;
  final message = parseTransferKeyMessage(content);
  if (message == null) return;
  _watchIdentity(sync);
  final now = DateTime.now();
  final manual = sync.armedUntil != null && now.isBefore(sync.armedUntil!);
  final automatic =
      !manual && sync.autoUntil != null && now.isBefore(sync.autoUntil!);
  // Only a device current in the account's device list may hand over
  // history, with the key Olm authenticated.
  final approved = crossSigning == null
      ? null
      : await crossSigning
          .approvedOwnSender(senderDeviceId, senderKey)
          .catchError((_) => null);
  if (approved == null || (!manual && !automatic)) {
    // Sent right after the approval, before this device finished it (or
    // before the user confirmed the code here): wait for that.
    if (!retry && sync.deferred.length < _maxDeferred) {
      sync.deferred.add(
          (deviceId: senderDeviceId, content: content, key: senderKey, at: now));
    }
    return;
  }
  HistoryReceiveEvent event;
  try {
    final transfer = await sync.api.getDeviceTransfer(message.transferId);
    final blob = transfer?.blob;
    if (blob == null) throw StateError('History transfer blob not found');
    final bundle = await openHistoryBundle(
      blob,
      message,
      TransferContext(
        userId: sync.userId,
        transferId: message.transferId,
        senderDeviceId: senderDeviceId,
        receiverDeviceId: engine.deviceId,
      ),
    );
    final count =
        await ImportedHistoryStore.instance.importItems(sync.userId, bundle.items);
    // The sessions let this device read the originals (and their photos).
    await engine
        .importSessionsFromOwnDevice(senderDeviceId, bundle.sessions)
        .catchError((_) => 0);
    unawaited(sync.api.consumeDeviceTransfer(message.transferId).catchError((_) {}));
    if (manual) sync.armedUntil = null;
    if (automatic) sync.autoUntil = null;
    event = HistoryReceiveEvent.received(
        count > bundle.items.length ? count : bundle.items.length,
        senderDeviceId,
        automatic: automatic);
  } catch (_) {
    event = HistoryReceiveEvent.failed(senderDeviceId, automatic: automatic);
  }
  sync.armedListener?.call(event);
  historyReceived.value = event;
}

/// Accept a history transfer on this device for the next few minutes.
/// Returns a function that stops accepting. Throws when E2EE v3 or
/// cross-signing is not running for [userId].
void Function() armHistoryReceive({
  required ApiClient api,
  required MessageE2eeStorage storage,
  required String userId,
  required void Function(HistoryReceiveEvent event) onEvent,
}) {
  final engine = E2eeV3Engine.activeFor(userId);
  final crossSigning = CrossSigningService.activeFor(userId);
  if (engine == null || crossSigning == null) {
    throw StateError('End-to-end encryption is not ready on this device.');
  }
  installHistorySync(api: api, storage: storage, userId: userId);
  final sync = _sync!;
  sync.armedUntil = DateTime.now().add(_receiveWindow);
  sync.armedListener = onEvent;
  unawaited(_retryDeferred(sync));
  final poll = Timer.periodic(const Duration(seconds: 3), (_) {
    final until = sync.armedUntil;
    if (until != null && DateTime.now().isBefore(until)) {
      unawaited(engine.processToDevice().catchError((_) {}));
    }
  });
  unawaited(engine.processToDevice().catchError((_) {}));
  return () {
    poll.cancel();
    if (identical(sync.armedListener, onEvent)) {
      sync.armedListener = null;
      sync.armedUntil = null;
    }
  };
}

/// The devices history can be sent to: the account's other devices its
/// identity approved. Empty when this device is not approved itself.
Future<List<HistoryTarget>> historyTargets(ApiClient api, String userId) async {
  final crossSigning = CrossSigningService.activeFor(userId);
  if (crossSigning == null) return const [];
  final approved = await crossSigning.approvedOwnDevices();
  if (approved.isEmpty) return const [];
  final names = <String, String>{};
  try {
    for (final device in await api.listDevices()) {
      names[device.id] = device.deviceName;
    }
  } catch (_) {
    // Names are cosmetic; the ids still identify the devices.
  }
  return [
    for (final device in approved)
      HistoryTarget(
        deviceId: device.deviceId,
        identityKey: device.identityKey,
        // The end of the id too: the receiver shows the same label, and two
        // devices may share a name.
        name: '${names[device.deviceId] ?? device.deviceId} · ${_idTail(device.deviceId)}',
      ),
  ];
}

int _newestFirst(DmChannelSummary a, DmChannelSummary b) {
  final left = BigInt.tryParse(a.lastMessageId ?? '') ?? BigInt.zero;
  final right = BigInt.tryParse(b.lastMessageId ?? '') ?? BigInt.zero;
  return right.compareTo(left);
}

/// The history this device can read, per conversation: the DMs (most recent
/// first, at most [maxChannels]) plus [loaded] conversations. v3 messages
/// are read with the engine (their sessions go along), the older v2 ones
/// with the device's RSA key; messages this device holds only as
/// transferred text are passed on too.
Future<List<ChannelHistory>> collectHistory({
  required ApiClient api,
  required MessageE2eeStorage storage,
  required String userId,
  Map<String, List<Message>> loaded = const {},
  int? maxChannels,
}) async {
  final engine = E2eeV3Engine.activeFor(userId);
  final channelIds = <String>[];
  try {
    final dms = await api.myDms();
    dms.sort(_newestFirst);
    channelIds.addAll(dms.map((dm) => dm.id));
  } catch (_) {
    // Fall back to whatever is already loaded locally.
  }
  for (final id in loaded.keys) {
    if (!channelIds.contains(id)) channelIds.add(id);
  }
  final histories = <ChannelHistory>[];
  var total = 0;
  for (final channelId in channelIds.take(maxChannels ?? channelIds.length)) {
    if (total >= maxTransferItems) break;
    var messages = loaded[channelId] ?? const <Message>[];
    if (messages.length < _messagesPerChannel) {
      try {
        final fetched =
            await api.channelMessages(channelId, limit: _messagesPerChannel);
        if (fetched.length >= messages.length) messages = fetched;
      } catch (_) {
        if (messages.isEmpty) continue;
      }
    }
    final items = <Map<String, dynamic>>[];
    final firstIndex = <String, int>{};
    for (final message in messages) {
      final ciphertext = message.ciphertext;
      if (ciphertext == null || ciphertext.isEmpty) continue;
      String? content;
      try {
        if (isV3Ciphertext(ciphertext)) {
          // Without waiting for keys: a drain per unreadable message would
          // flood the server.
          final result = await engine?.decryptDetailed(
            channelId: channelId,
            authorId: message.authorId,
            messageId: message.id,
            ciphertext: ciphertext,
          );
          if (result != null) {
            content = result.text;
            final known = firstIndex[result.sessionId];
            if (known == null || result.messageIndex < known) {
              firstIndex[result.sessionId] = result.messageIndex;
            }
          }
        } else {
          content = await decryptMessageCiphertext(
            storage,
            userId,
            ciphertext,
            senderUserId: message.authorId,
            messageId: message.id,
          );
        }
      } catch (_) {
        content = null;
      }
      // Not readable here, unless it was transferred to this device.
      content ??= ImportedHistoryStore.instance.getContent(
        userId,
        ImportedMessageRef(
          channelId: channelId,
          messageId: message.id,
          authorId: message.authorId,
        ),
      );
      if (content == null) continue;
      items.add({
        'channelId': channelId,
        'messageId': message.id,
        'authorId': message.authorId,
        'content': content,
        'createdAt': message.createdAt.toUtc().toIso8601String(),
      });
    }
    if (items.isEmpty) continue;
    items.sort((a, b) =>
        (a['createdAt'] as String).compareTo(b['createdAt'] as String));
    final room = maxTransferItems - total;
    final kept = items.length > room ? items.sublist(items.length - room) : items;
    total += kept.length;
    histories.add(ChannelHistory(channelId, kept, firstIndex));
  }
  return histories;
}

/// The Megolm sessions behind [histories], for a transfer.
Future<List<Map<String, dynamic>>> sessionsFor(
    String userId, Iterable<ChannelHistory> histories) async {
  final engine = E2eeV3Engine.activeFor(userId);
  if (engine == null) return const [];
  final firstIndex = <String, int>{};
  for (final history in histories) {
    history.sessionFirstIndex.forEach((session, index) {
      final known = firstIndex[session];
      if (known == null || index < known) firstIndex[session] = index;
    });
  }
  try {
    return await engine.exportSessionsAt(firstIndex);
  } catch (_) {
    return const [];
  }
}

/// Send [items] (and [sessions]) to [target]. Throws when it cannot be done
/// safely.
Future<int> sendHistory(
  ApiClient api,
  String userId,
  HistoryTarget target,
  List<Map<String, dynamic>> items, {
  List<Map<String, dynamic>> sessions = const [],
}) async {
  final engine = E2eeV3Engine.activeFor(userId);
  final crossSigning = CrossSigningService.activeFor(userId);
  if (engine == null || crossSigning == null) {
    throw StateError('End-to-end encryption is not ready on this device.');
  }
  final stillApproved = (await crossSigning.approvedOwnDevices()).any(
      (d) => d.deviceId == target.deviceId && d.identityKey == target.identityKey);
  if (!stillApproved) throw StateError('That device is no longer approved.');

  final transfer = await api.createDeviceTransfer(randomTransferLabel());
  try {
    final sealed = await sealHistory(
      items,
      TransferContext(
        userId: userId,
        transferId: transfer.id,
        senderDeviceId: engine.deviceId,
        receiverDeviceId: target.deviceId,
      ),
      sessions: sessions,
    );
    await api.uploadDeviceTransferBlob(transfer.id, sealed.blob,
        metadata: {'v': 2, 'item_count': items.length});
    final queued = await engine.sendToOwnDevice(
      target.deviceId,
      target.identityKey,
      historyTransferKind,
      TransferKeyMessage(
        transferId: transfer.id,
        key: sealed.key,
        sha256: sealed.sha256,
        itemCount: items.length,
      ).toJson(),
    );
    if (!queued) throw StateError('The other device could not be reached.');
  } catch (_) {
    await api.consumeDeviceTransfer(transfer.id).catchError((_) {});
    rethrow;
  }
  return items.length;
}

/// This device just approved [deviceId]: send it the history, so the user
/// finds their conversations there without doing anything else.
Future<void> _autoSend(
    _HistorySync sync, String deviceId, String identityKey) async {
  final histories = await collectHistory(
    api: sync.api,
    storage: sync.storage,
    userId: sync.userId,
    maxChannels: _autoMaxChannels,
  );
  final sessions = await sessionsFor(sync.userId, histories);
  final items = [for (final history in histories) ...history.items];
  if (items.isEmpty && sessions.isEmpty) return;
  await sendHistory(
    sync.api,
    sync.userId,
    HistoryTarget(deviceId: deviceId, identityKey: identityKey, name: ''),
    items,
    sessions: sessions,
  );
}

String _idTail(String id) => id.length > 4 ? id.substring(id.length - 4) : id;
