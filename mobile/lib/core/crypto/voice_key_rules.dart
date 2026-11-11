import 'dart:convert';

/// Which room keys of an encrypted server voice/video call (LiveKit) a
/// device accepts. Pure, so it is tested on its own; the same rules are in
/// web/src/lib/e2ee/voiceKeyRules.ts and both clients run the shared cases
/// in test-vectors/voice-key-vectors.json.
///
/// The relay that carries room keys is not trusted: it can deliver an old
/// envelope late, replay one from another room, or claim any room and
/// version in the signal around it. So the encrypted content names the room
/// and key version (Olm and v2 alike) and is checked against the call this
/// device is in or joining; a version at or below the installed one is
/// refused; and a key is used only when it came from the device the server
/// named leader for that version.

/// Type tag of the v2 plaintext, so no other signed v2 payload can pass.
const voiceKeyV2Type = 'synvora-voice-room-key-v2';

class VoiceRoom {
  const VoiceRoom(this.serverId, this.channelId, this.version);

  final String serverId;
  final String channelId;

  /// Key version: bumps whenever the room's key must change.
  final int version;

  String get id => '$serverId:$channelId:$version';
}

class CallDevice {
  const CallDevice(this.userId, this.deviceId);

  final String userId;
  final String deviceId;
}

/// The call this device is in or joining, and its installed key version.
class ActiveCall {
  const ActiveCall(this.serverId, this.channelId, this.installedVersion);

  final String serverId;
  final String channelId;

  /// Null until a key is installed.
  final int? installedVersion;
}

/// Before decrypting: an envelope relayed for [room] is considered only for
/// the active call and a version newer than the installed one. Throws
/// otherwise. Returns the room to decrypt against (the active call's).
VoiceRoom roomForKeySignal(ActiveCall? call, VoiceRoom room) {
  if (call == null) throw StateError('No active call for this room key');
  if (room.serverId != call.serverId || room.channelId != call.channelId) {
    throw StateError('Room key for another call');
  }
  if (room.version <= 0) throw StateError('Invalid room key version');
  final installed = call.installedVersion;
  if (installed != null && room.version <= installed) {
    throw StateError('Stale room key version');
  }
  return VoiceRoom(call.serverId, call.channelId, room.version);
}

/// Before installing: whether a key decrypted for [receivedRoom] (bound by
/// its encrypted content) and sent by [from] may become the key of
/// [expectedRoom], which [leader] was named to distribute.
bool acceptsRoomKey({
  required VoiceRoom receivedRoom,
  required CallDevice from,
  required VoiceRoom expectedRoom,
  required CallDevice leader,
  required int? installedVersion,
}) =>
    receivedRoom.serverId == expectedRoom.serverId &&
    receivedRoom.channelId == expectedRoom.channelId &&
    receivedRoom.version == expectedRoom.version &&
    expectedRoom.version > 0 &&
    (installedVersion == null || expectedRoom.version > installedVersion) &&
    from.userId == leader.userId &&
    from.deviceId == leader.deviceId &&
    leader.userId.isNotEmpty &&
    leader.deviceId.isNotEmpty;

/// The v2 plaintext of a room key: tagged and bound to its room and version.
/// Byte for byte the web client's `encodeVoiceKeyV2`.
String encodeVoiceKeyV2(VoiceRoom room, String key) => jsonEncode({
      'type': voiceKeyV2Type,
      'server_id': room.serverId,
      'channel_id': room.channelId,
      'e2ee_version': room.version,
      'key': key,
    });

final _roomKeyPattern = RegExp(r'^[A-Za-z0-9_-]{43}$');

/// The room key in a v2 plaintext, only if it names exactly [room]. Throws
/// otherwise.
String decodeVoiceKeyV2(String plaintext, VoiceRoom room) {
  Object? content;
  try {
    content = jsonDecode(plaintext);
  } catch (_) {
    throw StateError('Not a room key');
  }
  if (content is! Map || content['type'] != voiceKeyV2Type) {
    throw StateError('Not a room key');
  }
  final version = content['e2ee_version'];
  if (content['server_id'] != room.serverId ||
      content['channel_id'] != room.channelId ||
      version is! int ||
      version != room.version) {
    throw StateError('Room key for another room or version');
  }
  final key = content['key'];
  if (key is! String || !_roomKeyPattern.hasMatch(key)) {
    throw StateError('Invalid room key');
  }
  return key;
}

/* ───────────────────────── call setup ───────────────────────── */

/// Why a call must not connect, or null when it may. Fail closed: the
/// server says how a call is carried and whether its media is encrypted,
/// and must not be able to turn encryption off. DM calls are peer-to-peer
/// only (their offers and answers are signed, see [callSdpStatement]); a
/// server call over LiveKit needs media encryption and a named leader
/// device. Same rule as `callSetupRefusal` on web.
String? callSetupRefusal({
  required String scope,
  required String provider,
  required Object? e2eeEnabled,
  required CallDevice? leader,
}) {
  if (provider != 'p2p' && provider != 'livekit') return 'unsupported_provider';
  if (scope == 'dm' && provider != 'p2p') return 'dm_not_p2p';
  if (provider == 'livekit') {
    if (e2eeEnabled != true) return 'no_media_encryption';
    if (leader == null || leader.userId.isEmpty || leader.deviceId.isEmpty) {
      return 'no_leader';
    }
  }
  return null;
}

/* ───────────────────────── signed offers and answers ───────────────────────── */

/// Type tag of what a device signs over its SDP.
const callSdpType = 'synvora-call-sdp/1';

final _fingerprintLine =
    RegExp(r'^a=fingerprint:([A-Za-z0-9-]+)\s+([0-9A-Fa-f:]+)\s*$');

/// The DTLS certificate fingerprints an SDP commits to, normalised
/// (`sha-256 AB:CD:…`), unique and sorted: what WebRTC checks the peer's
/// certificate against, so signing them makes the media end-to-end. Throws
/// when there is none.
List<String> sdpFingerprints(String sdp) {
  final found = <String>{};
  for (final line in sdp.split(RegExp(r'\r?\n'))) {
    final match = _fingerprintLine.firstMatch(line.trim());
    if (match != null) {
      found.add('${match[1]!.toLowerCase()} ${match[2]!.toUpperCase()}');
    }
  }
  if (found.isEmpty) {
    throw StateError('The call offer carries no DTLS fingerprint');
  }
  return found.toList()..sort();
}

/// What a device signs (Ed25519, with its v2 identity key) for an offer or
/// answer it sends in a peer-to-peer call. Same bytes as `callSdpStatement`
/// on web.
String callSdpStatement({
  required String scope,
  required String serverId,
  required String channelId,
  required String kind,
  required String fromUserId,
  required String fromDeviceId,
  required String fromIdentityKey,
  required String toUserId,
  required String sdp,
}) =>
    jsonEncode({
      'type': callSdpType,
      'scope': scope,
      'server_id': serverId,
      'channel_id': channelId,
      'kind': kind,
      'from_user_id': fromUserId,
      'from_device_id': fromDeviceId,
      'from_identity_key': fromIdentityKey,
      'to_user_id': toUserId,
      'fingerprints': sdpFingerprints(sdp),
    });
