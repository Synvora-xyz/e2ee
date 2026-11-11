/**
 * Which room keys of an encrypted server voice/video call (LiveKit) a device
 * accepts. Pure, with no app imports, so it is tested on its own; the same
 * rules are in mobile/lib/core/crypto/voice_key_rules.dart and both clients
 * run the shared cases in test-vectors/voice-key-vectors.json.
 *
 * The relay that carries room keys is not trusted: it can deliver an old
 * envelope late, replay one from another room, or claim any room and version
 * in the signal around it. So:
 *
 * - the encrypted content names the room and the key version (Olm and v2
 *   alike), and is checked against the call this device is in or joining,
 *   never against the signal's own fields alone;
 * - a version at or below the installed one is refused;
 * - a key is used only when it came from the device the server named leader
 *   for that version (a participant device: it receives the key anyway).
 */

/** Type tag of the v2 plaintext, so no other signed v2 payload can pass. */
export const VOICE_KEY_V2_TYPE = 'synvora-voice-room-key-v2'

export interface VoiceRoom {
  serverId: string
  channelId: string
  /** Key version: bumps whenever the room's key must change. */
  version: number
}

export interface CallDevice {
  userId: string
  deviceId: string
}

/** The call this device is in or joining, and its installed key version. */
export interface ActiveCall {
  serverId: string
  channelId: string
  /** Null until a key is installed. */
  installedVersion: number | null
}

/**
 * Before decrypting: an envelope relayed for `room` is considered only for
 * the active call and a version newer than the installed one. Throws
 * otherwise. Returns the room to decrypt against (the active call's).
 */
export function roomForKeySignal(call: ActiveCall | null, room: VoiceRoom): VoiceRoom {
  if (!call) throw new Error('No active call for this room key')
  if (room.serverId !== call.serverId || room.channelId !== call.channelId) {
    throw new Error('Room key for another call')
  }
  if (!Number.isSafeInteger(room.version) || room.version <= 0) throw new Error('Invalid room key version')
  if (call.installedVersion !== null && room.version <= call.installedVersion) {
    throw new Error('Stale room key version')
  }
  return { serverId: call.serverId, channelId: call.channelId, version: room.version }
}

/**
 * Before installing: whether a key decrypted for `received.room` (bound by its
 * encrypted content) and sent by `received.from` may become the key of
 * `expected.room`, which `expected.leader` was named to distribute.
 */
export function acceptsRoomKey(
  received: { room: VoiceRoom; from: CallDevice },
  expected: { room: VoiceRoom; leader: CallDevice },
  installedVersion: number | null,
): boolean {
  return received.room.serverId === expected.room.serverId
    && received.room.channelId === expected.room.channelId
    && received.room.version === expected.room.version
    && Number.isSafeInteger(expected.room.version)
    && expected.room.version > 0
    && (installedVersion === null || expected.room.version > installedVersion)
    && received.from.userId === expected.leader.userId
    && received.from.deviceId === expected.leader.deviceId
    && expected.leader.userId !== ''
    && expected.leader.deviceId !== ''
}

/** The v2 plaintext of a room key: tagged and bound to its room and version. */
export function encodeVoiceKeyV2(room: VoiceRoom, key: string): string {
  return JSON.stringify({
    type: VOICE_KEY_V2_TYPE,
    server_id: room.serverId,
    channel_id: room.channelId,
    e2ee_version: room.version,
    key,
  })
}

/** The room key in a v2 plaintext, only if it names exactly `room`. Throws otherwise. */
export function decodeVoiceKeyV2(plaintext: string, room: VoiceRoom): string {
  let content: unknown
  try {
    content = JSON.parse(plaintext)
  } catch {
    throw new Error('Not a room key')
  }
  const value = content as Record<string, unknown> | null
  if (!value || typeof value !== 'object' || value.type !== VOICE_KEY_V2_TYPE) throw new Error('Not a room key')
  if (
    value.server_id !== room.serverId
    || value.channel_id !== room.channelId
    || value.e2ee_version !== room.version
  ) {
    throw new Error('Room key for another room or version')
  }
  if (typeof value.key !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value.key)) throw new Error('Invalid room key')
  return value.key
}

/* ───────────────────────── call setup ───────────────────────── */

export type CallScope = 'dm' | 'server'

/**
 * Why a call must not connect, or null when it may. Fail closed: the server
 * says how a call is carried and whether its media is encrypted, and must
 * not be able to turn encryption off.
 *
 * - DM calls are peer-to-peer only (their offers and answers are signed by
 *   the devices, see `callSdpStatement`); an SFU room for a DM has no
 *   end-to-end layer.
 * - A server call over LiveKit needs media encryption and a named leader
 *   device for its room key; without them the SFU could read the media.
 */
export function callSetupRefusal(input: {
  scope: CallScope
  provider: string
  e2eeEnabled: unknown
  leader: CallDevice | null
}): 'unsupported_provider' | 'dm_not_p2p' | 'no_media_encryption' | 'no_leader' | null {
  if (input.provider !== 'p2p' && input.provider !== 'livekit') return 'unsupported_provider'
  if (input.scope === 'dm' && input.provider !== 'p2p') return 'dm_not_p2p'
  if (input.provider === 'livekit') {
    if (input.e2eeEnabled !== true) return 'no_media_encryption'
    if (!input.leader || !input.leader.userId || !input.leader.deviceId) return 'no_leader'
  }
  return null
}

/* ───────────────────────── signed offers and answers ───────────────────────── */

/** Type tag of what a device signs over its SDP. */
export const CALL_SDP_TYPE = 'synvora-call-sdp/1'

/**
 * The DTLS certificate fingerprints an SDP commits to (`a=fingerprint:`),
 * normalised (`sha-256 AB:CD:…`), unique and sorted. They are what WebRTC
 * checks the peer's certificate against, so signing them is what makes the
 * media end-to-end: a signaling server that swaps them (to sit in the
 * middle) cannot sign the swap. Throws when there is none.
 */
export function sdpFingerprints(sdp: string): string[] {
  const found = new Set<string>()
  for (const line of sdp.split(/\r?\n/)) {
    const match = /^a=fingerprint:([A-Za-z0-9-]+)\s+([0-9A-Fa-f:]+)\s*$/.exec(line.trim())
    if (match) found.add(`${match[1].toLowerCase()} ${match[2].toUpperCase()}`)
  }
  if (found.size === 0) throw new Error('The call offer carries no DTLS fingerprint')
  return [...found].sort()
}

/**
 * What a device signs (Ed25519, with its v2 identity key) for an offer or
 * answer it sends in a peer-to-peer call: the call, both ends, the signing
 * device's identity key and the fingerprints of its SDP. The receiver
 * rebuilds it from the SDP it got, checks the signature and that the
 * device is one its user approved (the sender rule), before using the SDP.
 */
export function callSdpStatement(input: {
  scope: CallScope
  serverId: string
  channelId: string
  kind: 'offer' | 'answer'
  from: CallDevice & { identityKey: string }
  toUserId: string
  sdp: string
}): string {
  return JSON.stringify({
    type: CALL_SDP_TYPE,
    scope: input.scope,
    server_id: input.serverId,
    channel_id: input.channelId,
    kind: input.kind,
    from_user_id: input.from.userId,
    from_device_id: input.from.deviceId,
    from_identity_key: input.from.identityKey,
    to_user_id: input.toUserId,
    fingerprints: sdpFingerprints(input.sdp),
  })
}
