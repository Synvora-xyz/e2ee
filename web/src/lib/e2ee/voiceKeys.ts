/**
 * Room keys of encrypted server voice/video calls (LiveKit).
 *
 * Media is encrypted frame by frame in the browser by LiveKit's end-to-end
 * encryption (livekit-client's E2EE worker, AES-GCM, see
 * src/workers/livekitE2ee.worker.ts) under a shared room key. The SFU only
 * forwards encrypted frames. This module is how that key is made and shared:
 *
 * - One participant device, the "leader" the server names, generates a
 *   random 256-bit room key.
 * - It sends the key to the other participant devices: over Olm (E2EE v3) to
 *   every device the trust policy allows, otherwise as a signed v2 envelope —
 *   and to a device the policy excludes (unverified device of a verified
 *   contact, a changed identity, strict mode…) not at all.
 * - A device decrypts a key only when it was sent by the participant device
 *   that relayed it (authenticated Olm channel, or a v2 signature by that
 *   exact device), and only when the encrypted content names the active
 *   call's room and that version. Which keys it then installs (newer
 *   version, from the named leader) is in ./voiceKeyRules.ts.
 *
 * The transport (the WebSocket signal that carries these payloads) and the
 * LiveKit room are in src/lib/voiceManager.ts.
 */

import { usersApi, type MessageRecipientKeyInfo, type User } from '../api'
import { allowedRecipientDevices } from '../messageDevicePins'
import { decryptSignedMessageCiphertext, encryptMessageForRecipients } from '../messageE2ee'
import { loadE2eeCore } from './core'
import { decryptFromDeviceV3, encryptForDevicesV3, wasV3Capable, type V3OlmCiphertext } from './v3'
import { V2_WRITE_BUILD_ALLOWED } from '../clientLevel'
import { decodeVoiceKeyV2, encodeVoiceKeyV2, type CallDevice, type VoiceRoom } from './voiceKeyRules'

export type { CallDevice, VoiceRoom } from './voiceKeyRules'

/// Olm payload kind of a server-voice room key (synvora-e2ee
/// `policy::VOICE_ROOM_KEY_KIND`).
export const VOICE_ROOM_KEY_KIND = 'voice_room_key'

/** What one participant device receives: exactly one of the two. */
export interface RoomKeyEnvelope {
  /** v3: Olm ciphertext of `{server_id, channel_id, e2ee_version, key}`. */
  olm?: V3OlmCiphertext
  /** v2: signed per-recipient envelope of `encodeVoiceKeyV2(room, key)`. */
  envelope?: string
}

/** A fresh 256-bit room key (base64url, as LiveKit's key provider takes it). */
export function generateRoomKey(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32))
  let binary = ''
  for (const value of bytes) binary += String.fromCharCode(value)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

/**
 * Leader side: one envelope per participant device allowed to hear the call.
 * Devices that get nothing are absent from the result.
 */
export async function encryptRoomKey(
  sender: User,
  senderDeviceId: string,
  participants: CallDevice[],
  room: VoiceRoom,
  roomKey: string,
): Promise<Array<{ participant: CallDevice; envelope: RoomKeyEnvelope }>> {
  const out: Array<{ participant: CallDevice; envelope: RoomKeyEnvelope }> = []
  // v3: the key goes over Olm to every device that supports it (forward
  // secrecy, authenticated sender device); the plan applies the trust policy.
  const olmByDevice = await encryptForDevicesV3(
    sender,
    participants,
    VOICE_ROOM_KEY_KIND,
    { server_id: room.serverId, channel_id: room.channelId, e2ee_version: room.version, key: roomKey },
  ).catch((error) => {
    console.warn('E2EE v3 voice key encryption failed, using v2', error)
    return new Map<string, V3OlmCiphertext>()
  })
  const legacyParticipants = participants.filter((participant) => {
    const olm = olmByDevice.get(`${participant.userId}:${participant.deviceId}`)
    if (!olm) return true
    out.push({ participant, envelope: { olm } })
    return false
  })

  // "Not reached over Olm" must not mean "send over v2": a device the
  // trust policy excludes gets no room key at all, or a device injected by
  // the server could listen to the call.
  const keyRowsByUser = new Map<string, MessageRecipientKeyInfo[]>()
  const allowedByUser = new Map<string, Map<string, string> | null>()
  await Promise.all(
    Array.from(new Set(legacyParticipants.map((participant) => participant.userId))).map(async (participantUserId) => {
      const rows = await usersApi.getMessageRecipientKeys(participantUserId)
      keyRowsByUser.set(participantUserId, rows)
      allowedByUser.set(participantUserId, await allowedRecipientDevices(
        sender.id,
        participantUserId,
        rows.map(row => ({ deviceId: row.device_id, identityKey: row.identity_key, publicKey: row.public_key })),
      ))
    }),
  )

  for (const participant of legacyParticipants) {
    // Not over v2 either to a device that offered v3 before (the server can
    // hide a bundle to push a device back to v2), or at all once this build
    // writes no v2.
    if (!V2_WRITE_BUILD_ALLOWED || (await wasV3Capable(sender.id, participant.userId, participant.deviceId))) {
      console.warn(`Call device ${participant.deviceId} is not reachable over v3; it gets no room key`)
      continue
    }
    const rows = keyRowsByUser.get(participant.userId) ?? []
    const recipientKey = rows.find((row) => row.device_id === participant.deviceId)
    if (!recipientKey?.public_key?.trim()) {
      console.warn(`No encryption key for call device ${participant.deviceId}; it gets no room key`)
      continue
    }
    const allowed = allowedByUser.get(participant.userId)
    if (allowed && allowed.get(participant.deviceId) !== recipientKey.identity_key) {
      console.warn(`Call device ${participant.deviceId} is not trusted; it gets no room key`)
      continue
    }
    const envelope = await encryptMessageForRecipients(
      encodeVoiceKeyV2(room, roomKey),
      [{ userId: participant.userId, deviceId: recipientKey.device_id, publicKeyBase64: recipientKey.public_key }],
      { userId: sender.id, deviceId: senderDeviceId },
    )
    out.push({ participant, envelope: { envelope } })
  }
  return out
}

/**
 * Receiving side: the room key in an envelope relayed by `from`. Throws
 * unless it is authenticated as coming from that device (Olm channel, or v2
 * signature by that device) and its encrypted content names exactly `room`
 * (the active call's, from `roomForKeySignal`) — a key made by the server or
 * relay itself, or moved from another room or version, is never returned.
 */
export async function decryptRoomKey(
  viewer: { userId: string; deviceId: string | null },
  from: { userId: string; deviceId: string | null },
  envelope: RoomKeyEnvelope,
  room: VoiceRoom,
): Promise<string> {
  if (envelope.olm) {
    if (!from.deviceId) throw new Error('Olm room key without a sender device')
    const message = await decryptFromDeviceV3({ id: viewer.userId }, from.userId, from.deviceId, envelope.olm)
    return (await loadE2eeCore()).validateVoiceKey(
      message.kind,
      JSON.stringify(message.content),
      room.serverId,
      room.channelId,
      room.version,
    )
  }
  if (envelope.envelope) {
    if (!from.deviceId) throw new Error('Room key without a sender device')
    const plaintext = await decryptSignedMessageCiphertext(
      viewer.userId,
      envelope.envelope,
      from.userId,
      viewer.deviceId ?? undefined,
      from.deviceId,
    )
    return decodeVoiceKeyV2(plaintext, room)
  }
  throw new Error('Empty room key envelope')
}
