/// Reactions in end-to-end encrypted conversations travel encrypted: the
/// server stores an opaque random id ("e2ee:<32 hex>") and a ciphertext of
/// `{type, message_id, reaction_id, emoji}`, encrypted like a message (v3
/// Megolm, or the signed v2 envelope). The payload names the message and the
/// id, so the server cannot move a reaction to another message or replay it.

import { decryptSignedMessageCiphertext } from './messageE2ee'
import { decryptV3Settled, isV3Ciphertext } from './e2ee/v3'

export interface ReactionEntry {
  emoji: string
  user_id: string
  ciphertext?: string
}

export const ENCRYPTED_REACTION_PREFIX = 'e2ee:'

export function isEncryptedReactionId(value: string): boolean {
  return /^e2ee:[0-9a-f]{32}$/.test(value)
}

export function newEncryptedReactionId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  return ENCRYPTED_REACTION_PREFIX + Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

export function encodeReactionPayload(messageId: string, reactionId: string, emoji: string): string {
  return JSON.stringify({ type: 'reaction', message_id: messageId, reaction_id: reactionId, emoji })
}

interface EncryptedReaction {
  messageId: string
  userId: string
  emoji: string
}

/// Encrypted reactions this tab has read, by opaque id: removals only carry
/// the id, and the user's own id is needed to take a reaction back.
const known = new Map<string, EncryptedReaction>()
const decrypting = new Map<string, Promise<string | null>>()

export function rememberEncryptedReaction(id: string, reaction: EncryptedReaction) {
  known.set(id, reaction)
}

/// Forgets `id` and returns what it was, if known.
export function forgetEncryptedReaction(id: string): EncryptedReaction | undefined {
  const reaction = known.get(id)
  known.delete(id)
  return reaction
}

/// The user's encrypted reaction ids for `emoji` on a message.
export function encryptedReactionIds(messageId: string, userId: string, emoji: string): string[] {
  const ids: string[] = []
  for (const [id, reaction] of known) {
    if (reaction.messageId === messageId && reaction.userId === userId && reaction.emoji === emoji) ids.push(id)
  }
  return ids
}

function parsePayload(text: string, messageId: string, reactionId: string): string | null {
  try {
    const payload = JSON.parse(text) as Record<string, unknown>
    if (payload.type !== 'reaction' || payload.message_id !== messageId || payload.reaction_id !== reactionId) {
      return null
    }
    const emoji = payload.emoji
    if (typeof emoji !== 'string' || emoji.length === 0 || emoji.length > 64) return null
    if (emoji.startsWith(ENCRYPTED_REACTION_PREFIX)) return null
    return emoji
  } catch {
    return null
  }
}

/// The emoji of an encrypted reaction, or null when this device cannot read
/// it or it does not belong to `messageId`. Remembers the result.
export function decryptReaction(
  viewerId: string,
  channelId: string,
  messageId: string,
  entry: ReactionEntry,
): Promise<string | null> {
  const id = entry.emoji
  const cached = known.get(id)
  if (cached) return Promise.resolve(cached.messageId === messageId && cached.userId === entry.user_id ? cached.emoji : null)
  if (!entry.ciphertext || !isEncryptedReactionId(id)) return Promise.resolve(null)
  // Keyed by message and user too: the server could put the same id on two
  // messages at once, and only the one the payload names may get the emoji.
  const slot = `${id}|${messageId}|${entry.user_id}`
  const pending = decrypting.get(slot)
  if (pending) return pending
  const ciphertext = entry.ciphertext
  const work = (async () => {
    try {
      let text: string
      if (isV3Ciphertext(ciphertext)) {
        const result = await decryptV3Settled({
          userId: viewerId,
          channelId,
          authorId: entry.user_id,
          messageId: `reaction:${id}`,
          ciphertext,
        })
        if (result.status !== 'ok') return null
        text = result.text
      } else {
        // v2 reactions must be signed by the reacting user's device.
        text = await decryptSignedMessageCiphertext(viewerId, ciphertext, entry.user_id)
      }
      const emoji = parsePayload(text, messageId, id)
      if (emoji) rememberEncryptedReaction(id, { messageId, userId: entry.user_id, emoji })
      return emoji
    } catch {
      return null
    } finally {
      decrypting.delete(slot)
    }
  })()
  decrypting.set(slot, work)
  return work
}
