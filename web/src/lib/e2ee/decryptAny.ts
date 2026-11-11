/// One entry point to read an encrypted message regardless of its version:
/// v3 (Megolm, ADR 0002) goes to the v3 engine, everything else to the frozen
/// v2 reader — so pre-migration history stays readable forever.

import type { Message } from '../api'
import { decryptMessageCiphertext } from '../messageE2ee'
import { decryptV3Settled, isV3Ciphertext } from './v3'

/// Plaintext of `message`, or throws when this device cannot read it. A v3
/// message whose key is still in flight waits for one key sync first.
export async function decryptMessageText(viewerId: string, message: Pick<Message, 'id' | 'channel_id' | 'author_id' | 'ciphertext'>): Promise<string> {
  const ciphertext = message.ciphertext
  if (!ciphertext) throw new Error('Message is not encrypted')
  if (!isV3Ciphertext(ciphertext)) {
    return decryptMessageCiphertext(viewerId, ciphertext, message.author_id, undefined, message.id)
  }
  const result = await decryptV3Settled({
    userId: viewerId,
    channelId: message.channel_id,
    authorId: message.author_id,
    messageId: message.id,
    ciphertext,
  })
  if (result.status !== 'ok') throw new Error('Undecryptable message')
  return result.text
}
