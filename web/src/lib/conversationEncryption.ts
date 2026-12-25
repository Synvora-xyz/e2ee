// Whether what is written in a conversation must be encrypted.
//
// Direct messages always are, whatever the server's `e2ee_enabled` says: the
// flag comes from the server, and the server is who the encryption is against.
// A channel's flag is a setting of its server and is taken as given, but a
// conversation this client knows nothing about is not a plaintext one.

export type ConversationEncryption = 'encrypted' | 'plain' | 'unknown'

interface FlaggedChannel {
  type: number
  e2ee_enabled: boolean
}

const CHANNEL_TYPE_DM = 10
const CHANNEL_TYPE_GROUP_DM = 11

export function conversationEncryption(conversation: {
  /** Opened as a direct message (one to one or group). */
  isDirectMessage: boolean
  channel?: FlaggedChannel | null
  /** For a thread: the conversation it belongs to is encrypted. */
  parentEncrypted?: boolean
}): ConversationEncryption {
  const { isDirectMessage, channel, parentEncrypted } = conversation
  if (isDirectMessage || parentEncrypted) return 'encrypted'
  if (!channel) return 'unknown'
  if (channel.type === CHANNEL_TYPE_DM || channel.type === CHANNEL_TYPE_GROUP_DM) return 'encrypted'
  return channel.e2ee_enabled ? 'encrypted' : 'plain'
}
