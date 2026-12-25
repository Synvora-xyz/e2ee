/// Encrypted attachments, v2 and v3.
///
/// v3 (ADR 0002): the file is still encrypted client-side with a fresh
/// AES-GCM-256 key, but that key and the metadata travel inside a Megolm
/// message of the conversation (`attachments.e2ee_key_ciphertext`) instead of
/// per-device RSA wraps. So an attachment gets the same guarantees as a text
/// message: bound to its conversation and author, forward-secret per session,
/// readable by exactly the devices that hold the session key.
///
/// v2 envelopes stay readable forever through the frozen reader.

import type { Attachment, User } from '../api'
import { inertBlobType } from '../attachmentBlob'
import {
  buildAttachmentMetadata,
  decryptAttachmentBlob,
  decryptAttachmentMetadata,
  parseAttachmentMetadata,
  type AttachmentPreviewMetadata,
  type EncryptedAttachmentMetadata,
  type EncryptedAttachmentUpload,
} from '../messageE2ee'
import { loadE2eeCore } from './core'
import { decryptV3Settled, encryptV3, isV3Ciphertext } from './v3'

/// Replay-guard id of an attachment (distinct from message ids).
const attachmentGuardId = (attachmentId: string) => `attachment:${attachmentId}`

function toBase64(bytes: Uint8Array) {
  let binary = ''
  for (const value of bytes) binary += String.fromCharCode(value)
  return btoa(binary)
}

function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index)
  return bytes
}

/// Encrypt `file` for a v3 conversation. Call only after `canWriteV3`.
export async function encryptAttachmentV3(options: {
  user: Pick<User, 'id'>
  channelId: string
  memberUserIds: string[]
  file: File
  richMetadata?: {
    title?: string | null
    description?: string | null
    preview?: AttachmentPreviewMetadata | null
  }
}): Promise<EncryptedAttachmentUpload> {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt'])
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, await options.file.arrayBuffer())
  // Payload format lives in the shared core (synvora-e2ee `policy`).
  const core = await loadE2eeCore()
  const body = core.encodeAttachmentPayload(
    toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', key))),
    JSON.stringify(buildAttachmentMetadata(options.file, options.richMetadata)),
  )
  const wire = await encryptV3({
    user: options.user,
    channelId: options.channelId,
    memberUserIds: options.memberUserIds,
    body,
    nonce: crypto.randomUUID(),
  })
  return { ciphertext, e2eeKeyCiphertext: wire, e2eeIv: toBase64(iv) }
}

interface AttachmentContext {
  viewerId: string
  /// Required for v3 attachments (they are bound to their conversation).
  channelId?: string
  authorId?: string
}

async function openV3(attachment: Pick<Attachment, 'id' | 'e2ee_key_ciphertext'>, context: AttachmentContext) {
  if (!context.channelId || !context.authorId) throw new Error('Encrypted attachment context missing')
  const result = await decryptV3Settled({
    userId: context.viewerId,
    channelId: context.channelId,
    authorId: context.authorId,
    messageId: attachmentGuardId(attachment.id),
    ciphertext: attachment.e2ee_key_ciphertext!,
  })
  if (result.status !== 'ok') throw new Error('Encrypted attachment unavailable on this device')
  // Throws on anything but a well-formed payload with a 32-byte key.
  const payload = JSON.parse((await loadE2eeCore()).decodeAttachmentPayload(result.text)) as { key: string; meta: unknown }
  return { key: fromBase64(payload.key), metadata: parseAttachmentMetadata(payload.meta) }
}

/// Metadata (name, type, size, poster…) of an encrypted attachment.
export async function decryptAttachmentMetadataAny(
  attachment: Pick<Attachment, 'id' | 'e2ee_key_ciphertext'>,
  context: AttachmentContext,
): Promise<EncryptedAttachmentMetadata> {
  if (!attachment.e2ee_key_ciphertext) throw new Error('Encrypted attachment unavailable on this device')
  if (!isV3Ciphertext(attachment.e2ee_key_ciphertext)) {
    return decryptAttachmentMetadata(context.viewerId, attachment.e2ee_key_ciphertext, context.authorId, undefined, attachment.id)
  }
  return (await openV3(attachment, context)).metadata
}

/// The decrypted file of an encrypted attachment.
export async function decryptAttachmentBlobAny(
  attachment: Pick<Attachment, 'id' | 'e2ee_key_ciphertext' | 'e2ee_iv'>,
  ciphertext: ArrayBuffer,
  context: AttachmentContext,
): Promise<{ blob: Blob; metadata: EncryptedAttachmentMetadata }> {
  if (!attachment.e2ee_key_ciphertext || !attachment.e2ee_iv) {
    throw new Error('Encrypted attachment unavailable on this device')
  }
  if (!isV3Ciphertext(attachment.e2ee_key_ciphertext)) {
    return decryptAttachmentBlob(
      context.viewerId,
      attachment.e2ee_key_ciphertext,
      attachment.e2ee_iv,
      ciphertext,
      context.authorId,
      undefined,
      attachment.id,
    )
  }
  const { key, metadata } = await openV3(attachment, context)
  const aesKey = await crypto.subtle.importKey('raw', key, { name: 'AES-GCM' }, false, ['decrypt'])
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(attachment.e2ee_iv) }, aesKey, ciphertext)
  return { blob: new Blob([plaintext], { type: inertBlobType(metadata.contentType, metadata.filename) }), metadata }
}
