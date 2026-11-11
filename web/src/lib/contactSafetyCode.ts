/**
 * Contact security code: one code per pair of users, shown on both screens
 * and encoded in a QR the other side can scan. Pure (no app imports) so the
 * cross-platform vector test can load it directly with Node.
 *
 * The digest commits to every device of both users as a full
 * `deviceId|identityKey|publicKey` tuple: the Ed25519 identity key (which
 * also signs the device's v3 keys) AND the message public key that a
 * verification pins. A matching code therefore vouches for exactly the keys
 * that get marked verified, and it changes whenever either side adds a
 * device or any key changes. A device the server added to BOTH lists would
 * still yield matching codes, which is why accounts are warned about new own
 * devices.
 *
 * Must stay byte-for-byte identical to the Dart version in
 * mobile/lib/core/crypto/contact_safety_code.dart; both are checked against
 * test-vectors/contact-safety-code-vectors.json.
 */

export const CONTACT_CODE_DOMAIN = 'synvora-contact-safety-v2'
export const CONTACT_QR_PREFIX = 'synvora-verify:1:'

const DECIMAL_ID = /^[0-9]+$/
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/

/**
 * Whether a device can be committed to unambiguously: decimal id and base64
 * keys, none of which can contain the `|`, `,`, `:` separators used below.
 * Devices that fail this are left out of the code and make the contact
 * unverifiable (see contactVerificationState), never silently trusted.
 */
export function isCodeDevice(device: { deviceId?: string; identityKey?: string; publicKey?: string }): boolean {
  return Boolean(
    device.deviceId && DECIMAL_ID.test(device.deviceId)
    && device.identityKey && BASE64.test(device.identityKey)
    && device.publicKey && BASE64.test(device.publicKey),
  )
}

/** One device as committed to by the code. */
export interface CodeDevice {
  deviceId: string
  identityKey: string
  publicKey: string
}

export interface ContactSafetyCode {
  /** 60 digits in 12 groups of 5, identical on both sides of the conversation. */
  digits: string[]
  /** QR payload: user pair + digest, compared by the scanning device. */
  qrPayload: string
}

/** Numeric order of snowflake ids given as decimal strings. */
function compareIds(a: string, b: string): number {
  return a.length - b.length || (a < b ? -1 : a > b ? 1 : 0)
}

function base64Url(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function deviceTuples(devices: CodeDevice[]): string {
  return [...new Set(
    devices
      .filter(isCodeDevice)
      .map(device => `${device.deviceId}|${device.identityKey}|${device.publicKey}`),
  )].sort().join(',')
}

async function contactDigest(
  sides: Array<{ userId: string; devices: CodeDevice[] }>,
): Promise<Uint8Array> {
  if (sides.some(side => !DECIMAL_ID.test(side.userId))) throw new Error('Invalid user id')
  const lines = [...sides]
    .sort((left, right) => compareIds(left.userId, right.userId))
    .map(side => `${side.userId}:${deviceTuples(side.devices)}`)
  const input = new TextEncoder().encode([CONTACT_CODE_DOMAIN, ...lines].join('\n'))
  return new Uint8Array(await crypto.subtle.digest('SHA-512', input))
}

/** Security code of the conversation between `selfUserId` and `contactUserId`. */
export async function contactSafetyCode(
  selfUserId: string,
  selfDevices: CodeDevice[],
  contactUserId: string,
  contactDevices: CodeDevice[],
): Promise<ContactSafetyCode> {
  const digest = await contactDigest([
    { userId: selfUserId, devices: selfDevices },
    { userId: contactUserId, devices: contactDevices },
  ])
  const digits: string[] = []
  for (let group = 0; group < 12; group += 1) {
    let value = 0
    for (let j = 0; j < 5; j += 1) {
      value = (value * 256 + digest[group * 5 + j]) % 100000
    }
    digits.push(value.toString().padStart(5, '0'))
  }
  const [first, second] = [selfUserId, contactUserId].sort(compareIds)
  return { digits, qrPayload: `${CONTACT_QR_PREFIX}${first}:${second}:${base64Url(digest.slice(0, 32))}` }
}

export type QrCheck = 'match' | 'mismatch' | 'other-contact' | 'invalid'

/** Compare a scanned QR payload with the code computed on this device. */
export function checkScannedContactCode(
  scanned: string,
  selfUserId: string,
  contactUserId: string,
  expected: ContactSafetyCode,
): QrCheck {
  const value = scanned.trim()
  if (!value.startsWith(CONTACT_QR_PREFIX)) return 'invalid'
  const [first, second, digest] = value.slice(CONTACT_QR_PREFIX.length).split(':')
  if (!first || !second || !digest) return 'invalid'
  const pair = [selfUserId, contactUserId].sort(compareIds)
  if (first !== pair[0] || second !== pair[1]) return 'other-contact'
  return value === expected.qrPayload ? 'match' : 'mismatch'
}
