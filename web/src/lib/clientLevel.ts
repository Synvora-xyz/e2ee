import { bumpTrustGeneration } from './e2ee/trustGeneration'

/**
 * Protocol level of this build, sent with every API request. The server
 * refuses builds below `SYNVORA_MIN_CLIENT_LEVEL` with 426
 * CLIENT_UPDATE_REQUIRED (backend `client_version.rs`).
 *
 * 1: cross-signing, no account-level ("legacy") message key.
 * 2: offers and answers of peer-to-peer calls signed by the device; signed
 *    device lists (removed devices revoked for good).
 * Same value as `clientLevel` in mobile/lib/core/network/api_client.dart.
 */
export const CLIENT_LEVEL = 2

/** First level with cross-signing: below it, contacts may lack an identity. */
export const CROSS_SIGNING_CLIENT_LEVEL = 1

/**
 * First level that signs call offers and answers (voiceKeyRules.ts
 * `callSdpStatement`) and publishes signed device lists (crossSigning.ts).
 */
export const LEVEL_2 = 2
export const CLIENT_LEVEL_HEADER = 'X-Synvora-Client-Level'

const SERVER_MIN_LEVEL_KEY = 'synvora_server_min_client_level'
export const SERVER_MIN_LEVEL_HEADER = 'X-Synvora-Min-Client-Level'

let serverMinLevel = (() => {
  try {
    return Number(localStorage.getItem(SERVER_MIN_LEVEL_KEY) ?? '0') || 0
  } catch {
    return 0
  }
})()

/**
 * Record the minimum app level the server announces on each response. It
 * only goes up: once older apps were retired, a server announcing 0 again
 * cannot bring back trust on first use for contacts without an identity.
 */
export function noteServerMinLevel(value: string | null): void {
  const level = value === null ? NaN : Number(value)
  if (!Number.isFinite(level) || level <= serverMinLevel) return
  serverMinLevel = level
  // Older peers retired: first-use trust and unsigned calls may end now.
  bumpTrustGeneration()
  try {
    localStorage.setItem(SERVER_MIN_LEVEL_KEY, String(level))
  } catch {
    // Not persisted: re-learnt from the next response.
  }
}

/**
 * Built into this app, not taken from the server: once every supported app
 * has cross-signing, a release sets this to false, and contacts without an
 * identity are never trusted on first use again — even by a hostile server
 * that keeps announcing level 0 to a fresh install. Same switch as
 * `ApiClient.legacyTofuBuildAllowed` on mobile.
 */
export const LEGACY_TOFU_BUILD_ALLOWED = true

/**
 * Built into this app, like the switch above: whether a conversation that
 * cannot be written in v3 (ADR 0002) may still be written with the v2
 * envelope format. The server decides which devices publish a v3 bundle, so
 * while this is true it can push a conversation back to v2 by hiding
 * bundles — except for devices this app saw with one before (e2ee/v3.ts
 * `canWriteV3`). Once every supported app writes v3, a release sets this to
 * false: no new v2 content is written at all; v2 stays readable. Same switch
 * as `ApiClient.v2WriteBuildAllowed` on mobile.
 */
export const V2_WRITE_BUILD_ALLOWED = true

/**
 * Whether contacts without an identity may still be trusted on first use:
 * this build allows it and the server still admits apps without
 * cross-signing (minimum level 0, never lowered once seen higher).
 */
export function legacyClientsAdmitted(): boolean {
  return LEGACY_TOFU_BUILD_ALLOWED && serverMinLevel < CROSS_SIGNING_CLIENT_LEVEL
}

/**
 * Built into this app, like the switches above: whether peers below level 2
 * are still accepted. They sign no call offers (the call is encrypted with
 * DTLS-SRTP, but the signaling server could sit in the middle) and publish
 * no signed device list (a device their account removed could be brought
 * back by the server). Same switch as `ApiClient.level1PeersBuildAllowed`.
 */
export const LEVEL1_PEERS_BUILD_ALLOWED = true

/**
 * Whether unsigned call offers, and accounts that never published a device
 * list, are still accepted: this build allows it and the server still
 * admits apps below level 2.
 */
export function level1PeersAdmitted(): boolean {
  return LEVEL1_PEERS_BUILD_ALLOWED && serverMinLevel < LEVEL_2
}
