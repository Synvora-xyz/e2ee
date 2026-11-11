// The app is built with Vite. These are the parts of Vite's client types the
// published modules use (`import.meta.env`, `?url` imports of the WASM file).

interface ImportMetaEnv {
  /** `off` keeps every conversation on the v2 format (kill switch). */
  readonly VITE_E2EE_V3?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}

declare module '*?url' {
  const url: string
  export default url
}

// LiveKit's frame-encryption worker, loaded by src/workers/livekitE2ee.worker.ts.
declare module 'livekit-client/e2ee-worker'
