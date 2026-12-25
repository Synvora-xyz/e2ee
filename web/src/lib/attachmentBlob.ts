/// The type a decrypted attachment gets as a blob on this device.
///
/// The name and type of an encrypted file come from its sender, and nothing on
/// the way can check them. A blob URL belongs to this app's origin: a "PDF"
/// whose type says text/html would run its scripts here as soon as the preview
/// opened it. So only types that never run anything are kept, and the rest is
/// plain bytes. SVG counts as the rest: it is a document that may hold scripts.
export function inertBlobType(contentType?: string | null, filename?: string | null): string {
  const type = contentType?.split(';')[0]?.trim().toLowerCase() ?? ''
  if (type === 'application/pdf' || filename?.trim().toLowerCase().endsWith('.pdf')) return 'application/pdf'
  if (type === 'text/plain') return type
  if (/^(image|audio|video)\/[a-z0-9][a-z0-9.+-]*$/.test(type) && !type.includes('xml')) return type
  return 'application/octet-stream'
}
