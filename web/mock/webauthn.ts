// Replaces src/lib/webauthn in the mock dev server only, so no real passkey is
// needed against fake data. Never part of a build.
export const b64urlDecode = () => new Uint8Array()
export const b64urlEncode = () => ''
const pause = () => new Promise((resolve) => setTimeout(resolve, 400))
export async function getAssertion(_options: unknown): Promise<unknown> {
  await pause()
  return { id: 'mock' }
}
export async function createCredential(_options: unknown): Promise<unknown> {
  await pause()
  return { id: 'mock' }
}
