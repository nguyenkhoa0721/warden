// Uses the browser's JSON helpers, with a fallback for browsers without them.
type Json = Record<string, unknown>

export function b64urlDecode(value: string): Uint8Array<ArrayBuffer> {
  const bin = atob(value.replace(/-/g, '+').replace(/_/g, '/'))
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}
export function b64urlEncode(buf: ArrayBuffer): string {
  let bin = ''
  for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

type Descriptor = { id: string; type: 'public-key'; transports?: AuthenticatorTransport[] }
const descriptors = (list: unknown) => (list as Descriptor[] | undefined)?.map((d) => ({ ...d, id: b64urlDecode(d.id) }))

// go-webauthn wraps options in {publicKey}; accept both.
const unwrap = (options: unknown): Json => {
  const o = options as Json
  return (o.publicKey as Json | undefined) ?? o
}

function toJSON(cred: Credential): unknown {
  const c = cred as PublicKeyCredential & { toJSON?: () => unknown }
  if (typeof c.toJSON === 'function') return c.toJSON()
  const r = c.response as AuthenticatorAssertionResponse & AuthenticatorAttestationResponse
  const response: Json = { clientDataJSON: b64urlEncode(r.clientDataJSON) }
  if (r.attestationObject) {
    response.attestationObject = b64urlEncode(r.attestationObject)
    response.transports = r.getTransports?.() ?? []
  } else {
    response.authenticatorData = b64urlEncode(r.authenticatorData)
    response.signature = b64urlEncode(r.signature)
    if (r.userHandle) response.userHandle = b64urlEncode(r.userHandle)
  }
  return { id: c.id, rawId: b64urlEncode(c.rawId), type: c.type, response, clientExtensionResults: c.getClientExtensionResults() }
}

export async function getAssertion(options: unknown): Promise<unknown> {
  const o = unwrap(options)
  const publicKey =
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function'
      ? PublicKeyCredential.parseRequestOptionsFromJSON(o as unknown as PublicKeyCredentialRequestOptionsJSON)
      : ({ ...o, challenge: b64urlDecode(o.challenge as string), allowCredentials: descriptors(o.allowCredentials) } as PublicKeyCredentialRequestOptions)
  const cred = await navigator.credentials.get({ publicKey })
  if (!cred) throw new Error('no credential')
  return toJSON(cred)
}

export async function createCredential(options: unknown): Promise<unknown> {
  const o = unwrap(options)
  const user = o.user as Json
  const publicKey =
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function'
      ? PublicKeyCredential.parseCreationOptionsFromJSON(o as unknown as PublicKeyCredentialCreationOptionsJSON)
      : ({
          ...o,
          challenge: b64urlDecode(o.challenge as string),
          user: { ...user, id: b64urlDecode(user.id as string) },
          excludeCredentials: descriptors(o.excludeCredentials),
        } as unknown as PublicKeyCredentialCreationOptions)
  const cred = await navigator.credentials.create({ publicKey })
  if (!cred) throw new Error('no credential')
  return toJSON(cred)
}
