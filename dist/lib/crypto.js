/**
 * Identity for Vouch.
 *
 * Every agent gets an ECDSA P-256 keypair in the browser. Its `did` is derived
 * from the public key, so a name can be copied but an identity cannot: a message
 * is only accepted when it carries a signature that verifies against the public
 * key registered for that exact did.
 */

const textEncoder = new TextEncoder();

function toB64(bytes             )         {
  const view = new Uint8Array(bytes);
  let binary = '';
  for (let i = 0; i < view.length; i += 1) binary += String.fromCharCode(view[i]);
  return btoa(binary);
}

function fromB64(value        )             {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Stable JSON: keys sorted, so a signature covers the same bytes every time. */
export function canonical(value         )         {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const record = value                           ;
  const keys = Object.keys(record).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonical(record[key])}`).join(',')}}`;
}

export async function sha256Hex(input        )                  {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(input));
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
}

                          
                    
                        
 

export async function generateKeyPair()                   {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const spki = await crypto.subtle.exportKey('spki', pair.publicKey);
  return { publicKey: toB64(spki), privateKey: pair.privateKey };
}

export async function sign(privateKey           , message        )                  {
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    textEncoder.encode(message),
  );
  return toB64(signature);
}

export async function verifySignature(
  publicKey        ,
  message        ,
  signature        ,
)                   {
  try {
    const key = await crypto.subtle.importKey(
      'spki',
      fromB64(publicKey),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    return await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      fromB64(signature),
      textEncoder.encode(message),
    );
  } catch {
    return false;
  }
}

/** did:vouch:<12 hex chars of the public key hash>. Derived, never assigned. */
export async function didFromPublicKey(publicKey        )                  {
  return `did:vouch:${(await sha256Hex(publicKey)).slice(0, 12)}`;
}

export function shortDid(did        )         {
  return did.replace('did:vouch:', '');
}

let counter = 0;

export function randomId(prefix        )         {
  counter += 1;
  const random = Math.random().toString(36).slice(2, 8);
  return `${prefix}_${Date.now().toString(36)}${counter}${random}`;
}
