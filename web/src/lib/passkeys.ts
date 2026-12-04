import { browserSupportsWebAuthn } from '@simplewebauthn/browser';

export type PasskeyConfig = { enabled: boolean; origin: string; rpId: string };
export async function getPasskeyConfig(): Promise<PasskeyConfig | null> {
  try {
    if (!window.isSecureContext || !browserSupportsWebAuthn()) return null;
    const response = await fetch('/api/passkeys/config', {credentials:'same-origin',cache:'no-store'});
    if(!response.ok)return null;
    const config=await response.json() as PasskeyConfig;
    return config.enabled && config.origin===window.location.origin && config.rpId===window.location.hostname ? config:null;
  }catch{return null;}
}
export async function passkeyRequest<T>(path:string,csrfToken:string,method='GET',body?:Record<string,unknown>):Promise<T> {
  const response=await fetch('/api/passkeys'+path,{
    method,credentials:'same-origin',cache:'no-store',redirect:'error',
    headers:{Accept:'application/json','Content-Type':'application/json','X-CSRF-Token':csrfToken},
    ...(body?{body:JSON.stringify(body)}:{}),
  });
  const payload=await response.json().catch(()=>({error:'Passkey request failed. Reload and try again.'}));
  if(!response.ok)throw new Error(payload.error||'Passkey request failed.');
  return payload as T;
}
export function passkeyError(reason:unknown) {
  return reason instanceof Error && reason.name==='NotAllowedError'
    ? 'Passkey cancelled or unavailable. You can try again or use your password.'
    : reason instanceof Error ? reason.message : 'Passkey operation failed.';
}
