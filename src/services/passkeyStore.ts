import crypto from 'node:crypto';
import { getDb } from '../db/connection';
import databaseManager from '../db/databaseManager';
import config from '../config/env';
import mcpConfig from '../config/mcpConfig';

export type PasskeyOwner = { id: string; username: string; role: 'admin' | 'user'; session_version: number; auth_source: 'env' | 'database'; binding: string };
export type PasskeyRow = {
  id: string; owner_id: string; owner_user_id: string | null; owner_binding: string;
  user_handle: string; rp_id: string; credential_id: string; public_key: Buffer;
  counter: number; transports: string; name: string; created_at: string; last_used_at: string | null;
};
export type Challenge = {
  request_id: string; session_binding: string; operation: 'register' | 'login';
  owner_id: string | null; owner_binding: string | null; user_handle: string | null;
  challenge: string; origin: string; rp_id: string; expires_at: number;
};
const hmac = (purpose: string, value: string) =>
  crypto.createHmac('sha256', config.SESSION_SECRET).update(JSON.stringify([purpose, value])).digest('base64url');

export function passkeyConfig() {
  const unavailable = { enabled: false, origin: '', rpId: '' };
  if (process.env.MCP_WORKER_PASSKEYS_ENABLED !== '1' || !databaseManager.isOperational()) return unavailable;
  try {
    const url = new URL(mcpConfig.publicBaseUrl);
    const local = config.NODE_ENV !== 'production' && url.protocol === 'http:' && url.hostname === 'localhost';
    if ((!local && url.protocol !== 'https:') || url.username || url.password ||
        url.pathname !== '/' || url.search || url.hash || !/^[a-z0-9.-]+$/i.test(url.hostname) ||
        (!local && (/^[0-9.]+$/.test(url.hostname) || !url.hostname.includes('.')))) return unavailable;
    return { enabled: true, origin: url.origin, rpId: url.hostname };
  } catch { return unavailable; }
}

export function ownerById(id: string): PasskeyOwner | null {
  if (!databaseManager.isOperational()) return null;
  if (id === 'env-admin') {
    if (config.ADMIN_PASSWORD.trim().length < 8) return null;
    return { id, username: config.ADMIN_USERNAME, role: 'admin', session_version: 1, auth_source: 'env',
      binding: hmac('admin-passkey-generation', JSON.stringify([config.ADMIN_USERNAME, config.ADMIN_PASSWORD])) };
  }
  const row = getDb().prepare('SELECT id,username,role,status,session_version FROM users WHERE id=?').get(id) as
    {id:string; username:string; role:string; status:string; session_version:number} | undefined;
  if (!row || row.role !== 'user' || row.status !== 'active') return null;
  return { id:row.id, username:row.username, role:'user', session_version:row.session_version,
    auth_source:'database', binding:'user-version:'+row.session_version };
}
export function userHandle(ownerId: string) { return hmac('passkey-user-handle', ownerId); }
export function listPasskeys(ownerId: string) {
  return getDb().prepare('SELECT * FROM passkeys WHERE owner_id=? ORDER BY created_at DESC').all(ownerId) as PasskeyRow[];
}
export function findPasskey(credentialId: string) {
  return getDb().prepare('SELECT * FROM passkeys WHERE credential_id=?').get(credentialId) as PasskeyRow | undefined;
}
export function sessionPasskeyValid(session: { userId?: string; passkeyId?: string; role?: string } | null | undefined) {
  if (!session?.passkeyId) return true;
  try {
    const cfg = passkeyConfig();
    if (!cfg.enabled || !session.userId) return false;
    const owner = ownerById(session.userId);
    const row = getDb().prepare('SELECT owner_id,owner_binding,rp_id FROM passkeys WHERE id=?').get(session.passkeyId) as
      Pick<PasskeyRow,'owner_id'|'owner_binding'|'rp_id'> | undefined;
    return Boolean(owner && owner.role === session.role && row?.owner_id === owner.id &&
      row.owner_binding === owner.binding && row.rp_id === cfg.rpId);
  } catch { return false; }
}
export function createChallenge(sessionId: string, operation: Challenge['operation'], challenge: string,
    cfg: {origin:string;rpId:string}, owner?: PasskeyOwner) {
  const db = getDb();
  const requestId = crypto.randomBytes(24).toString('hex');
  const binding = hmac('passkey-challenge-session', sessionId);
  db.transaction(() => {
    db.prepare('DELETE FROM passkey_challenges WHERE expires_at<=? OR (session_binding=? AND operation=?)')
      .run(Date.now(),binding,operation);
    const count = db.prepare('SELECT count(*) AS n FROM passkey_challenges').get() as {n:number};
    if (count.n >= 5000) throw new Error('Passkey challenge capacity reached');
    db.prepare('INSERT INTO passkey_challenges VALUES (?,?,?,?,?,?,?,?,?,?)').run(requestId,binding,operation,
      owner?.id??null, owner?.binding??null, owner?userHandle(owner.id):null, challenge,cfg.origin,cfg.rpId,Date.now()+300000);
  }).immediate();
  return requestId;
}
export function consumeChallenge(sessionId: string, operation: Challenge['operation'], requestId: string) {
  if (!/^[a-f0-9]{48}$/.test(requestId)) return undefined;
  const db = getDb();
  return db.prepare('DELETE FROM passkey_challenges WHERE request_id=? AND session_binding=? AND operation=? AND expires_at>? RETURNING *')
    .get(requestId,hmac('passkey-challenge-session',sessionId),operation,Date.now()) as Challenge | undefined;
}
export function storePasskey(owner: PasskeyOwner, row: Omit<PasskeyRow,'id'|'owner_id'|'owner_user_id'|'owner_binding'|'created_at'|'last_used_at'>) {
  const db=getDb();
  return db.transaction(() => {
    const fresh=ownerById(owner.id);
    if (!fresh || fresh.binding!==owner.binding || fresh.role!==owner.role) throw new Error('Identity changed');
    if (listPasskeys(owner.id).length>=20) throw new Error('Passkey limit reached');
    const id=crypto.randomUUID();
    db.prepare('INSERT INTO passkeys(id,owner_id,owner_user_id,owner_binding,user_handle,rp_id,credential_id,public_key,counter,transports,name,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)')
      .run(id,owner.id,owner.role==='user'?owner.id:null,owner.binding,row.user_handle,row.rp_id,row.credential_id,row.public_key,row.counter,row.transports,row.name,new Date().toISOString());
    return id;
  }).immediate();
}
export function completePasskeyLogin(row:PasskeyRow,newCounter:number) {
  const db=getDb();
  return db.transaction(() => {
    const owner=ownerById(row.owner_id);
    if (!owner || owner.binding!==row.owner_binding || row.rp_id!==passkeyConfig().rpId) return null;
    const updated=db.prepare('UPDATE passkeys SET counter=?,last_used_at=? WHERE id=? AND owner_binding=? AND counter=?')
      .run(newCounter,new Date().toISOString(),row.id,row.owner_binding,row.counter);
    if (updated.changes!==1) return null;
    if(owner.role==='user') db.prepare('UPDATE users SET last_login_at=? WHERE id=?').run(new Date().toISOString(),owner.id);
    return owner;
  }).immediate();
}
export function removePasskey(owner:PasskeyOwner,id:string) {
  const db=getDb();
  return db.transaction(() => {
    if(ownerById(owner.id)?.binding!==owner.binding) return false;
    return db.prepare('DELETE FROM passkeys WHERE id=? AND owner_id=?').run(id,owner.id).changes===1;
  }).immediate();
}
