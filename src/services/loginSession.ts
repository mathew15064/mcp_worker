import type { Request } from 'express';

// Password and verified Passkey authentication use exactly the same session
// lifecycle. A fresh session ID and CSRF token prevent fixation.
export async function establishLoginSession(req:Request,user:{id:string;username:string;role:string;session_version?:number;auth_source?:string},passkeyId?:string) {
  await new Promise<void>((resolve,reject)=>req.session.regenerate(err=>err?reject(new Error('Session regeneration failed')):resolve()));
  req.session.userId=user.id;
  req.session.username=user.username;
  req.session.role=user.role;
  req.session.sessionVersion=user.session_version||1;
  req.session.authSource=user.auth_source||(user.role==='admin'?'env':'database');
  if(passkeyId) req.session.passkeyId=passkeyId;
  await new Promise<void>((resolve,reject)=>req.session.save(err=>err?reject(new Error('Session save failed')):resolve()));
}
