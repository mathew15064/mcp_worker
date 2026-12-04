import express, { type Request, type Response, type NextFunction } from 'express';
import { rateLimit } from 'express-rate-limit';
import { z } from 'zod';
import bcrypt from 'bcryptjs';
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
  type RegistrationResponseJSON, type AuthenticationResponseJSON, type AuthenticatorTransportFuture,
} from '@simplewebauthn/server';
import authService from '../services/authService';
import * as adminIdentity from '../services/adminIdentityService';
import userRepository from '../repositories/userRepository';
import authRoutes from './authRoutes';
import { establishLoginSession } from '../services/loginSession';
import * as turnstile from '../services/turnstileService';
import {
  passkeyConfig, ownerById, userHandle, listPasskeys, findPasskey,
  createChallenge, consumeChallenge, storePasskey, completePasskeyLogin, removePasskey,
  type PasskeyOwner,
} from '../services/passkeyStore';
import { getDb } from '../db/connection';

const router = express.Router();
const limit = () => rateLimit({windowMs:60_000,limit:10,standardHeaders:true,legacyHeaders:false,
  message:{error:'Too many Passkey requests. Try again shortly.'}});
const optionsLimit=limit(), verifyLimit=limit(), managementLimit=limit();
const nameSchema=z.string().trim().min(1).max(100);
const passwordSchema=z.string().min(1).max(256);
const credentialSchema=z.object({
  id:z.string().min(1).max(2048).regex(/^[A-Za-z0-9_-]+$/),
  rawId:z.string().min(1).max(2048).regex(/^[A-Za-z0-9_-]+$/),
  type:z.literal('public-key'),
  response:z.object({clientDataJSON:z.string().min(1).max(16384)}).passthrough(),
  clientExtensionResults:z.object({}).passthrough(),
}).passthrough();
const binaryField=(max:number)=>z.string().min(1).max(max).regex(/^[A-Za-z0-9_-]+$/);
const requestIdSchema=z.string().regex(/^[a-f0-9]{48}$/);
const authenticationSchema=z.object({
  requestId:requestIdSchema,
  credential:credentialSchema.extend({
    response:z.object({
      clientDataJSON:binaryField(16384),
      authenticatorData:binaryField(16384),
      signature:binaryField(8192),
      userHandle:binaryField(128),
    }),
  }),
});
const registrationSchema=z.object({
  requestId:requestIdSchema,
  name:nameSchema,
  credential:credentialSchema.extend({
    response:z.object({
      clientDataJSON:binaryField(16384),
      attestationObject:binaryField(131072),
      transports:z.array(z.enum(['usb','nfc','ble','internal','hybrid','smart-card','cable'])).max(8).optional(),
    }),
  }),
});
const invalid=(res:Response)=>res.status(401).json({error:'Passkey verification failed. Try again or use your password.'});
function audit(event:'registered'|'login'|'revoked'|'renamed'|'failed',role?:string) {
  console.info('[PASSKEY_SECURITY]',event,role==='admin'?'admin':role==='user'?'user':'unknown');
}
function secureRequest(req:Request,cfg:ReturnType<typeof passkeyConfig>) {
  return cfg.enabled && (req.secure || cfg.origin.startsWith('http://localhost:') || cfg.origin==='http://localhost')
    && req.get('origin')===cfg.origin;
}
async function currentOwner(req:Request):Promise<PasskeyOwner|null> {
  const identity=await authService.currentIdentity(req.session);
  if(!identity)return null;
  const owner=ownerById(identity.id);
  return owner && owner.role===identity.role && owner.session_version===identity.session_version ? owner:null;
}
async function confirmPassword(owner:PasskeyOwner,password:unknown) {
  const p=passwordSchema.safeParse(password);
  if(!p.success)return false;
  if(owner.role==='admin')return Boolean(adminIdentity.authenticate(owner.username,p.data));
  const row=await userRepository.findById(owner.id);
  return Boolean(row?.status==='active' && row.role==='user' && row.session_version===owner.session_version &&
    await bcrypt.compare(p.data,row.password_hash));
}
function clientDataIsSameOrigin(credential:z.infer<typeof credentialSchema>,origin:string) {
  try {
    if(credential.id!==credential.rawId)return false;
    const data=JSON.parse(Buffer.from(credential.response.clientDataJSON,'base64url').toString('utf8')) as
      {origin?:string;crossOrigin?:boolean;topOrigin?:string};
    return data.origin===origin && data.crossOrigin!==true && (!data.topOrigin || data.topOrigin===origin);
  } catch {return false;}
}
function handle(fn:(req:Request,res:Response)=>Promise<unknown>|unknown) {
  return async(req:Request,res:Response,next:NextFunction)=>{
    try {await fn(req,res);} catch {
      audit('failed');
      if(!res.headersSent)res.status(400).json({error:'Unable to complete Passkey operation. Try again.'});
      else next();
    }
  };
}
router.use((_req,res,next)=>{
  res.set('Cache-Control','no-store, private');
  res.set('Vary','Cookie, Origin');
  next();
});
router.get('/config',(_req,res)=>res.json(passkeyConfig()));
router.use((req,res,next)=>{
  const cfg=passkeyConfig();
  if(!cfg.enabled)return res.status(503).json({error:'Passkeys are unavailable.'});
  if(req.method!=='GET'&&!secureRequest(req,cfg))return res.status(403).json({error:'A trusted same-origin connection is required.'});
  return next();
});
router.post('/login/options',optionsLimit,handle(async(req,res)=>{
  if(await authService.currentIdentity(req.session))return res.status(409).json({error:'Sign out before signing in again.'});
  if(!(await turnstile.validateToken(req.body?.['cf-turnstile-response'],'login')))
    return res.status(403).json({error:'Cloudflare Turnstile verification failed. Please retry.'});
  const cfg=passkeyConfig();
  if(!secureRequest(req,cfg))return res.status(403).json({error:'Passkeys are unavailable.'});
  const options=await generateAuthenticationOptions({rpID:cfg.rpId,allowCredentials:[],userVerification:'required',timeout:60000});
  const requestId=createChallenge(req.sessionID,'login',options.challenge,cfg);
  return res.json({requestId,options});
}));
router.post('/login/verify',verifyLimit,handle(async(req,res)=>{
  const input=authenticationSchema.safeParse(req.body);
  if(!input.success)return invalid(res);
  if(await authService.currentIdentity(req.session))return invalid(res);
  const cfg=passkeyConfig();
  const challenge=consumeChallenge(req.sessionID,'login',input.data.requestId);
  if(!challenge||challenge.origin!==cfg.origin||challenge.rp_id!==cfg.rpId||
      !clientDataIsSameOrigin(input.data.credential,cfg.origin))return invalid(res);
  const assertion=input.data.credential as AuthenticationResponseJSON;
  const row=findPasskey(assertion.id);
  if(!row||row.rp_id!==cfg.rpId||assertion.response.userHandle!==row.user_handle)return invalid(res);
  const owner=ownerById(row.owner_id);
  if(!owner||owner.binding!==row.owner_binding)return invalid(res);
  let verification;
  try {
    verification=await verifyAuthenticationResponse({response:assertion,expectedChallenge:challenge.challenge,
      expectedOrigin:cfg.origin,expectedRPID:cfg.rpId,requireUserVerification:true,
      credential:{id:row.credential_id,publicKey:new Uint8Array(row.public_key),counter:row.counter}});
  }catch {audit('failed');return invalid(res);}
  if(!verification.verified)return invalid(res);
  const verifiedOwner=completePasskeyLogin(row,verification.authenticationInfo.newCounter);
  if(!verifiedOwner)return invalid(res);
  const target=authRoutes.destinationFor(verifiedOwner,req.body?.returnTo||req.session.returnTo||'/');
  await establishLoginSession(req,verifiedOwner,row.id);
  audit('login',verifiedOwner.role);
  return res.json({redirectTo:target});
}));
router.get('/',handle(async(req,res)=>{
  const owner=await currentOwner(req);
  if(!owner)return res.status(401).json({error:'Sign in required.'});
  const cfg=passkeyConfig();
  return res.json({data:listPasskeys(owner.id).map(row=>({
    id:row.id,name:row.name,created_at:row.created_at,last_used_at:row.last_used_at,
    active:row.owner_binding===owner.binding&&row.rp_id===cfg.rpId,
  }))});
}));
router.post('/register/options',managementLimit,handle(async(req,res)=>{
  const owner=await currentOwner(req);
  if(!owner)return res.status(401).json({error:'Sign in required.'});
  if(!(await confirmPassword(owner,req.body?.password)))return res.status(403).json({error:'Current password is incorrect.'});
  const cfg=passkeyConfig();
  if(!secureRequest(req,cfg)||ownerById(owner.id)?.binding!==owner.binding)return invalid(res);
  const keys=listPasskeys(owner.id);
  if(keys.length>=20)return res.status(400).json({error:'Passkey limit reached. Remove an old Passkey first.'});
  const options=await generateRegistrationOptions({
    rpName:'MCP Worker',rpID:cfg.rpId,userID:new Uint8Array(Buffer.from(userHandle(owner.id),'base64url')),
    userName:owner.username,userDisplayName:owner.username,timeout:60000,attestationType:'none',
    excludeCredentials:keys.filter(k=>k.rp_id===cfg.rpId).map(k=>({id:k.credential_id})),
    authenticatorSelection:{residentKey:'required',requireResidentKey:true,userVerification:'required'},
  });
  const requestId=createChallenge(req.sessionID,'register',options.challenge,cfg,owner);
  return res.json({requestId,options});
}));
router.post('/register/verify',verifyLimit,handle(async(req,res)=>{
  const owner=await currentOwner(req);
  if(!owner)return res.status(401).json({error:'Sign in required.'});
  const input=registrationSchema.safeParse(req.body);
  if(!input.success)return res.status(400).json({error:'Invalid registration response.'});
  const cfg=passkeyConfig();
  const challenge=consumeChallenge(req.sessionID,'register',input.data.requestId);
  if(!challenge||challenge.owner_id!==owner.id||challenge.owner_binding!==owner.binding||
     challenge.user_handle!==userHandle(owner.id)||challenge.origin!==cfg.origin||challenge.rp_id!==cfg.rpId||
     !clientDataIsSameOrigin(input.data.credential,cfg.origin))return invalid(res);
  const response=input.data.credential as RegistrationResponseJSON;
  const result=await verifyRegistrationResponse({response,expectedChallenge:challenge.challenge,expectedOrigin:cfg.origin,
    expectedRPID:cfg.rpId,requireUserVerification:true});
  if(!result.verified||!result.registrationInfo)return invalid(res);
  if((await currentOwner(req))?.binding!==owner.binding||!secureRequest(req,passkeyConfig()))return invalid(res);
  const credential=result.registrationInfo.credential;
  const transports=(response.response.transports||[]).filter((t:AuthenticatorTransportFuture)=>
    ['usb','nfc','ble','internal','hybrid','smart-card','cable'].includes(t));
  const id=storePasskey(owner,{name:input.data.name,user_handle:challenge.user_handle,rp_id:cfg.rpId,
    credential_id:credential.id,public_key:Buffer.from(credential.publicKey),counter:credential.counter,
    transports:JSON.stringify(transports)});
  audit('registered',owner.role);
  return res.status(201).json({id});
}));
router.patch('/:id',managementLimit,handle(async(req,res)=>{
  const owner=await currentOwner(req);
  if(!owner)return res.status(401).json({error:'Sign in required.'});
  const name=nameSchema.safeParse(req.body?.name);
  if(!name.success)return res.status(400).json({error:'Invalid Passkey name.'});
  const result=getDb().prepare('UPDATE passkeys SET name=? WHERE id=? AND owner_id=?')
    .run(name.data,String(req.params.id),owner.id);
  if(!result.changes)return res.status(404).json({error:'Passkey not found.'});
  audit('renamed',owner.role);return res.json({ok:true});
}));
router.delete('/:id',managementLimit,handle(async(req,res)=>{
  const owner=await currentOwner(req);
  if(!owner)return res.status(401).json({error:'Sign in required.'});
  if(!(await confirmPassword(owner,req.body?.password)))return res.status(403).json({error:'Current password is incorrect.'});
  if(!removePasskey(owner,String(req.params.id)))return res.status(404).json({error:'Passkey not found.'});
  audit('revoked',owner.role);return res.json({ok:true});
}));
export default router;
