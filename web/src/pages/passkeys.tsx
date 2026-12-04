import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Fingerprint, Plus, Trash2, Pencil, KeyRound } from 'lucide-react';
import { startRegistration, type PublicKeyCredentialCreationOptionsJSON } from '@simplewebauthn/browser';
import { useApp } from '@/app-context';
import { PageHeading, Section, FormInput } from '@/components/common';
import { Button } from '@/components/ui/button';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription, DialogFooter } from '@/components/ui/dialog';
import { getPasskeyConfig, passkeyRequest, passkeyError } from '@/lib/passkeys';

type Entry={id:string;name:string;created_at:string;last_used_at:string|null;active:boolean};
type Pending={kind:'add'}|{kind:'rename'|'remove';entry:Entry};

export function PasskeysPage() {
  const {state}=useApp();
  const csrf=state?.csrfToken||'';
  const [supported,setSupported]=useState<boolean|null>(null);
  const [entries,setEntries]=useState<Entry[]>([]);
  const [busy,setBusy]=useState(false);
  const [loading,setLoading]=useState(true);
  const [error,setError]=useState('');
  const [notice,setNotice]=useState('');
  const [pending,setPending]=useState<Pending|null>(null);
  const load=useCallback(async()=>{
    setLoading(true);
    try{
      const available=Boolean(await getPasskeyConfig());
      setSupported(available);
      if(available)setEntries((await passkeyRequest<{data:Entry[]}>('/',csrf)).data);
    }catch(reason){setError(passkeyError(reason));}
    finally{setLoading(false);}
  },[csrf]);
  useEffect(()=>{void load();},[load]);
  async function submit(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if(!pending||busy||!supported)return;
    const values=new FormData(event.currentTarget);
    const name=String(values.get('name')||'').trim();
    const password=String(values.get('password')||'');
    setBusy(true);setError('');setNotice('');
    try{
      if(pending.kind==='add'){
        const result=await passkeyRequest<{requestId:string;options:PublicKeyCredentialCreationOptionsJSON}>('/register/options',csrf,'POST',{password});
        const credential=await startRegistration({optionsJSON:result.options});
        await passkeyRequest('/register/verify',csrf,'POST',{requestId:result.requestId,name,credential});
        setNotice('Passkey added. You can now sign in without entering your password.');
      }else if(pending.kind==='rename'){
        await passkeyRequest('/'+encodeURIComponent(pending.entry.id),csrf,'PATCH',{name});
        setNotice('Passkey renamed.');
      }else{
        await passkeyRequest('/'+encodeURIComponent(pending.entry.id),csrf,'DELETE',{password});
        setNotice('Passkey revoked. Sessions using it are no longer valid.');
      }
      setPending(null);
      await load();
    }catch(reason){setError(passkeyError(reason));}
    finally{setBusy(false);}
  }
  return <div className="space-y-4">
    <PageHeading title="Passkeys & Security" description="Sign in using your device's biometric verification, PIN or a security key." />
    {error&&!pending&&<Alert variant="destructive"><AlertTitle>Passkeys</AlertTitle><AlertDescription>{error}</AlertDescription></Alert>}
    {notice&&<Alert><AlertDescription>{notice}</AlertDescription></Alert>}
    <Section title="Your Passkeys" description="Private keys and biometric data stay with your authenticator. Passkeys may be synced between devices."
      action={<Button disabled={!supported||loading||busy} onClick={()=>{setError('');setPending({kind:'add'});}}><Plus className="size-4"/>Add Passkey</Button>}>
      {loading?<p role="status">Loading Passkeys…</p>:!supported?<p role="status" className="text-sm text-muted-foreground">Passkeys are unavailable on this device or origin. Password sign-in remains available.</p>:
        entries.length===0?<p className="text-sm text-muted-foreground">No Passkeys registered. Add one using your current password.</p>:
        <div className="grid gap-3">{entries.map(entry=><div key={entry.id} className="min-w-0 rounded-xl border p-3">
          <div className="flex items-start gap-3"><KeyRound className="size-5 shrink-0"/>
          <div className="min-w-0 flex-1"><p className="break-words font-medium">{entry.name}</p>
          <p className="text-xs text-muted-foreground">{entry.active?'Active':'Revoked by account or origin change'}</p>
          <p className="text-xs text-muted-foreground">Last used: {entry.last_used_at?new Date(entry.last_used_at).toLocaleString():'Never'}</p>
          <p className="text-xs text-muted-foreground">Created: {new Date(entry.created_at).toLocaleDateString()}</p></div></div>
          <div className="mt-3 grid grid-cols-2 gap-2 sm:flex sm:justify-end">
            <Button variant="outline" onClick={()=>{setError('');setPending({kind:'rename',entry});}}><Pencil className="size-4"/>Rename</Button>
            <Button variant="outline" className="text-destructive" onClick={()=>{setError('');setPending({kind:'remove',entry});}}><Trash2 className="size-4"/>Remove</Button>
          </div>
        </div>)}</div>}
    </Section>
    <Section title="Account recovery"><p className="text-sm text-muted-foreground">Keep your password and a second recovery method. Password changes, account status changes and Admin credential rotation invalidate existing Passkeys. Register new ones after recovery. Removing a Passkey also revokes sessions authenticated with it.</p></Section>
    <Dialog open={Boolean(pending)} onOpenChange={open=>{if(!open&&!busy){setPending(null);setError('');}}}>
      {pending&&<DialogContent>
        <DialogHeader><DialogTitle>{pending.kind==='add'?'Add Passkey':pending.kind==='rename'?'Rename Passkey':'Remove Passkey?'}</DialogTitle>
        <DialogDescription>{pending.kind==='remove'?'This credential will no longer be accepted. Sessions using it will be revoked.':'Use a descriptive name for your Passkey.'}</DialogDescription></DialogHeader>
        <form className="space-y-4" onSubmit={event=>void submit(event)}>
          {error&&<Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}
          {pending.kind!=='remove'&&<FormInput label="Passkey name" name="name" maxLength={100} required defaultValue={pending.kind==='rename'?pending.entry.name:''}/>}
          {pending.kind!=='rename'&&<FormInput label="Current password" name="password" type="password" autoComplete="current-password" required maxLength={256}/>}
          <DialogFooter><Button type="button" variant="outline" disabled={busy} onClick={()=>{setPending(null);setError('');}}>Cancel</Button>
          <Button disabled={busy} type="submit" variant={pending.kind==='remove'?'destructive':'default'}><Fingerprint className="size-4"/>{busy?'Verifying…':pending.kind==='add'?'Create Passkey':pending.kind==='rename'?'Save name':'Revoke Passkey'}</Button></DialogFooter>
        </form>
      </DialogContent>}
    </Dialog>
  </div>;
}
