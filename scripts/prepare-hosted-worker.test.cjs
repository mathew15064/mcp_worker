'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {inventory,verifyBundle,stage}=require('./prepare-hosted-worker.cjs');
const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
function fixture(t){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hosted-worker-fixture-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const input=path.join(dir,'input');fs.mkdirSync(input);
  const keys=crypto.generateKeyPairSync('rsa',{modulusLength:2048});
  const publicKey=path.join(dir,'public.pem');
  fs.writeFileSync(publicKey,keys.publicKey.export({type:'spki',format:'pem'}));
  const a={origin:'https://mcp.locallhost.shop',version:'2.1.0',commit:'a'.repeat(40),
    publicKeySha256:hash(keys.publicKey.export({type:'spki',format:'der'}))};
  const lines=inventory.map(n=>{
    const bytes=Buffer.from(n==='WORKER_RELEASE'?'version='+a.version+'\ncommit='+a.commit+'\n':'test-only fixture '+n);
    fs.writeFileSync(path.join(input,n),bytes);return hash(bytes)+'  '+n+'\n';
  });
  const sums=Buffer.from(lines.join('')),sig=crypto.sign('sha256',sums,keys.privateKey);
  fs.writeFileSync(path.join(input,'SHA256SUMS'),sums);
  fs.writeFileSync(path.join(input,'SHA256SUMS.sig'),sig);
  Object.assign(a,{manifestSha256:hash(sums),signatureSha256:hash(sig)});
  return {dir,input,publicKey,a,keys};
}
test('verify complete signed bundle and private hostname staging',t=>{
  const f=fixture(t);const pins=verifyBundle(f.input,f.publicKey,f.a);
  assert.equal(pins.publicKeySha256,f.a.publicKeySha256);
  const routes=require('../dist/src/routes/workerRoutes.js');
  const out=path.join(f.dir,'review');
  stage(f.input,f.publicKey,f.a,out,routes);
  assert.equal(fs.statSync(out).mode&0o777,0o700);
  assert.equal(fs.readdirSync(path.join(out,'dist')).length,11);
  for(const n of ['install-linux.sh','install-macos.sh','install-windows.ps1']){
    const s=fs.readFileSync(path.join(out,n),'utf8');
    assert.match(s,/https:\/\/mcp\.locallhost\.shop/);
    assert.ok(s.includes(f.a.publicKeySha256));
  }
  assert.equal(JSON.parse(fs.readFileSync(path.join(out,'REVIEW.json'))).status,'PRIVATE_STAGING_ONLY');
  assert.throws(()=>stage(f.input,f.publicKey,f.a,out,routes));
});
for(const kind of ['binary','metadata','signature','manifest','key','origin','symlink','missing','wrong-commit']){
  test('refuse '+kind,t=>{
    const f=fixture(t);
    if(kind==='key')f.a.publicKeySha256='f'.repeat(64);
    else if(kind==='origin')f.a.origin='https://other.example';
    else if(kind==='wrong-commit')f.a.commit='b'.repeat(40);
    else if(kind==='symlink'){const p=path.join(f.input,inventory[0]);fs.unlinkSync(p);fs.symlinkSync(f.publicKey,p);}
    else if(kind==='missing')fs.unlinkSync(path.join(f.input,inventory[0]));
    else {
      const n={binary:inventory[0],metadata:'WORKER_RELEASE',signature:'SHA256SUMS.sig',manifest:'SHA256SUMS'}[kind];
      fs.appendFileSync(path.join(f.input,n),'tampered');
      if(kind==='signature')f.a.signatureSha256=hash(fs.readFileSync(path.join(f.input,n)));
    }
    assert.throws(()=>verifyBundle(f.input,f.publicKey,f.a));
    const out=path.join(f.dir,'review');
    assert.throws(()=>stage(f.input,f.publicKey,f.a,out,{}));
    assert.ok(!fs.existsSync(out));
  });
}

test('reject noncanonical inventory even with valid signature and matching review hashes',t=>{
  const f=fixture(t);
  const manifest=path.join(f.input,'SHA256SUMS'), signature=path.join(f.input,'SHA256SUMS.sig');
  const lines=fs.readFileSync(manifest,'utf8').trimEnd().split('\n');
  const sums=Buffer.from([lines[1],lines[0],...lines.slice(2)].join('\n')+'\n');
  const sig=crypto.sign('sha256',sums,f.keys.privateKey);
  fs.writeFileSync(manifest,sums);fs.writeFileSync(signature,sig);
  f.a.manifestSha256=hash(sums);f.a.signatureSha256=hash(sig);
  assert.throws(()=>verifyBundle(f.input,f.publicKey,f.a),/inventory/);
});
