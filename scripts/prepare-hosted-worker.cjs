#!/usr/bin/env node
'use strict';
// Private staging only. Does not sign, install, enable routes, upload or deploy.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const inventory = Object.freeze([
  'worker_mcp-darwin-amd64', 'worker_mcp-darwin-arm64',
  'worker_mcp-linux-386', 'worker_mcp-linux-amd64',
  'worker_mcp-linux-arm64', 'worker_mcp-linux-armv7',
  'worker_mcp-windows-amd64.exe', 'worker_mcp-windows-arm64.exe', 'WORKER_RELEASE',
]);
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const hex64 = /^[0-9a-f]{64}$/;
function requireSafe(condition, message) {
  if (!condition) throw new Error(message);
}
function readRegular(file, limit) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const st = fs.fstatSync(fd);
    requireSafe(st.isFile() && st.size > 0 && st.size <= limit, 'Invalid file size or type: ' + path.basename(file));
    const buf = Buffer.alloc(st.size);
    let pos = 0;
    while (pos < buf.length) {
      const n = fs.readSync(fd, buf, pos, buf.length-pos, pos);
      requireSafe(n > 0, 'Truncated file');
      pos += n;
    }
    requireSafe(fs.fstatSync(fd).size === st.size, 'File changed during read');
    return buf;
  } finally { fs.closeSync(fd); }
}
function validateApproval(a) {
  requireSafe(a && typeof a === 'object', 'Missing review tuple');
  requireSafe(typeof a.version === 'string' && /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(a.version), 'Invalid version');
  requireSafe(typeof a.commit === 'string' && /^[0-9a-f]{40}$/.test(a.commit), 'Full commit required');
  for (const k of ['publicKeySha256','manifestSha256','signatureSha256'])
    requireSafe(typeof a[k] === 'string' && hex64.test(a[k]), 'Missing or invalid reviewed '+k);
  requireSafe(a.origin === 'https://mcp.locallhost.shop', 'Only the reviewed MCP HTTPS origin is accepted');
  if (a.previousPublicKeySha256 !== undefined) {
    requireSafe(typeof a.previousPublicKeySha256 === 'string' && hex64.test(a.previousPublicKeySha256) && a.previousPublicKeySha256 !== a.publicKeySha256, 'Invalid previous trust root');
  }
}
function verifyBundle(input, publicKey, approval, consume = () => {}) {
  validateApproval(approval);
  requireSafe(fs.lstatSync(input).isDirectory() && fs.realpathSync(input) === path.resolve(input), 'Unsafe bundle directory');
  const pem = readRegular(publicKey, 16384);
  requireSafe(/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?$/.test(pem.toString('ascii')), 'SPKI public PEM required; private keys are not accepted');
  const key = crypto.createPublicKey(pem);
  requireSafe(key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength >= 2048, 'Invalid RSA public key');
  requireSafe(sha(key.export({type:'spki',format:'der'})) === approval.publicKeySha256, 'Public key fingerprint mismatch');
  const read = (name, limit) => readRegular(path.join(input,name),limit);
  const sums=read('SHA256SUMS',4096), sig=read('SHA256SUMS.sig',8192);
  requireSafe(sha(sums)===approval.manifestSha256 && sha(sig)===approval.signatureSha256, 'Reviewed manifest or signature digest mismatch');
  requireSafe(crypto.verify('sha256',sums,key,sig), 'Invalid RSA signature');
  const lines=sums.toString('ascii').split('\n');
  requireSafe(lines.length===inventory.length+1 && lines.pop()==='', 'Noncanonical manifest');
  const canonical=Buffer.from(lines.join('\n')+'\n','ascii');
  requireSafe(canonical.equals(sums), 'Manifest must be ASCII');
  for(let i=0;i<inventory.length;i++){
    const name=inventory[i], line=lines[i];
    requireSafe(line.length===66+name.length && hex64.test(line.slice(0,64)) && line.slice(64)==='  '+name,'Invalid manifest inventory');
    const bytes=read(name,name==='WORKER_RELEASE'?512:150*1024*1024);
    requireSafe(sha(bytes)===line.slice(0,64),'Artifact checksum mismatch: '+name);
    if(name==='WORKER_RELEASE') requireSafe(bytes.equals(Buffer.from('version='+approval.version+'\ncommit='+approval.commit+'\n')),'Release metadata mismatch');
    // Consumer receives only verified bytes; it must use a private, new directory.
    consume(name,bytes);
  }
  consume('SHA256SUMS',sums); consume('SHA256SUMS.sig',sig);
  return Object.freeze({version:approval.version,commit:approval.commit,publicKeyBase64:pem.toString('base64'),publicKeySha256:approval.publicKeySha256,previousPublicKeySha256:approval.previousPublicKeySha256});
}
function stage(input, publicKey, approval, output, renderers) {
  validateApproval(approval);
  requireSafe(path.isAbsolute(output) && !fs.existsSync(output), 'New absolute private output directory required');
  // No writes inside the source bundle or repository. Output is private review data, not a serving directory.
  const parent=fs.realpathSync(path.dirname(output));
  requireSafe(parent===path.dirname(output) && !output.startsWith(path.resolve(input)+path.sep),'Unsafe output directory');
  const parentStat=fs.statSync(parent);
  requireSafe(parentStat.uid===process.getuid() && (parentStat.mode&0o077)===0,'Private owner-controlled output parent required');
  const repo=path.resolve(__dirname,'..');
  requireSafe(output!==repo && !output.startsWith(repo+path.sep),'Output must be outside repository');
  const staging=fs.mkdtempSync(path.join(parent,'.hosted-worker-review-'));
  fs.chmodSync(staging,0o700);
  try {
    const dist=path.join(staging,'dist'); fs.mkdirSync(dist,{mode:0o700});
    const pins=verifyBundle(input,publicKey,approval,(name,bytes)=>fs.writeFileSync(path.join(dist,name),bytes,{mode:0o600,flag:'wx'}));
    const scripts=[
      ['install-linux.sh',renderers.installerScript],
      ['install-macos.sh',renderers.macInstallerScript],
      ['install-windows.ps1',renderers.windowsInstallerPayloadScript],
    ];
    const hashes={};
    for(const [name,render] of scripts){
      const bytes=Buffer.from(render(approval.origin,pins));
      fs.writeFileSync(path.join(staging,name),bytes,{mode:0o600,flag:'wx'});
      hashes[name]=sha(bytes);
    }
    fs.writeFileSync(path.join(staging,'REVIEW.json'),JSON.stringify({status:'PRIVATE_STAGING_ONLY',approval,installerSha256:hashes},null,2)+'\n',{mode:0o600,flag:'wx'});
    requireSafe(!fs.existsSync(output),'Output already exists');
    fs.renameSync(staging,output);
  } catch(e) {
    fs.rmSync(staging,{recursive:true,force:true});
    throw e;
  }
}
if(require.main===module){
  try {
    requireSafe(process.argv.length===6,'Usage: node scripts/prepare-hosted-worker.cjs ABS_BUNDLE ABS_PUBLIC_PEM ABS_REVIEW_JSON ABS_NEW_OUTPUT');
    const [input,key,review,output]=process.argv.slice(2);
    requireSafe([input,key,review,output].every(p=>path.isAbsolute(p)),'Absolute paths required');
    const a=JSON.parse(readRegular(review,16384).toString('utf8'));
    stage(input,key,a,output,require('../dist/src/routes/workerRoutes.js'));
    console.log('PRIVATE_HOSTED_BUNDLE_VERIFIED: '+output+'; no publication, signing or gate change');
  } catch(e) {
    console.error('HOSTED_BUNDLE_REFUSED: '+e.message); process.exitCode=1;
  }
}
module.exports={inventory,verifyBundle,stage};
