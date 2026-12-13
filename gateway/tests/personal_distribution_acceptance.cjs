// Targeted personal distribution test; only in the isolated image network namespace.
// TLS termination is exercised without disabling certificate validation.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
const https = require('node:https');
const crypto = require('node:crypto');
const net = require('node:net');
const {execFileSync,spawn} = require('node:child_process');
const {once} = require('node:events');
const {setTimeout:delay} = require('node:timers/promises');
const {chromium} = require('/baseline/node_modules/playwright');

const origin = 'https://127.0.0.1:38443';
const root = fs.mkdtempSync('/tmp/prod-runtime-');
const username = 'synthetic-runtime-user';
const password = 'SyntheticRuntimeUser2026!';
let browser,proxy,worker;
const sockets = new Set();

function openssl(args) {
    execFileSync('openssl',args,{cwd:root,stdio:'ignore'});
}

async function main() {
    openssl(['req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca-key.pem','-out','ca-cert.pem','-days','1','-subj','/CN=Runtime test CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign']);
    openssl(['req','-new','-newkey','rsa:2048','-nodes','-keyout','tls-key.pem','-out','tls.csr','-subj','/CN=127.0.0.1']);
    fs.writeFileSync(path.join(root,'tls.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n');
    openssl(['x509','-req','-in','tls.csr','-CA','ca-cert.pem','-CAkey','ca-key.pem','-CAcreateserial','-out','tls-cert.pem','-days','1','-extfile','tls.ext']);
    const nss = path.join(process.env.HOME,'.pki/nssdb');
    fs.mkdirSync(nss,{recursive:true,mode:0o700});
    execFileSync('/tools/certutil',['-N','-d','sql:'+nss,'--empty-password'],{stdio:'ignore'});
    execFileSync('/tools/certutil',['-A','-d','sql:'+nss,'-n','Runtime test CA','-t','C,,','-i',path.join(root,'ca-cert.pem')],{stdio:'ignore'});
    proxy = tls.createServer({key:fs.readFileSync(path.join(root,'tls-key.pem')),cert:fs.readFileSync(path.join(root,'tls-cert.pem'))},incoming=>{
        const upstream = net.connect(80,'127.0.0.1');
        for(const socket of [incoming,upstream]) sockets.add(socket);
        incoming.on('close',()=>{sockets.delete(incoming);upstream.destroy();});
        upstream.on('close',()=>{sockets.delete(upstream);incoming.destroy();});
        incoming.on('error',()=>upstream.destroy());
        upstream.on('error',()=>incoming.destroy());
        incoming.pipe(upstream).pipe(incoming);
    });
    proxy.listen(38443,'127.0.0.1');
    await once(proxy,'listening');
    browser = await chromium.launch({headless:true,args:['--no-sandbox']});
    const admin = await browser.newPage();
    const errors=[];
    admin.on('pageerror',()=>errors.push('admin'));
    async function login(page,name,secret,route) {
        await page.goto(origin+'/login');
        assert.equal(await page.evaluate(()=>window.isSecureContext),true);
        await page.getByLabel('Username',{exact:true}).fill(name);
        await page.getByLabel('Password',{exact:true}).fill(secret);
        await page.getByRole('button',{name:'Sign in',exact:true}).click();
        await page.waitForURL(origin+route);
    }
    await login(admin,'fixture-admin','synthetic-conversion-admin','/admin');
    await admin.getByRole('heading',{name:'Overview',exact:true}).waitFor();
    await admin.goto(origin+'/admin/users');
    await admin.getByRole('button',{name:'Create user',exact:true}).click();
    const form = admin.getByRole('dialog',{name:'Create user'});
    await form.getByLabel('Username').fill(username);
    await form.getByLabel('Display name').fill('Runtime acceptance user');
    await form.getByLabel('Initial password').fill(password);
    await form.getByRole('button',{name:'Create active user'}).click();
    await admin.getByRole('row').filter({hasText:username}).getByText('active',{exact:true}).waitFor();
    const owner = await browser.newPage();
    owner.on('pageerror',()=>errors.push('owner'));
    await login(owner,username,password,'/account');
    await owner.goto(origin+'/account/workers');
    assert.equal(errors.length,0);
    console.log('PASS: actual Chromium admin/user login and user creation through verified HTTPS termination');
    // All enrollment and Worker identity data belongs solely to this disposable fixture.
    const enrollment = await owner.evaluate(async()=>{
        const state = await fetch('/api/ui/state?view=%2Faccount%2Fworkers').then(r=>r.json());
        const response = await fetch('/account/workers/enrollment',{method:'POST',headers:{Accept:'application/json','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({_csrf:state.csrfToken,ttl_seconds:'600'})});
        if(response.status!==201) throw Error('synthetic enrollment failed');
        return (await response.json()).enrollment.token;
    });
    const ca=fs.readFileSync(path.join(root,'ca-cert.pem'));
    async function terminalGet(route,grant) {
        return new Promise((resolve,reject)=>{
            const headers=grant?{Authorization:'Bearer '+grant}:{};
            const request=https.get(origin+route,{ca,headers,timeout:10000},response=>{
                const chunks=[];let size=0;
                response.on('data',chunk=>{size+=chunk.length;if(size>32*1024*1024){request.destroy(Error('artifact exceeds test limit'));return;}chunks.push(chunk);});
                response.on('end',()=>resolve({status:response.statusCode,body:Buffer.concat(chunks),headers:response.headers}));
                response.on('error',reject);
            });
            request.on('timeout',()=>request.destroy(Error('download deadline')));
            request.on('error',reject);
        });
    }
    const manifestRoute='/worker/personal/manifest';
    assert.equal((await terminalGet(manifestRoute)).status,401);
    assert.equal((await terminalGet('/worker/install.sh')).status,503);
    assert.equal((await terminalGet('/worker/dist/SHA256SUMS.sig')).status,503);
    const manifestResponse=await terminalGet(manifestRoute,enrollment);
    assert.equal(manifestResponse.status,200);
    assert.equal(manifestResponse.headers['cache-control'],'no-store, private');
    const manifest=JSON.parse(manifestResponse.body);
    assert.equal(manifest.distribution,'PERSONAL_HTTPS_SHA256');
    assert.equal(manifest.origin,origin);
    const artifact=manifest.artifacts.find(entry=>entry.file==='worker_mcp-linux-amd64');
    assert(artifact);
    const artifactRoute='/worker/personal/artifact/'+manifest.commit+'/'+artifact.sha256+'/'+artifact.file;
    assert.equal((await terminalGet(artifactRoute)).status,401);
    const download=await terminalGet(artifactRoute,enrollment);
    assert.equal(download.status,200);
    assert.equal(crypto.createHash('sha256').update(download.body).digest('hex'),artifact.sha256);
    assert.equal((await terminalGet(artifactRoute.replace(artifact.sha256,'0'.repeat(64)),enrollment)).status,404);
    const downloaded=path.join(root,'worker_mcp-linux-amd64');
    fs.writeFileSync(downloaded,download.body,{mode:0o700});
    const userHome=path.join(root,'home'), home=path.join(userHome,'.mcp_worker'), workspace=path.join(root,'workspace');
    for(const directory of [userHome,workspace]) fs.mkdirSync(directory,{mode:0o700});
    const environment={PATH:'/usr/local/bin:/usr/bin:/bin',HOME:userHome,SSL_CERT_FILE:path.join(root,'ca-cert.pem')};
    execFileSync(downloaded,['install','--sha256',artifact.sha256],{env:environment,cwd:workspace,stdio:'ignore',timeout:15000});
    const installed=path.join(userHome,'.local/share/mcp_worker/current/mcp_worker');
    assert.equal(crypto.createHash('sha256').update(fs.readFileSync(installed)).digest('hex'),artifact.sha256);
    let refused=false;
    try { execFileSync(downloaded,['install','--sha256',artifact.sha256],{env:environment,cwd:workspace,stdio:'ignore',timeout:15000}); }
    catch { refused=true; }
    assert(refused,'existing installation must not be replaced');
    console.log('PASS: terminal HTTPS manifest/binary authorization, independent checksum, legacy signed gate and actual Linux local install with replacement refused');
    // The proxy runs on this Node event loop: do not synchronously wait for a network client.
    const loginProcess = spawn(installed,['login','--server',origin,'--name','Runtime acceptance Worker','--roots',workspace,'--no-start'],{env:{...environment,MCP_WORKER_WORKER_ENROLLMENT_TOKEN:enrollment},cwd:workspace,stdio:['ignore','ignore','pipe']});
    let diagnostic='';
    loginProcess.stderr.on('data',chunk=>{if(diagnostic.length<4096)diagnostic+=chunk.toString();});
    const loginDeadline=setTimeout(()=>loginProcess.kill('SIGTERM'),15000);
    const [loginCode] = await once(loginProcess,'close');
    clearTimeout(loginDeadline);
    if(loginCode!==0){
        const code=diagnostic.match(/\[mcp_worker\] ([A-Z_]+):/)?.[1] || 'UNKNOWN';
        const detail=diagnostic.includes('x509:')?'certificate validation':diagnostic.includes('EOF')?'transport EOF':diagnostic.includes('connection refused')?'connection refused':'other';
        throw Error('Go fixture login failed: '+code+' ('+detail+')');
    }
    const identity=JSON.parse(fs.readFileSync(path.join(home,'state.json'),'utf8')).worker_id;
    assert.equal((await terminalGet(manifestRoute,enrollment)).status,401);
    console.log('PASS: actual Go enrollment consumes grant; terminal downloads did not consume it and cannot reuse it afterwards');
    worker=spawn(installed,['run'],{env:environment,cwd:workspace,stdio:'ignore'});
    let online=false;
    for(let attempt=0;attempt<100;attempt++){
        assert.equal(worker.exitCode,null);
        const fleet=await owner.evaluate(()=>fetch('/account/workers/connection-status').then(r=>r.json()));
        if(fleet.workers.some(row=>row.id===identity && row.connected===true)){online=true;break;}
        await delay(100);
    }
    assert(online);
    const probe=await owner.evaluate(id=>fetch('/account/workers/connection-status?check='+encodeURIComponent(id)).then(r=>r.json()),identity);
    assert.equal(probe.probe.ok,true);
    assert.equal(errors.length,0);
    console.log('PASS: unchanged Go Worker enrollment, signed WSS and real ping/pong through TLS termination');
    worker.kill('SIGTERM');
    await once(worker,'exit');
    worker=null;
    execFileSync(installed,['uninstall','--yes','--keep-config'],{env:environment,cwd:workspace,stdio:'ignore',timeout:15000});
    assert(!fs.existsSync(installed));
    assert.equal(JSON.parse(fs.readFileSync(path.join(home,'state.json'),'utf8')).worker_id,identity);
    execFileSync(downloaded,['install','--sha256',artifact.sha256],{env:environment,cwd:workspace,stdio:'ignore',timeout:15000});
    assert.equal(JSON.parse(fs.readFileSync(path.join(home,'state.json'),'utf8')).worker_id,identity);
    console.log('PASS: actual Linux retained-config uninstall/reinstall preserves enrolled identity (same binary, not version upgrade)');
    worker=spawn(installed,['run'],{env:environment,cwd:workspace,stdio:'ignore'});
    for(let attempt=0;attempt<100;attempt++){
        const fleet=await owner.evaluate(()=>fetch('/account/workers/connection-status').then(r=>r.json()));
        if(fleet.workers.some(row=>row.id===identity && row.connected===true)) break;
        if(attempt===99) throw Error('retained identity reconnect failed');
        await delay(100);
    }
    await browser.close();
    browser=null;
    console.log('READY_FOR_SHUTDOWN');
    // Host test harness stops only the disposable server while this Worker is connected.
    for(let attempt=0;attempt<400;attempt++){
        try { await fetch('http://127.0.0.1:80/healthz',{signal:AbortSignal.timeout(500)}); }
        catch { console.log('PASS: backend listener stopped with connected Worker'); return; }
        await delay(100);
    }
    throw Error('shutdown not observed');
}

main().catch(error=>{console.error(error.message);process.exitCode=1;}).finally(async()=>{
    if(worker && worker.exitCode===null){worker.kill('SIGTERM');await Promise.race([once(worker,'exit'),delay(3000)]);if(worker.exitCode===null)worker.kill('SIGKILL');}
    if(browser) await browser.close();
    for(const socket of sockets) socket.destroy();
    if(proxy) proxy.close();
});
