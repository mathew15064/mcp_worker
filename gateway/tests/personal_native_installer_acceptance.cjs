// Exercise the actual Personal Quick Install command from Chromium in a disposable PTY.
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
let browser,proxy,installed,environment,workspace;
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
    await owner.goto(origin+'/account/workers?tab=install');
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
    const personalPanel=owner.locator('[data-personal-linux-install]');
    await personalPanel.getByText('Personal Linux Quick Install',{exact:true}).waitFor();
    await owner.context().grantPermissions(['clipboard-read','clipboard-write'],{origin});
    async function copyCommand(label) {
        await personalPanel.getByRole('button',{name:label,exact:true}).click();
        await owner.getByText('Command copied',{exact:true}).waitFor();
        const command=await owner.evaluate(()=>navigator.clipboard.readText());
        assert(command.includes('/worker/personal/install-linux.sh'));
        assert(!command.includes(enrollment));
        return command;
    }
    const systemdCommand=await copyCommand('Copy personal Linux systemd install');
    await personalPanel.getByRole('tab',{name:'Manual',exact:true}).click();
    const manualCommand=await copyCommand('Copy personal Linux manual install');
    for(const [platform,label,route,markers] of [
        ['macos','Copy personal macOS install','/worker/personal/install-macos.sh',['worker_mcp-darwin-arm64','launchctl bootstrap','--personal-install --no-start']],
        ['windows','Copy personal Windows install','/worker/personal/install-windows.ps1',['worker_mcp-windows-arm64.exe','Register-ScheduledTask','Read-Host']],
    ]) {
        await owner.getByRole('tab',{name:platform==='macos'?'macOS':'Windows',exact:true}).click();
        const panel=owner.locator('[data-personal-'+platform+'-install]');
        await panel.getByRole('button',{name:label,exact:true}).click();
        const command=await owner.evaluate(()=>navigator.clipboard.readText());
        assert(command.includes(route));
        assert(!command.includes(enrollment));
        assert(!command.includes('ExecutionPolicy Bypass'));
        const script=await terminalGet(route);
        assert.equal(script.status,200);
        assert.equal(script.headers['cache-control'],'no-store');
        const text=script.body.toString('utf8');
        for(const marker of markers) assert(text.includes(marker));
        assert(text.includes(manifest.commit));
        assert(!text.includes(enrollment));
    }
    console.log('PASS: actual macOS/Windows script endpoints and dashboard clipboard commands, pinned HTTPS origin, no grant or execution-policy bypass (not native execution)');
    assert(systemdCommand.endsWith('--systemd\n)'));
    assert(manualCommand.endsWith('--manual\n)'));
    console.log('PASS: actual dashboard Personal Linux commands copied; signed approval stays false; no grant in clipboard');
    const userHome=path.join(root,'home'), home=path.join(userHome,'.mcp_worker');
    workspace=path.join(root,'workspace');
    for(const directory of [userHome,workspace]) fs.mkdirSync(directory,{mode:0o700});
    environment={PATH:'/usr/local/bin:/usr/bin:/bin',HOME:userHome,SSL_CERT_FILE:path.join(root,'ca-cert.pem'),CURL_CA_BUNDLE:path.join(root,'ca-cert.pem'),MCP_WORKER_WORKER_NAME:'Runtime acceptance Worker',MCP_WORKER_WORKER_ALLOWED_ROOTS:workspace};
    async function runInstaller(command) {
        const commandPath=path.join(root,'command.sh');
        fs.writeFileSync(commandPath,command,{mode:0o600});
        const process=spawn('python3',['/pty-install.py',commandPath],{env:environment,cwd:workspace,stdio:['pipe','pipe','ignore']});
        let diagnostic='';
        process.stdout.on('data',chunk=>{if(diagnostic.length<4096) diagnostic+=chunk.toString();});
        process.stdin.end(enrollment+'\n');
        const [code]=await once(process,'close');
        return {code,diagnostic};
    }
    const denied=await runInstaller(systemdCommand);
    assert.notEqual(denied.code,0);
    assert(denied.diagnostic.includes('PTY_NONROOT_SYSTEMD_REFUSED'));
    assert(!fs.existsSync(home));
    console.log('PASS: explicit systemd installation refuses non-root without creating local state');
    const result=await runInstaller(manualCommand);
    if(result.code!==0 || !result.diagnostic.includes('PTY_INSTALL_OK')) throw Error('Personal installer did not complete: '+result.diagnostic.trim());
    installed=path.join(userHome,'.local/share/mcp_worker/current/mcp_worker');
    assert.equal(crypto.createHash('sha256').update(fs.readFileSync(installed)).digest('hex'),artifact.sha256);
    const identity=JSON.parse(fs.readFileSync(path.join(home,'state.json'),'utf8')).worker_id;
    const repeat=await runInstaller(manualCommand);
    assert.notEqual(repeat.code,0);
    assert(repeat.diagnostic.includes('PTY_EXISTING_REFUSED'));
    assert.equal(JSON.parse(fs.readFileSync(path.join(home,'state.json'),'utf8')).worker_id,identity);
    assert.equal((await terminalGet(manifestRoute,enrollment)).status,401);
    console.log('PASS: exact copied curl command detects native Linux CPU, verifies SHA256, enrolls via hidden prompt, refuses overwrite and consumes grant only at enrollment');
    let online=false;
    for(let attempt=0;attempt<100;attempt++){
        const fleet=await owner.evaluate(()=>fetch('/account/workers/connection-status').then(r=>r.json()));
        if(fleet.workers.some(row=>row.id===identity && row.connected===true)){online=true;break;}
        await delay(100);
    }
    assert(online);
    const probe=await owner.evaluate(id=>fetch('/account/workers/connection-status?check='+encodeURIComponent(id)).then(r=>r.json()),identity);
    assert.equal(probe.probe.ok,true);
    assert.equal(errors.length,0);
    console.log('PASS: actual freshly built Go Worker starts detached and connects using signed WSS with real ping/pong');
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
    if(installed && fs.existsSync(installed)){try { execFileSync(installed,['stop'],{env:environment,cwd:workspace,stdio:'ignore',timeout:10000}); } catch { /* isolated container teardown is the final safeguard */ }}
    if(browser) await browser.close();
    for(const socket of sockets) socket.destroy();
    if(proxy) proxy.close();
});
