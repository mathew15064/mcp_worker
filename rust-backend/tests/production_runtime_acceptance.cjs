// Targeted production runtime test; only in the isolated image's network namespace.
// TLS termination is exercised without disabling certificate validation.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');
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
    const home=path.join(root,'go-home'), userHome=path.join(root,'home'), workspace=path.join(root,'workspace');
    for(const directory of [home,userHome,workspace]) fs.mkdirSync(directory,{mode:0o700});
    const environment={PATH:'/usr/local/bin:/usr/bin:/bin',HOME:userHome,MCP_WORKER_WORKER_HOME:home,SSL_CERT_FILE:path.join(root,'ca-cert.pem')};
    // The proxy runs on this Node event loop: do not synchronously wait for a network client.
    const loginProcess = spawn('/go-worker',['login','--server',origin,'--name','Runtime acceptance Worker','--roots',workspace,'--no-start'],{env:{...environment,MCP_WORKER_WORKER_ENROLLMENT_TOKEN:enrollment},cwd:workspace,stdio:['ignore','ignore','pipe']});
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
    worker=spawn('/go-worker',['run'],{env:environment,cwd:workspace,stdio:'ignore'});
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
