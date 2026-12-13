// Isolated conversion acceptance: actual Node routes, unchanged React,
// Chrome virtual authenticator, then the Rust executable on the same DB.
// Runner has no network, no host credentials or production mounts.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const https = require('node:https');
const { spawn, execFileSync } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');

const baseline = '/baseline';
const host = 'conversion.example.invalid';
const port = 38443;
const origin = 'https://' + host + ':' + port;
const admin = 'fixture-admin';
const password = 'synthetic-conversion-admin';
const secret = 'synthetic-conversion-session-secret-32';

async function nodeServer(root) {
    // Same DB startup pattern as the baseline Playwright fixture.
    Object.assign(process.env, {
        NODE_ENV:'test', DATABASE_PATH:path.join(root,'mcp_worker.sqlite'),
        BOOTSTRAP_CONFIG_PATH:path.join(root,'unused-bootstrap.json'),
        SESSION_SECRET:secret, ADMIN_USERNAME:admin, ADMIN_PASSWORD:password,
        COOKIE_SECURE:'true', MCP_WORKER_PASSKEYS_ENABLED:'1',
        HOST:'127.0.0.1', PORT:String(port),
    });
    const {getDb,closeDb} = require(baseline+'/dist/src/db/connection.js');
    require(baseline+'/dist/src/db/migrations.js').runMigrations();
    const manager = require(baseline+'/dist/src/db/databaseManager.js');
    manager.useSqliteForTests(getDb());
    const settings = require(baseline+'/dist/src/services/runtimeSettingsService.js');
    await settings.load(manager.getAdapter());
    await settings.set('mcp.public_base_url',origin);
    const app = require(baseline+'/dist/src/app.js');
    const server = https.createServer({
        key:fs.readFileSync(path.join(root,'tls-key.pem')),
        cert:fs.readFileSync(path.join(root,'tls-cert.pem')),
    },app);
    process.once('SIGTERM',()=>{
        server.close(()=>{closeDb();process.exit(0);});
        server.closeAllConnections();
    });
    server.listen(port,'127.0.0.1',()=>console.log('NODE_BASELINE_READY'));
}

function openssl(root,args) {
    execFileSync('openssl',args,{cwd:root,stdio:'ignore'});
}

function certificate(root) {
    openssl(root,['req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca-key.pem','-out','ca-cert.pem','-days','1',
        '-subj','/CN=Isolated migration CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign']);
    openssl(root,['req','-new','-newkey','rsa:2048','-nodes','-keyout','tls-key.pem','-out','tls.csr','-subj','/CN='+host]);
    fs.writeFileSync(path.join(root,'tls.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:'+host+'\n');
    openssl(root,['x509','-req','-in','tls.csr','-CA','ca-cert.pem','-CAkey','ca-key.pem','-CAcreateserial','-out','tls-cert.pem','-days','1','-extfile','tls.ext']);
    openssl(root,['x509','-in','tls-cert.pem','-outform','DER','-out','tls-cert.der']);
    openssl(root,['pkcs8','-topk8','-nocrypt','-in','tls-key.pem','-outform','DER','-out','tls-key.der']);
    fs.chmodSync(path.join(root,'tls-key.der'),0o600);
    const nss = path.join(process.env.HOME,'.pki/nssdb');
    fs.mkdirSync(nss,{recursive:true,mode:0o700});
    execFileSync('/tools/certutil',['-N','-d','sql:'+nss,'--empty-password']);
    execFileSync('/tools/certutil',['-A','-d','sql:'+nss,'-n','Isolated migration CA','-t','C,,','-i',path.join(root,'ca-cert.pem')]);
}

async function start(command,args,marker) {
    const child = spawn(command,args,{stdio:['ignore','pipe','pipe'],cwd:'/tmp',env:process.env});
    let output='';
    child.stdout.on('data',data=>{output+=data.toString();});
    child.stderr.on('data',data=>{output+=data.toString();});
    for(let i=0;i<200;i++){
        if(output.includes(marker))return child;
        if(child.exitCode!==null)throw Error('Startup failed: '+output.slice(-3000));
        await delay(50);
    }
    child.kill('SIGTERM');
    throw Error('Startup deadline: '+output.slice(-3000));
}

async function stop(child) {
    if(!child || child.exitCode!==null)return;
    const exited=once(child,'exit');
    child.kill('SIGTERM');
    const [code,signal]=await Promise.race([exited,delay(15000).then(()=>{throw Error('Shutdown deadline');})]);
    assert.equal(code,0,'graceful stop: '+signal);
}

async function readCredential(root) {
    // Read-only observation after the owning server has stopped.
    const Database=require(baseline+'/node_modules/better-sqlite3');
    const db=new Database(path.join(root,'mcp_worker.sqlite'),{readonly:true,fileMustExist:true});
    try {
        const rows=db.prepare('SELECT id,owner_id,owner_binding,user_handle,rp_id,credential_id,public_key,counter,last_used_at FROM passkeys').all();
        assert.equal(rows.length,1);
        return rows[0];
    } finally { db.close(); }
}

async function main() {
    const {chromium}=require(baseline+'/node_modules/playwright');
    const root=fs.mkdtempSync('/tmp/webauthn-conversion-');
    fs.chmodSync(root,0o700);
    certificate(root);
    fs.writeFileSync(path.join(root,'config.json'),JSON.stringify({port,admin_username:admin,admin_password:password,session_secret:secret,passkeys_enabled:true}),{mode:0o600,flag:'wx'});
    fs.mkdirSync(path.join(root,'public/ui'),{recursive:true});
    fs.cpSync('/ui',path.join(root,'public/ui'),{recursive:true});
    let server,browser;
    try {
        server=await start(process.execPath,[__filename,'--node-server',root],'NODE_BASELINE_READY');
        browser=await chromium.launch({headless:true,args:['--host-resolver-rules=MAP '+host+' 127.0.0.1','--no-proxy-server']});
        const context=await browser.newContext();
        const page=await context.newPage();
        page.setDefaultTimeout(12000);
        const cdp=await context.newCDPSession(page);
        await cdp.send('WebAuthn.enable');
        const {authenticatorId}=await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{
            protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,
            isUserVerified:true,automaticPresenceSimulation:true,
        }});
        async function passwordLogin(){
            await page.goto(origin+'/login');
            assert.equal(await page.evaluate(()=>window.isSecureContext),true);
            await page.getByLabel('Username',{exact:true}).fill(admin);
            await page.getByLabel('Password',{exact:true}).fill(password);
            await page.getByRole('button',{name:'Sign in',exact:true}).click();
            await page.waitForURL(origin+'/admin');
        }
        async function passkeyLogin(){
            await page.goto(origin+'/login');
            const button=page.getByRole('button',{name:'Sign in with Passkey',exact:true});
            await button.waitFor();
            const verification=page.waitForResponse(response=>response.url()===origin+'/api/passkeys/login/verify');
            await button.click();
            const response=await verification;
            assert.equal(response.status(),200,'assertion response');
            await page.waitForURL(origin+'/admin');
        }
        await passwordLogin();
        await page.goto(origin+'/admin/security');
        await page.getByRole('button',{name:'Add Passkey',exact:true}).click();
        await page.getByLabel('Passkey name').fill('Node-origin virtual credential');
        await page.getByLabel('Current password').fill(password);
        const registered=page.waitForResponse(response=>response.url()===origin+'/api/passkeys/register/verify');
        await page.getByRole('button',{name:'Create Passkey',exact:true}).click();
        assert.equal((await registered).status(),201);
        await page.getByText('Node-origin virtual credential',{exact:true}).waitFor();
        const credentials=await cdp.send('WebAuthn.getCredentials',{authenticatorId});
        assert.equal(credentials.credentials.length,1);
        console.log('PASS: unchanged React + real Node WebAuthn registration with Chromium virtual authenticator and trusted HTTPS');
        await stop(server); server=undefined;
        const original=await readCredential(root);
        assert.equal(original.owner_id,'env-admin');
        assert.equal(original.rp_id,host);
        assert.equal(Buffer.from(original.user_handle,'base64url').length,32);
        await context.clearCookies();
        server=await start('/rust/mcp-worker-v4-poc',['dev-serve',root],'Development gateway listening');
        await passkeyLogin();
        await page.goto(origin+'/admin/security');
        await page.getByText('Node-origin virtual credential',{exact:true}).waitFor();
        await stop(server); server=undefined;
        const migrated=await readCredential(root);
        for(const field of ['id','owner_id','owner_binding','user_handle','rp_id','credential_id','public_key'])assert.deepEqual(migrated[field],original[field],field);
        assert.ok(migrated.counter>original.counter);
        assert.ok(migrated.last_used_at);
        console.log('PASS: same Node-origin credential authenticates on Rust without re-registration, unchanged ID, handle and raw COSE');
        await context.clearCookies();
        server=await start('/rust/mcp-worker-v4-poc',['dev-serve',root],'Development gateway listening');
        await passkeyLogin();
        await page.goto(origin+'/admin/security');
        await page.getByRole('button',{name:'Remove',exact:true}).click();
        await page.getByLabel('Current password').fill(password);
        const revoked=page.waitForResponse(response=>response.url().startsWith(origin+'/api/passkeys/')&&response.request().method()==='DELETE');
        await page.getByRole('button',{name:'Revoke Passkey',exact:true}).click();
        assert.equal((await revoked).status(),200);
        const status=await page.evaluate(async()=> (await fetch('/api/passkeys/',{cache:'no-store'})).status);
        assert.equal(status,401,'revoked session must not list credentials');
        await page.goto(origin+'/admin/security');
        await page.waitForURL(url=>url.pathname==='/login');
        await passwordLogin();
        await page.goto(origin+'/admin/security');
        await page.getByText('No Passkeys registered.',{exact:false}).waitFor();
        console.log('PASS: Rust restart persistence, actual React credential revocation, revoked session denied and password fallback intact');
    } finally {
        if(browser)await browser.close();
        if(server)await stop(server);
    }
}

if(process.argv[2]==='--node-server')nodeServer(process.argv[3]).catch(error=>{console.error(error.message);process.exit(1);});
else main().catch(error=>{console.error(error.message);process.exitCode=1;});
