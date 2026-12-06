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

const http=require('node:http');
const net=require('node:net');
const crypto=require('node:crypto');
function openssl(root,args) {
    execFileSync('openssl',args,{cwd:root,stdio:'ignore'});
}

function certificate(root) {
    openssl(root,['req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca-key.pem','-out','ca-cert.pem','-days','1',
        '-subj','/CN=Isolated migration CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign']);
    openssl(root,['req','-new','-newkey','rsa:2048','-nodes','-keyout','tls-key.pem','-out','tls.csr','-subj','/CN='+host]);
    fs.writeFileSync(path.join(root,'tls.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:'+host+',DNS:api.telegram.org\n');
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

const Database=require('/baseline/node_modules/better-sqlite3');
const root='/fixture/data', dbPath=root+'/mcp_worker.sqlite';
const user='cutover-user', userPassword='SyntheticCutoverUser2026!';
const appKey='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const backendPort=38080;
const redirectUri='https://client.example.invalid/callback';
const resource=origin+'/mcp';
const hash=value=>crypto.createHash('sha256').update(value).digest('hex');
let server,browser,worker,proxy,provider;
const sockets=new Set();
function track(s){sockets.add(s);s.once('close',()=>sockets.delete(s));}
function env(){
    Object.assign(process.env,{NODE_ENV:'production',DATABASE_PATH:dbPath,BOOTSTRAP_CONFIG_PATH:root+'/absent.json',
        SESSION_SECRET:secret,ADMIN_USERNAME:admin,ADMIN_PASSWORD:password,APP_ENCRYPTION_KEY:appKey,
        COOKIE_SECURE:'true',MCP_WORKER_PASSKEYS_ENABLED:'1',HOST:'127.0.0.1',PORT:String(backendPort),
        TRUST_PROXY:'true',MCP_WORKER_TRUSTED_PROXY_IP:'127.0.0.1',MCP_PUBLIC_BASE_URL:origin,
        MCP_ENABLED:'true',LOGIN_RATE_LIMIT_MAX:'100',MCP_RATE_LIMIT_PER_MINUTE:'10000',
        SSL_CERT_FILE:root+'/ca-cert.pem',NODE_EXTRA_CA_CERTS:root+'/ca-cert.pem'});
}
function seed(){
    assert(!fs.existsSync(dbPath));
    const conn=require('/baseline/dist/src/db/connection.js');
    const db=conn.getDb();
    require('/baseline/dist/src/db/migrations.js').runMigrations(db);
    conn.closeDb();
    fs.chmodSync(dbPath,0o600);
}
function snapshot(label){
    const db=new Database(dbPath,{fileMustExist:true,readonly:true});
    try{
        assert.equal(db.pragma('integrity_check',{simple:true}),'ok');
        assert.equal(db.pragma('foreign_key_check').length,0);
        const users=db.prepare('SELECT id,username,password_hash,principal_id,profile_id,status FROM users ORDER BY username').all();
        const passkeys=db.prepare('SELECT id,owner_id,owner_binding,user_handle,rp_id,credential_id,public_key,counter FROM passkeys ORDER BY id').all();
        const workers=db.prepare('SELECT id,name,public_key,owner_user_id,execution_mode FROM workers ORDER BY id').all();
        const clients=db.prepare('SELECT id,client_id,client_secret_hash,principal_id,owner_user_id FROM mcp_oauth_clients ORDER BY id').all();
        const token=db.prepare("SELECT value FROM system_settings WHERE key='telegram.bot_token'").get()?.value;
        console.log('PASS: '+label+' integrity/foreign keys; users='+users.length+' passkeys='+passkeys.length+' workers='+workers.length+' oauth_clients='+clients.length);
        return {users,passkeys,workers,clients,token};
    }finally{db.close();}
}
async function backup(name){
    const db=new Database(dbPath,{fileMustExist:true,readonly:true});
    const file='/fixture/'+name;
    assert(!fs.existsSync(file));
    try{await db.backup(file);}finally{db.close();}
    fs.chmodSync(file,0o600);
    const checked=new Database(file,{readonly:true,fileMustExist:true});
    try{assert.equal(checked.pragma('integrity_check',{simple:true}),'ok');}finally{checked.close();}
    console.log('PASS: verified SQLite online-backup API snapshot after owner stop '+name+' sha256='+hash(fs.readFileSync(file)));
}
async function run(){
    assert.equal(fs.existsSync(dbPath),false);
    certificate(root);env();seed();
    const tlsOptions={key:fs.readFileSync(root+'/tls-key.pem'),cert:fs.readFileSync(root+'/tls-cert.pem')};
    let deliveries=0;
    provider=https.createServer(tlsOptions,async(req,res)=>{
        let body='';for await(const c of req){body+=c;if(body.length>16384){res.writeHead(413).end();return;}}
        if(req.method==='POST'&&['/bot123:node-fixture/sendMessage','/bot123:rust-fixture/sendMessage'].includes(req.url)&&JSON.parse(body).chat_id==='123'){deliveries++;res.writeHead(200,{'content-type':'application/json'}).end('{"ok":true,"result":{"message_id":1}}');}
        else res.writeHead(400).end();
    });
    await new Promise((resolve,reject)=>{provider.once('error',reject);provider.listen(443,'127.0.0.1',resolve);});
    proxy=https.createServer(tlsOptions,(req,res)=>{
        const headers={...req.headers,'x-forwarded-proto':'https','x-forwarded-for':'127.0.0.1'};
        const upstream=http.request({host:'127.0.0.1',port:backendPort,path:req.url,method:req.method,headers,agent:false},reply=>{res.writeHead(reply.statusCode,reply.headers);reply.pipe(res);});
        upstream.on('error',()=>{if(!res.headersSent)res.writeHead(502);res.end();});req.pipe(upstream);
    });
    proxy.on('upgrade',(req,socket,head)=>{
        const upstream=net.connect(backendPort,'127.0.0.1');
        track(socket);track(upstream);
        socket.on('error',()=>upstream.destroy());upstream.on('error',()=>socket.destroy());
        socket.on('close',()=>upstream.destroy());upstream.on('close',()=>socket.destroy());
        upstream.once('connect',()=>{
            const headers={...req.headers,'x-forwarded-proto':'https','x-forwarded-for':'127.0.0.1'};
            upstream.write(req.method+' '+req.url+' HTTP/1.1\r\n'+Object.entries(headers).map(([k,v])=>k+': '+v).join('\r\n')+'\r\n\r\n');
            if(head.length)upstream.write(head);socket.pipe(upstream).pipe(socket);
        });
    });
    await new Promise(resolve=>proxy.listen(port,'127.0.0.1',resolve));
    const startNode=()=>start('/baseline/node22',['/baseline/dist/src/server.js'],'[BOOT] mcp_worker listening');
    const startRust=()=>start('/rust/mcp-worker-v4-poc',['serve'],'Production gateway listening');
    server=await startNode();
    const {chromium}=require('/baseline/node_modules/playwright');
    browser=await chromium.launch({headless:true,args:['--host-resolver-rules=MAP '+host+' 127.0.0.1','--no-proxy-server']});
    const context=await browser.newContext(), page=await context.newPage();
    const ownerContext=await browser.newContext(), owner=await ownerContext.newPage();
    const cdp=await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
    async function login(p,name,pw,route){
        await p.goto(origin+'/login');
        await p.getByLabel('Username',{exact:true}).fill(name);
        await p.getByLabel('Password',{exact:true}).fill(pw);
        await p.getByRole('button',{name:'Sign in',exact:true}).click();
        await p.waitForURL(origin+route);
    }
    async function passkeyLogin(){
        await context.clearCookies();await page.goto(origin+'/login');
        const verification=page.waitForResponse(r=>r.url()===origin+'/api/passkeys/login/verify');
        await page.getByRole('button',{name:'Sign in with Passkey',exact:true}).click();
        assert.equal((await verification).status(),200);await page.waitForURL(origin+'/admin');
    }
    // Playwright APIRequestContext uses the parent Node trust store initialized
    // before the disposable CA exists. Explicit CA here, no validation bypass.
    async function request(p,method,url,options={}){
        const cookies=await p.context().cookies(origin);
        const headers={Cookie:cookies.map(c=>c.name+'='+c.value).join('; '),...options.headers};
        let body;
        if(options.form){body=new URLSearchParams(options.form).toString();headers['content-type']='application/x-www-form-urlencoded';}
        if(options.data){body=JSON.stringify(options.data);headers['content-type']='application/json';}
        if(body)headers['content-length']=Buffer.byteLength(body);
        return new Promise((resolve,reject)=>{
            const req=https.request(url,{method,headers,ca:fs.readFileSync(root+'/ca-cert.pem'),timeout:10000},res=>{
                let text='';res.on('data',c=>text+=c);res.on('end',()=>resolve({status:()=>res.statusCode,ok:()=>res.statusCode>=200&&res.statusCode<300,headers:()=>res.headers,json:async()=>JSON.parse(text),text:async()=>text}));});
            req.on('error',reject);req.on('timeout',()=>req.destroy(Error('request timeout')));req.end(body);
        });
    }
    async function state(p,view){const r=await request(p,'GET',origin+'/api/ui/state?view='+encodeURIComponent(view));assert.equal(r.status(),200);return r.json();}
    async function post(p,route,view,fields){const current=await state(p,view);return request(p,'POST',origin+route,{form:{...fields,_csrf:current.csrfToken},maxRedirects:0,headers:{Accept:'application/json'}});}
    async function telegram(token){
        let r=await post(page,'/admin/settings/telegram','/admin/settings/telegram',{enabled:'true',chat_id:'123',bot_token:token});
        assert([200,302,303].includes(r.status()));
        const expected=deliveries+1;
        r=await post(page,'/admin/settings/telegram/test','/admin/settings/telegram',{});
        assert([200,302,303].includes(r.status()));
        assert.equal(deliveries,expected,'encrypted Telegram configuration decrypted by runtime');
    }
    async function createUser(name,pw){
        const r=await post(page,'/admin/users','/admin/users',{username:name,display_name:name,password:pw,status:'active'});
        assert([200,201,302,303].includes(r.status()));
        await page.goto(origin+'/admin/users');await page.getByRole('row').filter({hasText:name}).waitFor();
    }
    await login(page,admin,password,'/admin');
    await page.goto(origin+'/admin/security');
    await page.getByRole('button',{name:'Add Passkey',exact:true}).click();
    await page.getByLabel('Passkey name').fill('Cutover virtual credential');
    await page.getByLabel('Current password').fill(password);
    const registered=page.waitForResponse(r=>r.url()===origin+'/api/passkeys/register/verify');
    await page.getByRole('button',{name:'Create Passkey',exact:true}).click();
    assert.equal((await registered).status(),201);
    await createUser(user,userPassword);
    await login(owner,user,userPassword,'/account');
    await telegram('123:node-fixture');
    const registration=await request(owner,'POST',origin+'/oauth/register',{data:{client_name:'Cutover OAuth public client',redirect_uris:[redirectUri],token_endpoint_auth_method:'none',scope:'mcp_worker.read offline_access'}});
    assert.equal(registration.status(),201);const client=(await registration.json()).client_id;
    const verifier='synthetic-cutover-pkce-verifier-0123456789abcdefghijkl';
    const challenge=crypto.createHash('sha256').update(verifier).digest('base64url');
    const params={client_id:client,redirect_uri:redirectUri,response_type:'code',scope:'mcp_worker.read offline_access',state:'cutover',code_challenge:challenge,code_challenge_method:'S256',resource};
    const consent=await request(owner,'GET',origin+'/oauth/authorize?'+new URLSearchParams(params));
    assert.equal(consent.status(),200);
    const auth=await post(owner,'/oauth/authorize','/account',{...params,action:'allow'});
    assert([302,303].includes(auth.status()));const code=new URL(auth.headers().location).searchParams.get('code');assert(code);
    async function exchange(fields){const response=await request(owner,'POST',origin+'/oauth/token',{form:{client_id:client,resource,...fields}});assert.equal(response.status(),200);const result=await response.json();assert(result.access_token&&result.refresh_token);return result;}
    let tokens=await exchange({grant_type:'authorization_code',code,redirect_uri:redirectUri,code_verifier:verifier});
    async function mcp(){const response=await request(owner,'POST',origin+'/mcp',{headers:{Authorization:'Bearer '+tokens.access_token,Accept:'application/json, text/event-stream'},data:{jsonrpc:'2.0',id:1,method:'tools/list',params:{}}});assert.equal(response.status(),200);const body=await response.text();assert(body.includes('"tools"')&&!body.includes('"error":')); }
    await mcp();
    const grantResponse=await post(owner,'/account/workers/enrollment','/account/workers',{ttl_seconds:'600'});
    let grant;if(grantResponse.status()===201)grant=(await grantResponse.json()).enrollment.token;else grant=(await state(owner,'/account/workers')).enrollment.token;
    assert(grant);
    const workerHome='/tmp/b03-worker',workspace='/tmp/b03-workspace';fs.mkdirSync(workerHome,{mode:0o700});fs.mkdirSync(workspace,{mode:0o700});
    const workerEnv={PATH:'/usr/local/bin:/usr/bin:/bin',HOME:workerHome,SSL_CERT_FILE:root+'/ca-cert.pem',MCP_WORKER_WORKER_NAME:'Cutover fixture Worker',MCP_WORKER_WORKER_ALLOWED_ROOTS:workspace};
    const loginProcess=spawn('/go-worker',['login','--server',origin,'--personal-install','--no-start'],{env:workerEnv,cwd:workspace,stdio:['pipe','ignore','ignore']});
    loginProcess.stdin.end(grant+'\n');assert.equal((await once(loginProcess,'close'))[0],0);
    const workerState=workerHome+'/.mcp_worker/state.json',originalState=fs.readFileSync(workerState);
    const workerId=JSON.parse(originalState).worker_id;
    worker=spawn('/go-worker',['run'],{env:workerEnv,cwd:workspace,stdio:'ignore'});
    async function online(){
        for(let i=0;i<150;i++){
            const response=await request(owner,'GET',origin+'/account/workers/connection-status');
            if(response.ok()&&(await response.json()).workers.some(w=>w.id===workerId&&w.connected===true))return;
            await delay(100);
        }throw Error('Worker failed to reconnect');
    }
    await online();
    console.log('PASS: actual Node production server created users, WebAuthn, OAuth token, encrypted settings and enrolled connected Worker');
    await stop(server);server=undefined;const initial=snapshot('Node stopped');await backup('before-cutover.sqlite');
    await ownerContext.clearCookies();server=await startRust();
    await passkeyLogin();await login(owner,user,userPassword,'/account');await online();await mcp();
    tokens=await exchange({grant_type:'refresh_token',refresh_token:tokens.refresh_token});
    await mcp();
    await createUser('post-cutover-user',userPassword);
    await telegram('123:rust-fixture');
    await stop(server);server=undefined;const migrated=snapshot('Rust stopped');await backup('after-rust.sqlite');
    assert.deepEqual(migrated.workers,initial.workers);assert.deepEqual(migrated.clients,initial.clients);
    assert.deepEqual(migrated.users.filter(u=>u.username===user),initial.users.filter(u=>u.username===user));
    assert(migrated.users.some(u=>u.username==='post-cutover-user'));
    assert(migrated.passkeys[0].counter>initial.passkeys[0].counter);
    assert.notEqual(migrated.token,initial.token);assert(!migrated.token.includes('rust-fixture'));
    assert(fs.readFileSync(workerState).equals(originalState));
    console.log('PASS: Rust authenticates Node credential/token/Worker and creates post-cutover user, rotates OAuth token and changes encrypted setting');
    // Roll back runtime only. Never restore before-cutover.sqlite over current data.
    server=await startNode();await passkeyLogin();await ownerContext.clearCookies();
    await login(owner,user,userPassword,'/account');await online();await mcp();
    tokens=await exchange({grant_type:'refresh_token',refresh_token:tokens.refresh_token});await mcp();
    await ownerContext.clearCookies();await login(owner,'post-cutover-user',userPassword,'/account');
    const expected=deliveries+1;await post(page,'/admin/settings/telegram/test','/admin/settings/telegram',{});assert.equal(deliveries,expected);
    await stop(server);server=undefined;const rolled=snapshot('Node rollback stopped');
    assert.deepEqual(rolled.users,migrated.users);assert.deepEqual(rolled.workers,migrated.workers);assert.deepEqual(rolled.clients,migrated.clients);assert.equal(rolled.token,migrated.token);
    assert(rolled.passkeys[0].counter>migrated.passkeys[0].counter);
    for(const key of ['id','owner_id','owner_binding','user_handle','rp_id','credential_id','public_key'])assert.deepEqual(rolled.passkeys[0][key],initial.passkeys[0][key]);
    assert(fs.readFileSync(workerState).equals(originalState));
    console.log('PASS: actual rollback Node opens current DB, authenticates Rust-created user and refreshed token, same passkey/Worker and encrypted setting preserved');
}
run().catch(error=>{console.error(error.message);process.exitCode=1;}).finally(async()=>{
    if(worker&&worker.exitCode===null){worker.kill('SIGTERM');await Promise.race([once(worker,'exit'),delay(2000)]);}
    if(browser)await browser.close();if(server)await stop(server);
    for(const s of sockets)s.destroy();if(proxy){proxy.closeAllConnections();proxy.close();}if(provider){provider.closeAllConnections();provider.close();}
});
