// Disposable isolated conversion acceptance. No external provider calls.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const https=require('node:https');
const {spawn,execFileSync}=require('node:child_process');
const {once}=require('node:events');
const {setTimeout:delay}=require('node:timers/promises');
const {chromium}=require('/baseline/node_modules/playwright');
const host='conversion.example.invalid',port=38443,origin='https://'+host+':'+port;
const admin='fixture-admin',password='synthetic-conversion-admin';
const username='conversion-browser-user',userPassword='SyntheticBrowserUser2026!';
function openssl(root,args) {
    execFileSync('openssl',args,{cwd:root,stdio:'ignore'});
}

function certificate(root) {
    openssl(root,['req','-x509','-newkey','rsa:2048','-nodes','-keyout','ca-key.pem','-out','ca-cert.pem','-days','1',
        '-subj','/CN=Isolated migration CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign']);
    openssl(root,['req','-new','-newkey','rsa:2048','-nodes','-keyout','tls-key.pem','-out','tls.csr','-subj','/CN='+host]);
    fs.writeFileSync(path.join(root,'tls.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:'+host+',DNS:challenges.cloudflare.com,DNS:api.telegram.org\n');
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

async function main(){
    const root=fs.mkdtempSync('/tmp/conversion-final-');
    fs.chmodSync(root,0o700);
    certificate(root);
    fs.writeFileSync(path.join(root,'mcp_worker.sqlite'),'');
    fs.writeFileSync(path.join(root,'config.json'),JSON.stringify({port,admin_username:admin,admin_password:password,
        session_secret:'synthetic-conversion-session-secret-32',application_key:'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}),{mode:0o600});
    fs.mkdirSync(path.join(root,'public/ui'),{recursive:true});
    fs.cpSync('/ui',path.join(root,'public/ui'),{recursive:true});
    process.env.SSL_CERT_FILE=path.join(root,'ca-cert.pem');
    let calls={telegram:0,turnstile:0}, rejectTelegram=false, unexpected=0;
    const provider=https.createServer({key:fs.readFileSync(path.join(root,'tls-key.pem')),cert:fs.readFileSync(path.join(root,'tls-cert.pem'))},async(req,res)=>{
        let body='';
        for await(const chunk of req){body+=chunk; if(body.length>16384){res.writeHead(413).end();return;}}
        let reply;
        if(req.method==='POST'&&req.headers.host==='api.telegram.org'&&req.url==='/bot123:synthetic/sendMessage'){
            const data=JSON.parse(body);
            if(data.chat_id!=='123'||!data.text.startsWith('mcp_worker configuration test')){unexpected++;res.writeHead(400).end();return;}
            calls.telegram++;
            reply=rejectTelegram?{ok:false}:{ok:true,result:{message_id:1}};
        }else if(req.method==='POST'&&req.headers.host==='challenges.cloudflare.com'&&req.url==='/turnstile/v0/siteverify'){
            const data=new URLSearchParams(body);
            if(data.get('secret')!=='synthetic-secret-key'){unexpected++;res.writeHead(400).end();return;}
            calls.turnstile++;
            const token=data.get('response');
            reply={success:token!=='synthetic-reject',hostname:token==='synthetic-wrong-host'?'other.invalid':host,
                action:({'synthetic-config':'config-test','synthetic-login':'login','synthetic-register':'register','synthetic-wrong-host':'login','synthetic-wrong-action':'register'})[token]||'login'};
        }else{unexpected++;res.writeHead(404).end();return;}
        res.writeHead(200,{'content-type':'application/json'}).end(JSON.stringify(reply));
    });
    let server,browser;
    try{
        await new Promise((resolve,reject)=>{provider.once('error',reject);provider.listen(443,'127.0.0.1',resolve);});
        server=await start('/rust/mcp-worker-v4-poc',['dev-serve',root],'Development gateway listening');
        browser=await chromium.launch({headless:true,args:['--host-resolver-rules=MAP '+host+' 127.0.0.1','--no-proxy-server']});
        const adminContext=await browser.newContext();
        const page=await adminContext.newPage();
        page.setDefaultTimeout(12000);
        const errors=[];
        page.on('pageerror',()=>errors.push('admin page error'));
        async function login(p,user,pw,route){
            await p.goto(origin+'/login');
            assert.equal(await p.evaluate(()=>window.isSecureContext),true);
            await p.getByLabel('Username',{exact:true}).fill(user);
            await p.getByLabel('Password',{exact:true}).fill(pw);
            await p.getByRole('button',{name:'Sign in',exact:true}).click();
            await p.waitForURL(origin+route);
        }
        async function createClient(p,route,name){
            await p.goto(origin+route);
            await p.getByRole('button',{name:'New Client'}).click();
            const form=p.getByRole('dialog',{name:'New OAuth Client'});
            await form.getByLabel('Display name').fill(name);
            await form.getByLabel('Redirect URI(s)').fill('https://example.invalid/callback');
            await form.getByRole('button',{name:'Create client'}).click();
            const handoff=p.getByRole('dialog',{name:'OAuth client credentials'});
            await handoff.waitFor({state:'visible'});
            await handoff.getByRole('button',{name:"I've saved the secret"}).click();
            await p.reload();
            await p.getByText(name,{exact:true}).waitFor();
            assert.equal(await handoff.count(),0);
        }
        await login(page,admin,password,'/admin');
        await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
        await createClient(page,'/admin/clients','Synthetic Admin Browser Client');
        await page.goto(origin+'/admin/users');
        await page.getByRole('button',{name:'Create user',exact:true}).click();
        const form=page.getByRole('dialog',{name:'Create user'});
        await form.getByLabel('Username').fill(username);
        await form.getByLabel('Display name').fill('Conversion Browser User');
        await form.getByLabel('Initial password').fill(userPassword);
        await form.getByRole('button',{name:'Create active user'}).click();
        await page.getByRole('row').filter({hasText:username}).getByText('active',{exact:true}).waitFor();
        await page.goto(origin+'/admin/workers?tab=install');
        await page.getByText('Public Worker distribution gated').waitFor();
        await page.getByRole('button',{name:'Get enrollment token'}).click();
        await page.getByRole('dialog',{name:'Generate one-time Worker enrollment'}).getByRole('button',{name:'Generate token'}).click();
        const enrollment=page.getByRole('dialog',{name:'One-time Worker enrollment'});
        await enrollment.waitFor();
        await enrollment.getByRole('button',{name:'Done'}).click();
        await page.reload();
        await page.getByText('Public Worker distribution gated').waitFor();
        assert.equal(await enrollment.count(),0);
        console.log('PASS: Chromium unchanged React admin login, client creation/one-time handoff, user creation, enrollment and release gate');
        const userContext=await browser.newContext();
        const userPage=await userContext.newPage();
        userPage.on('pageerror',()=>errors.push('user page error'));
        await login(userPage,username,userPassword,'/account');
        for(const [route,heading] of [['/account/connect','Connect ChatGPT'],['/account/tools','My Tools'],['/account/activity','My Activity']]){
            await userPage.goto(origin+route);
            await userPage.getByRole('heading',{name:heading,exact:true}).waitFor();
        }
        await createClient(userPage,'/account/clients','Synthetic Owner Browser Client');
        assert.equal(errors.length,0);
        console.log('PASS: Chromium unchanged React user login, Connect/Tools/Activity and owner OAuth client workflow; no page errors');
        async function state(p,view){
            return p.evaluate(async view=>{
                const response=await fetch('/api/ui/state?view='+encodeURIComponent(view),{headers:{Accept:'application/json'},cache:'no-store'});
                if(!response.ok)throw Error('state HTTP '+response.status);
                return response.json();
            },view);
        }
        async function post(p,route,view,fields,json=false){
            const s=await state(p,view);
            return p.evaluate(async({route,fields,csrf,json})=>{
                const response=await fetch(route,{method:'POST',headers:{Accept:json?'application/json':'text/html','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({...fields,_csrf:csrf})});
                return response.status;
            },{route,fields,csrf:s.csrfToken,json});
        }
        await post(page,'/admin/settings/mcp','/admin/settings/mcp',{enabled:'true',public_base_url:origin,access_token_ttl_seconds:'900',refresh_token_ttl_seconds:'2592000',auth_code_ttl_seconds:'300',rate_limit_per_minute:'120'});
        for(const [p,route] of [[page,'/admin/settings/telegram'],[userPage,'/account/telegram']]){
            await post(p,route,route,{enabled:'true',chat_id:'123',bot_token:'123:synthetic'});
            await post(p,route+'/test',route,{});
            assert.equal((await state(p,route)).flash.success,'Telegram test message delivered successfully.');
        }
        rejectTelegram=true;
        await post(page,'/admin/settings/telegram/test','/admin/settings/telegram',{});
        assert.equal((await state(page,'/admin/settings/telegram')).flash.error,'Telegram test failed: delivery unavailable or rejected.');
        assert.equal(calls.telegram,3);
        console.log('PASS: real admin/account Telegram HTTP delivery accepts local HTTPS provider success and rejects ok:false');
        const route='/admin/settings/turnstile';
        const keys={site_key:'synthetic_site_key',secret_key:'synthetic-secret-key'};
        await post(page,route+'/test',route,{...keys,'cf-turnstile-response':'synthetic-config'});
        assert.equal((await state(page,route)).flash.success,'Turnstile validation succeeded.');
        await post(page,route,route,{...keys,enabled:'true'});
        const visitor=await browser.newContext(), anon=await visitor.newPage();
        await anon.goto(origin+'/healthz');
        assert.equal((await state(anon,'/login')).turnstile.enabled,true);
        for(const token of ['synthetic-wrong-host','synthetic-wrong-action']){
            assert.equal(await post(anon,'/login','/login',{username,password:userPassword,'cf-turnstile-response':token},true),403);
        }
        assert.equal(await post(anon,'/login','/login',{username,password:userPassword,'cf-turnstile-response':'synthetic-login'},true),200);
        const registration=await (await browser.newContext()).newPage();
        await registration.goto(origin+'/healthz');
        const fields={username:'synthetic-new-user',email:'synthetic-new@example.invalid',display_name:'Synthetic New User',password:'SyntheticRegister2026!'};
        assert.equal(await post(registration,'/register','/register',{...fields,'cf-turnstile-response':'synthetic-reject'},true),400);
        assert.equal(await post(registration,'/register','/register',{...fields,'cf-turnstile-response':'synthetic-register'},true),201);
        assert.equal(calls.turnstile,6);
        assert.equal(unexpected,0);
        console.log('PASS: local trusted HTTPS Turnstile config verification, enable, login and registration; wrong hostname/action and rejection denied');
    }finally{
        if(browser)await browser.close();
        if(server)await stop(server);
        provider.closeAllConnections();
        await new Promise(resolve=>provider.close(resolve));
    }
}
main().catch(error=>{console.error(error.message);process.exitCode=1;});
