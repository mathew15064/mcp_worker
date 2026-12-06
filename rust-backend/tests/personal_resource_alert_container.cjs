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
    let calls={telegram:0,turnstile:0}, rejectTelegram=false, unexpected=0; const alerts=[];
    const provider=https.createServer({key:fs.readFileSync(path.join(root,'tls-key.pem')),cert:fs.readFileSync(path.join(root,'tls-cert.pem'))},async(req,res)=>{
        let body='';
        for await(const chunk of req){body+=chunk; if(body.length>16384){res.writeHead(413).end();return;}}
        let reply;
        if(req.method==='POST'&&req.headers.host==='api.telegram.org'&&req.url==='/bot123:synthetic/sendMessage'){
            const data=JSON.parse(body);
            if(data.chat_id!=='123'||!data.text.includes('Worker: Alert container fixture')){unexpected++;res.writeHead(400).end();return;} alerts.push(data.text);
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
    let server,browser,worker;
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
        await login(page,admin,password,'/admin');
        const state=async(view)=>page.evaluate(async view=>fetch('/api/ui/state?view='+encodeURIComponent(view),{headers:{Accept:'application/json'},cache:'no-store'}).then(r=>r.json()),view);
        async function post(route,view,fields){
            const current=await state(view);
            return page.evaluate(async({route,fields,csrf})=>{
                const response=await fetch(route,{method:'POST',headers:{Accept:'application/json','content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({...fields,_csrf:csrf})});
                return {status:response.status,body:await response.json().catch(()=>({}))};
            },{route,fields,csrf:current.csrfToken});
        }
        const telegram='/admin/settings/telegram';
        await post(telegram,telegram,{enabled:'true',chat_id:'123',bot_token:'123:synthetic'});
        const grant=await post('/admin/workers/enrollment','/admin/workers',{ttl_seconds:'600'});
        assert.equal(grant.status,201);
        const home=path.join(root,'worker-home'),workspace=path.join(root,'workspace');
        fs.mkdirSync(home,{mode:0o700});
        fs.mkdirSync(workspace,{mode:0o700});
        const env={PATH:'/usr/local/bin:/usr/bin:/bin',HOME:home,SSL_CERT_FILE:path.join(root,'ca-cert.pem'),MCP_WORKER_WORKER_NAME:'Alert container fixture',MCP_WORKER_WORKER_ALLOWED_ROOTS:workspace};
        const child=spawn('/alert-worker',['login','--server',origin,'--personal-install','--no-start'],{cwd:workspace,env,stdio:['pipe','ignore','ignore']});
        child.stdin.end(grant.body.enrollment.token+'\n');
        const [code]=await once(child,'close');
        assert.equal(code,0,'fixture enrollment');
        worker=spawn('/alert-worker',['run'],{cwd:workspace,env,stdio:'ignore'});
        for(let i=0;i<100&&alerts.length<2;i++) await delay(100);
        assert.equal(alerts.length,2);
        assert(alerts.some(text=>text.includes('task rejected by RAM guard')&&text.includes('95.0%')));
        assert(alerts.some(text=>text.includes('memory recovered')&&text.includes('50.0%')));
        assert.equal(unexpected,0);
        console.log('PASS: actual signed WSS emergency and recovered telemetry reach local HTTPS Telegram endpoint, persisted Worker name and percentages verified');
        assert.equal(errors.length,0);
    }finally{
        if(worker)await stop(worker);
        if(browser)await browser.close();
        if(server)await stop(server);
        provider.closeAllConnections();
        await new Promise(resolve=>provider.close(resolve));
    }
}
main().catch(error=>{console.error(error.message);process.exitCode=1;});
