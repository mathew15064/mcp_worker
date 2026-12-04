import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import test from 'node:test';
import assert from 'node:assert/strict';
import helper from './helper';

void test('Dev download authorization and integrity, using non-executable synthetic fixtures', async () => {
  const env = helper.setupEnv('dev-dist');
  const dir = path.resolve(__dirname, '../dev-worker');
  const commit = 'a'.repeat(40);
  const payload = Buffer.from('synthetic non-executable test artifact');
  const hash = (v: string | Buffer) => crypto.createHash('sha256').update(v).digest('hex');
  const sha = hash(payload);
  const names = [
    'worker_mcp-darwin-amd64','worker_mcp-darwin-arm64','worker_mcp-linux-386','worker_mcp-linux-amd64',
    'worker_mcp-linux-arm64','worker_mcp-linux-armv7','worker_mcp-windows-amd64.exe','worker_mcp-windows-arm64.exe'
  ];
  const file = names[3];
  const route = '/admin/dev-worker/'+commit+'/'+sha+'/'+file;
  const release = 'version=2.3.4\ncommit='+commit+'\n';
  const manifest = names.map(n=>sha+'  '+n+'\n').join('')+hash(release)+'  WORKER_RELEASE\n';
  let server: http.Server | undefined;
  let created = false;
  try {
    fs.mkdirSync(dir,{mode:0o700});
    created=true;
    for(const name of names) fs.writeFileSync(path.join(dir,name),payload);
    fs.writeFileSync(path.join(dir,'WORKER_RELEASE'),release);
    fs.writeFileSync(path.join(dir,'SHA256SUMS'),manifest);
    process.env.MCP_WORKER_GIT_SHA=commit;
    delete process.env.MCP_WORKER_DEV_DISTRIBUTION;
    helper.initDb();
    const runtime=(await import('../src/services/runtimeSettingsService.js')).default;
    await runtime.load();
    await runtime.set('mcp.public_base_url','https://example.invalid');
    const app=(await import('../src/app.js')).default;
    app.set('trust proxy',1);
    server=http.createServer(app);
    await new Promise<void>(resolve=>server!.listen(0,'127.0.0.1',resolve));
    const base='http://127.0.0.1:'+(server.address() as AddressInfo).port;
    const secure={'x-forwarded-proto':'https'};
    const cookieOf=(r:Response)=>(r.headers.get('set-cookie')||'').split(';')[0];
    const page=await fetch(base+'/login',{headers:secure});
    const csrf=(await page.text()).match(/name="_csrf" value="([^"]+)"/)?.[1];
    assert.ok(csrf);
    const logged=await fetch(base+'/login',{
      method:'POST',redirect:'manual',
      headers:{...secure,cookie:cookieOf(page),'content-type':'application/x-www-form-urlencoded'},
      body:new URLSearchParams({_csrf:csrf,username:process.env.ADMIN_USERNAME!,password:process.env.ADMIN_PASSWORD!})
    });
    assert.equal(logged.status,302);
    const cookie=cookieOf(logged);
    assert.ok(cookie);
    const state=async()=>{
      const res=await fetch(base+'/api/ui/state?view=%2Fadmin%2Fworkers',{headers:{...secure,cookie}});
      assert.equal(res.status,200);
      return await res.json() as {csrfToken:string;data:{devWorker:{available:boolean;code:string};release:{productionDistributionApproved:boolean}}};
    };
    const initial=await state();
    const adminHeaders={...secure,cookie,'x-csrf-token':initial.csrfToken};
    const post=(url=route,headers:Record<string,string>=adminHeaders)=>fetch(base+url,{method:'POST',headers,redirect:'manual'});
    assert.equal(initial.data.devWorker.code,'DISABLED');
    assert.equal((await post()).status,404);
    process.env.MCP_WORKER_DEV_DISTRIBUTION='1';
    assert.equal((await state()).data.devWorker.available,true);
    assert.equal((await state()).data.release.productionDistributionApproved,false);
    assert.notEqual((await post(route,secure)).status,200,'anonymous rejected');
    assert.equal((await post(route,{...secure,cookie})).status,403,'missing CSRF rejected');
    assert.equal((await post(route,{cookie,'x-csrf-token':initial.csrfToken})).status,404,'HTTP rejected');
    assert.equal((await post(route.replace(commit,'b'.repeat(40)))).status,404,'wrong commit rejected');
    assert.equal((await post(route.replace(sha,'b'.repeat(64)))).status,404,'wrong digest rejected');
    assert.equal((await post(route.replace(file,'SHA256SUMS'))).status,404,'non-artifact rejected');
    const result=await post();
    assert.equal(result.status,200);
    assert.match(result.headers.get('content-disposition')||'',/attachment/);
    assert.match(result.headers.get('cache-control')||'',/no-store/);
    assert.deepEqual(Buffer.from(await result.arrayBuffer()),payload);
    // Real sessions for active and pending personal accounts; no production credentials.
    const userService=(await import('../src/services/userService.js')).default;
    const active=await userService.createUser({username:'dev-test-active',password:'Synthetic-Password-2026!'});
    await userService.createUser({username:'dev-test-pending',password:'Synthetic-Password-2026!',status:'pending'});
    assert.ok(active);
    const userLogin=async(username:string)=>{
      const p=await fetch(base+'/login',{headers:secure});
      const token=(await p.text()).match(/name="_csrf" value="([^"]+)"/)?.[1];
      assert.ok(token);
      return fetch(base+'/login',{
        method:'POST',redirect:'manual',
        headers:{...secure,cookie:cookieOf(p),'content-type':'application/x-www-form-urlencoded'},
        body:new URLSearchParams({_csrf:token,username,password:'Synthetic-Password-2026!'})
      });
    };
    const pending=await userLogin('dev-test-pending');
    assert.equal(pending.status,401);
    const personalLogin=await userLogin('dev-test-active');
    assert.equal(personalLogin.status,302);
    const userCookie=cookieOf(personalLogin);
    assert.ok(userCookie);
    const userState=async()=>{
      const r=await fetch(base+'/api/ui/state?view=%2Faccount%2Fworkers',{headers:{...secure,cookie:userCookie}});
      assert.equal(r.status,200);
      return await r.json() as {csrfToken:string;data:{devWorker:{available:boolean;code:string};workers:unknown[]}};
    };
    const personalRoute=route.replace('/admin/','/account/');
    const personalState=await userState();
    assert.equal(personalState.data.devWorker.available,true);
    assert.deepEqual(personalState.data.workers,[]);
    const userHeaders={...secure,cookie:userCookie,'x-csrf-token':personalState.csrfToken};
    const personalResult=await post(personalRoute,userHeaders);
    assert.equal(personalResult.status,200);
    assert.deepEqual(Buffer.from(await personalResult.arrayBuffer()),payload);
    assert.notEqual((await post(route,userHeaders)).status,200,'user cannot use admin route');
    assert.notEqual((await post(personalRoute,adminHeaders)).status,200,'admin session is not a personal session');
    assert.notEqual((await post(personalRoute,secure)).status,200,'anonymous personal download denied');
    assert.equal((await post(personalRoute,{...secure,cookie:userCookie})).status,403,'personal CSRF required');
    assert.equal((await post(personalRoute,{cookie:userCookie,'x-csrf-token':personalState.csrfToken})).status,404,'personal HTTPS required');
    assert.equal((await post(personalRoute.replace(sha,'b'.repeat(64)),userHeaders)).status,404);
    await runtime.set('workers.personal_enrollment.enabled','false');
    assert.equal((await userState()).data.devWorker.code,'PERSONAL_ENROLLMENT_DISABLED');
    assert.equal((await post(personalRoute,userHeaders)).status,403);
    assert.equal((await post()).status,200,'admin unaffected by personal enrollment switch');
    await runtime.set('workers.personal_enrollment.enabled','true');
    await userService.setStatus(active.id,'disabled');
    assert.notEqual((await post(personalRoute,userHeaders)).status,200,'disabled session denied immediately');
    assert.equal((await fetch(base+'/api/ui/state?view=%2Faccount%2Fworkers',{headers:{...secure,cookie:userCookie}})).status,401);
    fs.writeFileSync(path.join(dir,file),'modified fixture');
    assert.equal((await post()).status,404,'modified content rejected');
    fs.writeFileSync(path.join(dir,file),payload);
    fs.unlinkSync(path.join(dir,file));
    assert.equal((await state()).data.devWorker.available,false,'missing artifact rejected');
    assert.equal((await post()).status,404);
    fs.symlinkSync(path.join(dir,names[0]),path.join(dir,file));
    assert.equal((await state()).data.devWorker.available,false,'symlink rejected');
    assert.equal((await post()).status,404);
    fs.unlinkSync(path.join(dir,file));
    fs.writeFileSync(path.join(dir,file),payload);
    fs.writeFileSync(path.join(dir,'SHA256SUMS'),manifest.replace(file,'unexpected'));
    assert.equal((await state()).data.devWorker.available,false);
    assert.equal((await post()).status,404,'invalid manifest rejected');
    for(const p of ['/worker/install-linux.sh','/worker/dist/'+file,'/worker/dist/SHA256SUMS'])
      assert.equal((await fetch(base+p)).status,503,'signed gate unchanged');
  } finally {
    if(server) await new Promise<void>(resolve=>server!.close(()=>resolve()));
    if(created) fs.rmSync(dir,{recursive:true,force:true});
    delete process.env.MCP_WORKER_DEV_DISTRIBUTION;
    delete process.env.MCP_WORKER_GIT_SHA;
    helper.cleanup(env.dir);
  }
});
