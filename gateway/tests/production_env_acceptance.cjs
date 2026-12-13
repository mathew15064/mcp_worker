// Disposable production Compose namespace only. No production data or real credentials.
const assert = require('node:assert/strict');
const base = 'http://127.0.0.1:80';
async function main() {
    let response = await fetch(base+'/readyz');
    assert.equal(response.status,200);
    assert.deepEqual(await response.json(),{ready:true,database:'READY'});
    response = await fetch(base+'/api/ui/state?view=%2Flogin');
    assert.equal(response.status,200);
    assert(response.headers.get('set-cookie').includes('; Secure;'));
    const view=await response.json();
    assert.equal(view.runtime.nodeEnv,'production');
    assert.equal(view.fixtureOnly,false);
    assert.equal(view.endpoint,'https://127.0.0.1:38443/mcp');
    const disabled = await fetch(base+'/.well-known/oauth-authorization-server');
    assert.equal(disabled.status,503);
    const requests = ['192.0.2.1','192.0.2.2','192.0.2.3'];
    for(let i=0;i<requests.length;i++) {
        response=await fetch(base+'/login',{method:'POST',headers:{'content-type':'application/json','x-forwarded-for':requests[i]},body:'{}'});
        if(i<2) assert.notEqual(response.status,429);
        else assert.equal(response.status,429);
    }
    console.log('PASS: Compose startup, actual ENV disabled MCP, secure cookie, production metadata and configured login budget ignores spoofed forwarded IP');
}
main().catch(error=>{console.error(error.message);process.exitCode=1;});
