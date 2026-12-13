// Public read-only workload, no credentials or mutations.
// Separate client cgroup; direct HTTP on isolated loopback.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const http=require('node:http');
const {performance}=require('node:perf_hooks');
const {setTimeout:delay}=require('node:timers/promises');
const agent=new http.Agent({keepAlive:true,maxSockets:1});
function phase(name){fs.writeFileSync('/measure/phase',name);}
function request(route){
    return new Promise((resolve,reject)=>{
        const req=http.get({host:'127.0.0.1',port:38080,path:route,agent,timeout:5000,headers:{Accept:'text/html,application/json','Host':'conversion.example.invalid:38443','X-Forwarded-Proto':'https','X-Forwarded-For':'127.0.0.1'}},res=>{
            let body='';res.on('data',c=>body+=c);res.on('end',()=>resolve({status:res.statusCode,body}));});
        req.on('error',reject);req.on('timeout',()=>req.destroy(Error('request deadline')));
    });
}
async function measure(name,paths,count){
    phase(name);
    const durations=[];const start=performance.now();
    for(let i=0;i<count;i++){
        const begin=performance.now();
        const response=await request(paths[i%paths.length]);
        assert.equal(response.status,200,paths[i%paths.length]);
        assert(response.body.length>0);
        const elapsed=performance.now()-begin;durations.push(elapsed);
        await delay(Math.max(0,50-elapsed));
    }
    durations.sort((a,b)=>a-b);
    console.log(JSON.stringify({phase:name,count,seconds:(performance.now()-start)/1000,p50_ms:durations[Math.ceil(count*.5)-1],p95_ms:durations[Math.ceil(count*.95)-1]}));
}
async function main(){
    for(let i=0;i<100;i++){try{if((await request('/readyz')).status===200)break;}catch{}await delay(100);}
    assert.equal((await request('/readyz')).status,200);
    phase('idle');await delay(5000);
    await measure('health_ready',['/healthz','/readyz'],100);
    await measure('public_ui',['/login','/api/ui/state?view=%2Flogin'],100);
    phase('post_idle');await delay(5000);
    console.log('PASS: matched public read-only workload');
}
main().catch(e=>{console.error(e.message);process.exitCode=1;}).finally(()=>agent.destroy());
