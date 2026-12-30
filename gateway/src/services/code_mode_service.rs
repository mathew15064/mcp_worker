//! Short-lived JavaScript orchestration. The child never receives OAuth credentials.
use std::io::{BufRead,Read,Write};
use std::process::{ExitCode,Stdio};
use std::time::Duration;

use rquickjs::{Context,Runtime,function::Func};
use serde::Deserialize;
use serde_json::{Map,Value,json};
use tokio::io::{AsyncBufReadExt,AsyncReadExt,AsyncWriteExt,BufReader};

use crate::services::mcp_tool_service::ToolFailure;

const SCRIPT_BYTES:usize=32*1024;
const FRAME_BYTES:usize=256*1024;
const OUTPUT_BYTES:usize=128*1024;
const TOTAL_BYTES:usize=512*1024;
const MAX_CALLS:usize=20;
const HEAP_BYTES:usize=16*1024*1024;
const STACK_BYTES:usize=512*1024;
const MAX_RUNNERS:usize=4;
const MAX_PARALLEL_CALLS:usize=8;
const PARALLEL_READ_TOOLS:[&str;16]=["runtime_info","terminal_list","file_read","file_read_multi","code_search","file_glob","code_outline","repo_snapshot","git_diff","artifact_collect","process_status","process_logs","diagnostics","code_intel","repo_profile","patch_history"];
static RUNNERS:tokio::sync::Semaphore=tokio::sync::Semaphore::const_new(MAX_RUNNERS);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CodeArguments {
    worker:String,
    code:String,
    #[serde(default="default_timeout")]
    timeout_ms:u64,
}

fn default_timeout()->u64 {30000}

#[derive(Deserialize)]
#[serde(tag="kind",rename_all="snake_case",deny_unknown_fields)]
enum Frame {
    Call {name:String,arguments:Map<String,Value>},
    Parallel {calls:Vec<ParallelCall>},
    Return {value:Value},
    Error,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParallelCall {
    name:String,
    #[serde(default)]
    arguments:Map<String,Value>,
}

/// execute
///
/// @description Bound a workflow to one Worker. Each subcall uses the same
/// authenticated dispatcher as standalone MCP tools; no direct Worker protocol.
pub(crate) async fn execute<F,Fut>(arguments:Map<String,Value>,mut dispatch:F)->Result<Value,ToolFailure>
where F:FnMut(String,Map<String,Value>)->Fut,
      Fut:std::future::Future<Output=Result<Value,ToolFailure>>,
{
    let args:CodeArguments=serde_json::from_value(Value::Object(arguments)).map_err(|_|ToolFailure("INVALID_ARGUMENTS"))?;
    if uuid::Uuid::parse_str(&args.worker).is_err() || args.worker.len()!=36
        || args.code.trim().is_empty() || args.code.len()>SCRIPT_BYTES || args.code.contains('\0')
        || !(100..=120000).contains(&args.timeout_ms) {
        return Err(ToolFailure("INVALID_ARGUMENTS"));
    }
    #[cfg(not(target_os="linux"))]
    { let _=dispatch; return Err(ToolFailure("CODE_MODE_UNAVAILABLE")); }
    #[cfg(target_os="linux")]
    {
        let _slot=RUNNERS.try_acquire().map_err(|_|ToolFailure("CODE_MODE_BUSY"))?;
        let executable=std::env::current_exe().map_err(|_|ToolFailure("CODE_MODE_UNAVAILABLE"))?;
        let mut child=tokio::process::Command::new(executable)
            .arg("code-mode-runner").env_clear().current_dir("/")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
            .kill_on_drop(true).spawn().map_err(|_|ToolFailure("CODE_MODE_UNAVAILABLE"))?;
        let mut input=child.stdin.take().ok_or(ToolFailure("CODE_MODE_UNAVAILABLE"))?;
        let mut output=BufReader::new(child.stdout.take().ok_or(ToolFailure("CODE_MODE_UNAVAILABLE"))?);
        let mut calls=0usize;
        let deadline=tokio::time::Instant::now()+Duration::from_millis(args.timeout_ms);
        let workflow=async {
            send_frame(&mut input,&json!({"code":args.code})).await?;
            let mut total=0usize;
            let mut line=Vec::new();
            loop {
                line.clear();
                let count=(&mut output).take((FRAME_BYTES+1) as u64).read_until(b'\n',&mut line).await
                    .map_err(|_|ToolFailure("CODE_MODE_RUNNER_FAILED"))?;
                if count==0 {return Err(ToolFailure("CODE_MODE_RUNNER_FAILED"));}
                if count>FRAME_BYTES || line.last()!=Some(&b'\n') {return Err(ToolFailure("CODE_MODE_LIMIT"));}
                total+=count;
                if total>TOTAL_BYTES {return Err(ToolFailure("CODE_MODE_LIMIT"));}
                let frame:Frame=serde_json::from_slice(&line).map_err(|_|ToolFailure("CODE_MODE_INVALID_FRAME"))?;
                match frame {
                    Frame::Call {name,mut arguments}=>{
                        if calls>=MAX_CALLS {return Err(ToolFailure("CODE_MODE_LIMIT"));}
                        if !crate::mcp_tools::LEGACY_TOOLS.contains(&name.as_str()) {
                            return Err(ToolFailure("CODE_MODE_TOOL_DENIED: nested tool is not supported by code_mode."));
                        }
                        if arguments.contains_key("worker") || arguments.contains_key("profile") {
                            return Err(ToolFailure("CODE_MODE_TOOL_DENIED: omit worker and profile from nested calls; code_mode binds the workflow to the explicit top-level worker."));
                        }
                        if name!="runtime_info" && name!="terminal_list" {
                            arguments.insert("worker".to_owned(),Value::String(args.worker.clone()));
                        }
                        calls+=1;
                        let value=dispatch(name,arguments).await?;
                        let bytes=serde_json::to_vec(&value).map_err(|_|ToolFailure("CODE_MODE_INVALID_FRAME"))?;
                        total+=bytes.len();
                        if bytes.len()>FRAME_BYTES-1 || total>TOTAL_BYTES {return Err(ToolFailure("CODE_MODE_LIMIT"));}
                        send_bytes(&mut input,&bytes).await?;
                    }
                    Frame::Parallel {calls:mut batch}=>{
                        if batch.is_empty() || batch.len()>MAX_PARALLEL_CALLS || calls+batch.len()>MAX_CALLS {
                            return Err(ToolFailure("CODE_MODE_LIMIT"));
                        }
                        // Validate the whole read-only batch before starting any subcall.
                        for call in &mut batch {
                            if !PARALLEL_READ_TOOLS.contains(&call.name.as_str()) {
                                return Err(ToolFailure("CODE_MODE_PARALLEL_TOOL_NOT_ALLOWED: tools.parallel() accepts only read-only tools (runtime_info, terminal_list, file_read, code_search, repo_snapshot, git_diff, artifact_collect, process_status, process_logs). Call other tools sequentially inside the code_mode workflow instead of using tools.parallel(). This is not an OAuth or scope failure."));
                            }
                            if call.arguments.contains_key("worker") || call.arguments.contains_key("profile") {
                                return Err(ToolFailure("CODE_MODE_TOOL_DENIED: omit worker and profile from nested calls; code_mode binds the workflow to the explicit top-level worker."));
                            }
                            if call.name!="runtime_info" && call.name!="terminal_list" {
                                call.arguments.insert("worker".to_owned(),Value::String(args.worker.clone()));
                            }
                        }
                        calls+=batch.len();
                        let values=dispatch_parallel_reads(batch,&mut dispatch).await?;
                        let bytes=serde_json::to_vec(&values).map_err(|_|ToolFailure("CODE_MODE_INVALID_FRAME"))?;
                        total+=bytes.len();
                        if bytes.len()>FRAME_BYTES-1 || total>TOTAL_BYTES {return Err(ToolFailure("CODE_MODE_LIMIT"));}
                        send_bytes(&mut input,&bytes).await?;
                    }
                    Frame::Return {value}=>{
                        let bytes=serde_json::to_vec(&value).map_err(|_|ToolFailure("CODE_MODE_INVALID_FRAME"))?;
                        if bytes.len()>OUTPUT_BYTES {return Err(ToolFailure("CODE_MODE_LIMIT"));}
                        return Ok(json!({"value":value,"tool_calls":calls}));
                    }
                    Frame::Error=>{
                        return Err(ToolFailure("CODE_MODE_SCRIPT_ERROR: JavaScript threw, has a syntax error, or used await/async. The script is a synchronous function body and completed prior effects are not rolled back."));
                    }
                }
            }
        };
        let result=tokio::time::timeout_at(deadline,workflow).await;
        // No process or script persists after the MCP response, including errors.
        let _=child.start_kill();
        let _=child.wait().await;
        match result {
            Ok(result)=>result,
            Err(_)=>Err(ToolFailure(if calls==0 {"CODE_MODE_TIMEOUT"} else {"CODE_MODE_OUTCOME_UNKNOWN"})),
        }
    }
}

// The per-Worker transport has a deliberately small outbound queue.
// Bound each wave to that capacity rather than creating a four-call burst
// against the two-slot queue. Other workflows may still cause backpressure;
// never retry a failed admission or bypass the broker's resource limits.
async fn dispatch_parallel_reads<F,Fut>(batch:Vec<ParallelCall>,dispatch:&mut F)->Result<Vec<Value>,ToolFailure>
where F:FnMut(String,Map<String,Value>)->Fut,
      Fut:std::future::Future<Output=Result<Value,ToolFailure>>,
{
    let mut calls=batch.into_iter();
    let mut values=Vec::with_capacity(calls.len());
    loop {
        let wave=calls.by_ref().take(crate::worker_controller::OUTBOUND_QUEUE_SLOTS)
            .map(|call|dispatch(call.name,call.arguments)).collect::<Vec<_>>();
        if wave.is_empty() {break;}
        // Await every started read even when one fails. Do not dispatch
        // a later wave after an error; preserve input order on success.
        let results=futures_util::future::join_all(wave).await;
        values.extend(results.into_iter().collect::<Result<Vec<_>,_>>()?);
    }
    Ok(values)
}

async fn send_frame(input:&mut tokio::process::ChildStdin,value:&Value)->Result<(),ToolFailure>{
    let bytes=serde_json::to_vec(value).map_err(|_|ToolFailure("CODE_MODE_INVALID_FRAME"))?;
    send_bytes(input,&bytes).await
}

async fn send_bytes(input:&mut tokio::process::ChildStdin,bytes:&[u8])->Result<(),ToolFailure>{
    if bytes.len()>=FRAME_BYTES {return Err(ToolFailure("CODE_MODE_LIMIT"));}
    input.write_all(bytes).await.map_err(|_|ToolFailure("CODE_MODE_RUNNER_FAILED"))?;
    input.write_all(b"\n").await.map_err(|_|ToolFailure("CODE_MODE_RUNNER_FAILED"))?;
    Ok(())
}

/// run_child
///
/// @description Internal entry point. Linux syscall allowlist denies files,
/// sockets, new processes and exec. Only the JSON pipe bridge is exposed to JS.
pub fn run_child()->ExitCode {
    if child_main().is_ok() {ExitCode::SUCCESS} else {ExitCode::FAILURE}
}

fn child_main()->Result<(),Box<dyn std::error::Error>> {
    #[cfg(not(target_os="linux"))]
    return Err("unsupported runner OS".into());
    #[cfg(target_os="linux")]
    {
        // Close inherited descriptors before loading any script, even if a
        // host integration failed to set CLOEXEC.
        if unsafe {libc::syscall(libc::SYS_close_range,3u32,u32::MAX,0u32)}!=0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let runtime=Runtime::new()?;
        runtime.set_memory_limit(HEAP_BYTES);
        runtime.set_max_stack_size(STACK_BYTES);
        let context=Context::full(&runtime)?;
        isolate_linux()?;
        let mut line=String::new();
        std::io::stdin().lock().take((FRAME_BYTES+1) as u64).read_line(&mut line)?;
        if line.len()>FRAME_BYTES {return Err("frame limit".into());}
        let input:Value=serde_json::from_str(&line)?;
        let code=input["code"].as_str().ok_or("invalid script")?;
        if code.len()>SCRIPT_BYTES {return Err("script limit".into());}
        context.with(|ctx|->Result<(),Box<dyn std::error::Error>> {
            ctx.globals().set("__call",Func::from(|name:String,arguments:String|->rquickjs::Result<String>{
                let call=||->Result<String,Box<dyn std::error::Error>>{
                    if arguments.len()>FRAME_BYTES {return Err("frame limit".into());}
                    let args:Value=serde_json::from_str(&arguments)?;
                    let frame=if name=="__parallel" {
                        serde_json::to_string(&json!({"kind":"parallel","calls":args}))?
                    } else {
                        serde_json::to_string(&json!({"kind":"call","name":name,"arguments":args}))?
                    };
                    if frame.len()>=FRAME_BYTES {return Err("frame limit".into());}
                    let mut stdout=std::io::stdout().lock();
                    writeln!(stdout,"{frame}")?;
                    stdout.flush()?;
                    drop(stdout);
                    let mut result=String::new();
                    std::io::stdin().lock().take((FRAME_BYTES+1) as u64).read_line(&mut result)?;
                    if result.len()>FRAME_BYTES || result.is_empty() {return Err("bridge closed".into());}
                    Ok(result)
                };
                call().map_err(|_|rquickjs::Error::Unknown)
            }))?;
            let bootstrap=r#"
                const tools = (() => {
                    const call = globalThis.__call;
                    const parse = JSON.parse;
                    const stringify = JSON.stringify;
                    const names = ["runtime_info","terminal_list","workspace_exec","artifact_collect","image_read","file_read","file_read_multi","file_write","file_patch","batch_patch","patch_undo","patch_history","diagnostics","code_intel","repo_profile","file_glob","code_outline","process_start","process_status","process_stop","process_logs","process_wait","repo_snapshot","git_diff","code_search","check_run"];
                    const api = Object.create(null);
                    for (const name of names) api[name] = (args = {}) => parse(call(name, stringify(args)));
                    api.parallel = (calls) => parse(call("__parallel", stringify(calls)));
                    return Object.freeze(api);
                })();
                delete globalThis.__call;
            "#;
            ctx.eval::<(),_>(bootstrap)?;
            // The script is a function body. Synchronous tool calls yield to the
            // Rust parent over pipes; no async or module loader is installed.
            let script=format!("JSON.stringify((function(){{'use strict';\n{code}\n}})())");
            let value:String=match ctx.eval(script) {
                Ok(value)=>value,
                Err(_)=>{
                    // A synchronous script failure (syntax error, throw, or
                    // await/async) is reported as its own frame so the parent
                    // does not misclassify it as a runner crash. No script
                    // text or host error detail is forwarded.
                    let frame=serde_json::to_string(&json!({"kind":"error"}))?;
                    let mut stdout=std::io::stdout().lock();
                    writeln!(stdout,"{frame}")?;
                    stdout.flush()?;
                    return Ok(());
                }
            };
            if value.len()>OUTPUT_BYTES {return Err("output limit".into());}
            let result:Value=serde_json::from_str(&value)?;
            let frame=serde_json::to_string(&json!({"kind":"return","value":result}))?;
            if frame.len()>=FRAME_BYTES {return Err("frame limit".into());}
            let mut stdout=std::io::stdout().lock();
            writeln!(stdout,"{frame}")?;
            stdout.flush()?;
            Ok(())
        })
    }
}

#[cfg(target_os="linux")]
fn isolate_linux()->std::io::Result<()> {
    use libc::{sock_filter,sock_fprog};
    // Fail closed on architectures without an explicit audit architecture.
    #[cfg(target_arch="x86_64")]
    const ARCH:u32=0xc000003e;
    #[cfg(target_arch="aarch64")]
    const ARCH:u32=0xc00000b7;
    #[cfg(not(any(target_arch="x86_64",target_arch="aarch64")))]
    const ARCH:u32=0;
    if ARCH==0 {return Err(std::io::Error::other("unsupported runner architecture"));}
    let mut filter=vec![
        sock_filter{code:0x20,jt:0,jf:0,k:4}, // seccomp_data.arch
        sock_filter{code:0x15,jt:1,jf:0,k:ARCH},
        sock_filter{code:0x06,jt:0,jf:0,k:0x80000000}, // kill process
        sock_filter{code:0x20,jt:0,jf:0,k:0}, // syscall number
    ];
    for syscall in [libc::SYS_read,libc::SYS_write,libc::SYS_close,libc::SYS_fstat,
        libc::SYS_mmap,libc::SYS_munmap,libc::SYS_mprotect,libc::SYS_brk,libc::SYS_mremap,
        libc::SYS_madvise,libc::SYS_futex,libc::SYS_clock_gettime,libc::SYS_getrandom,
        libc::SYS_rt_sigaction,libc::SYS_rt_sigprocmask,libc::SYS_rt_sigreturn,
        libc::SYS_getpid,libc::SYS_gettid,libc::SYS_sched_yield,libc::SYS_exit,libc::SYS_exit_group] {
        filter.push(sock_filter{code:0x15,jt:0,jf:1,k:syscall as u32});
        filter.push(sock_filter{code:0x06,jt:0,jf:0,k:0x7fff0000}); // allow
    }
    filter.push(sock_filter{code:0x06,jt:0,jf:0,k:0x00050000|libc::EPERM as u32});
    let program=sock_fprog{len:filter.len() as u16,filter:filter.as_mut_ptr()};
    // SAFETY: valid rlimit and BPF structures remain alive for these synchronous
    // syscalls. The kernel copies the filter before returning.
    unsafe {
        for (resource,limit) in [(libc::RLIMIT_AS,128*1024*1024),(libc::RLIMIT_CPU,5),(libc::RLIMIT_CORE,0)] {
            let bound=libc::rlimit{rlim_cur:limit,rlim_max:limit};
            if libc::setrlimit(resource,&bound)!=0 {return Err(std::io::Error::last_os_error());}
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS,1,0,0,0)!=0
            || libc::prctl(libc::PR_SET_SECCOMP,2,&program)!=0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod parallel_tests {
    use super::*;
    use std::{cell::Cell,rc::Rc};

    fn batch()->Vec<ParallelCall> {
        let count = crate::worker_controller::OUTBOUND_QUEUE_SLOTS * 2;
        (0..count).map(|i|ParallelCall {name:"file_read".into(),arguments:Map::from_iter([("index".into(),json!(i))])}).collect()
    }

    #[tokio::test]
    async fn parallel_reads_use_outbound_slots_and_preserve_input_order() {
        let active=Rc::new(Cell::new(0usize));
        let peak=Rc::new(Cell::new(0usize));
        let mut dispatch=|_:String,args:Map<String,Value>| {
            let active=active.clone();let peak=peak.clone();
            async move {
                let i=args["index"].as_u64().unwrap();
                active.set(active.get()+1);peak.set(peak.get().max(active.get()));
                tokio::time::sleep(Duration::from_millis(if i.is_multiple_of(2) {15}else{1})).await;
                active.set(active.get()-1);
                Ok(json!(i))
            }
        };
        let count = crate::worker_controller::OUTBOUND_QUEUE_SLOTS * 2;
        let expected: Vec<Value> = (0..count).map(|i| json!(i)).collect();
        let result=dispatch_parallel_reads(batch(),&mut dispatch).await.unwrap();
        assert_eq!(result,expected);
        assert_eq!(peak.get(),crate::worker_controller::OUTBOUND_QUEUE_SLOTS);
        assert_eq!(active.get(),0);
    }

    #[tokio::test]
    async fn failed_wave_finishes_admitted_reads_and_skips_later_wave() {
        let started=Rc::new(Cell::new(0usize));
        let finished=Rc::new(Cell::new(0usize));
        let mut dispatch=|_:String,args:Map<String,Value>| {
            let started=started.clone();let finished=finished.clone();
            async move {
                started.set(started.get()+1);
                let i=args["index"].as_u64().unwrap();
                tokio::time::sleep(Duration::from_millis(if i==0 {1}else{15})).await;
                finished.set(finished.get()+1);
                if i==0 {Err(ToolFailure("WORKER_BACKPRESSURE"))}else{Ok(json!(i))}
            }
        };
        let result=dispatch_parallel_reads(batch(),&mut dispatch).await;
        assert_eq!(result.unwrap_err().code(),"WORKER_BACKPRESSURE");
        assert_eq!(started.get(),crate::worker_controller::OUTBOUND_QUEUE_SLOTS);
        assert_eq!(finished.get(),crate::worker_controller::OUTBOUND_QUEUE_SLOTS);
    }
}
