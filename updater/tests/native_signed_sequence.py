#!/usr/bin/env python3
"""Owner-invoked Linux AMD64 DEV qualification; no production installation.

Use only private disposable binaries built from the current DEV source.
The caller creates a /tmp/batch3-signed-*/ directory with marker fixture-only
("signed native DEV qualification\n"), gateway, executor, executor-partial, worker-{3.0.5,
3.0.6,3.0.7}, updater-{0.1.4,0.1.5,0.1.6}. See updater/README.md.
Every workload is unprivileged and loopback-only in the existing DEV slice.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
import uuid

SLICE = "rust-worker-dev.slice"
VERSIONS = {"worker": ("3.0.5", "3.0.6", "3.0.7"),
            "updater": ("0.1.4", "0.1.5", "0.1.6")}
WORKER_FILES = ("worker_mcp-darwin-amd64", "worker_mcp-darwin-arm64",
                "worker_mcp-linux-386", "worker_mcp-linux-amd64",
                "worker_mcp-linux-arm64", "worker_mcp-linux-armv7",
                "worker_mcp-windows-amd64.exe", "worker_mcp-windows-arm64.exe",
                "WORKER_RELEASE")


def run(*args):
    return subprocess.run(list(map(str, args)), check=True, capture_output=True, text=True).stdout


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hash_file(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def wait_until(check, seconds=25, delay=0.02):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = check()
        if result:
            return result
        time.sleep(delay)
    raise RuntimeError("qualification deadline")


def own(path, account):
    for entry in [path, *path.rglob("*")]:
        if entry.is_symlink():
            raise RuntimeError("symlink in disposable fixture")
        os.chown(entry, account.pw_uid, account.pw_gid)


def write_json(path, value, mode=0o600):
    if path.exists():
        path.chmod(0o600)
    path.write_text(json.dumps(value))
    path.chmod(mode)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def text(path):
    return path.read_text(errors="replace")


def slice_empty():
    return run("systemctl", "show", SLICE, "-p", "TasksCurrent", "--value").strip() == "0"


class Services:
    def __init__(self, root, tag):
        self.root, self.tag, self.units, self.round = root, tag, [], 0

    def start(self, role, args, env=None):
        unit = f"rust-worker-dev-seq-{self.tag}-{self.round}-{role}.service"
        log = self.root / f"{self.round}-{role}.log"
        command = ["systemd-run", "--quiet", "--unit="+unit, "--slice="+SLICE,
                   "--uid=rust-worker-dev", "--gid=rust-worker-dev", "--wait", "--pipe",
                   "--collect", "-p", "IPAddressAllow=localhost", "-p", "IPAddressDeny=any",
                   "-p", "Delegate=yes", "-p", "DelegateSubgroup=controller",
                   "-p", "NoNewPrivileges=yes", "-p", "CapabilityBoundingSet=",
                   "-p", "AmbientCapabilities=", "-p", "KillMode=control-group",
                   "-p", "Restart=no", "-p", "RuntimeMaxSec=100s", "-p", "TimeoutStopSec=15s"]
        command += ["--setenv="+k+"="+v for k, v in (env or {}).items()]
        with log.open("w") as stream:
            child = subprocess.Popen(command+list(map(str,args)), stdout=stream, stderr=subprocess.STDOUT)
        item = (unit, child, log)
        self.units.append(item)
        return item

    @staticmethod
    def pid(item):
        return int(run("systemctl","show",item[0],"-p","MainPID","--value"))

    @staticmethod
    def stop(item, graceful=False):
        if graceful:
            run("systemctl","kill","--kill-whom=main","--signal=SIGTERM",item[0])
            assert item[1].wait(timeout=20) == 0, text(item[2])
        else:
            run("systemctl","stop",item[0])
            item[1].wait(timeout=20)

    def cleanup(self):
        for unit, child, _ in self.units:
            subprocess.run(["systemctl","stop",unit],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            child.wait(timeout=20)
        assert slice_empty(), "DEV cleanup not confirmed"


def tls(gw):
    run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",gw/"ca.key","-out",gw/"ca.pem",
        "-days","1","-subj","/CN=Native signed DEV CA","-addext","basicConstraints=critical,CA:TRUE",
        "-addext","keyUsage=critical,keyCertSign,cRLSign","-addext","subjectKeyIdentifier=hash")
    run("openssl","req","-new","-newkey","rsa:2048","-nodes","-keyout",gw/"leaf.key","-out",gw/"leaf.csr","-subj","/CN=127.0.0.1")
    (gw/"tls.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
    run("openssl","x509","-req","-in",gw/"leaf.csr","-CA",gw/"ca.pem","-CAkey",gw/"ca.key","-CAcreateserial","-outform","DER","-out",gw/"tls-cert.der","-days","1","-extfile",gw/"tls.ext")
    run("openssl","pkcs8","-topk8","-nocrypt","-in",gw/"leaf.key","-outform","DER","-out",gw/"tls-key.der")
    (gw/"tls-key.der").chmod(0o600)


def signed_bundles(base, root):
    bundles, keys = {}, {}
    for component, versions in VERSIONS.items():
        signer=root/("signer-"+component)
        signer.mkdir(mode=0o700)
        run("openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",signer/"key.pem")
        run("openssl","pkey","-in",signer/"key.pem","-pubout","-out",signer/"pub.pem")
        run("openssl","pkey","-in",signer/"key.pem","-pubout","-outform","DER","-out",signer/"pub.der")
        keys[component]=(hash_file(signer/"pub.der"), (signer/"pub.pem").read_bytes())
        for version in versions:
            image=base/(component+"-"+version)
            identity=run(image, "version" if component=="worker" else "release-version")
            assert version in identity and "linux/amd64" in identity
            commit=identity.split("commit=")[1].split()[0]
            metadata=(("component=updater\n" if component=="updater" else "")+
                      f"version={version}\ncommit={commit}\n").encode()
            names=WORKER_FILES if component=="worker" else ("mcp-worker-updater-linux-amd64","UPDATER_RELEASE")
            hashes=[digest(metadata) if name.endswith("_RELEASE") else
                    hash_file(image) if name in ("worker_mcp-linux-amd64","mcp-worker-updater-linux-amd64") else
                    digest(("fixture-only:"+name+version).encode()) for name in names]
            manifest="".join(f"{h}  {name}\n" for h,name in zip(hashes,names)).encode()
            (signer/"manifest").write_bytes(manifest)
            run("openssl","dgst","-sha256","-sign",signer/"key.pem","-out",signer/"sig",signer/"manifest")
            bundles[component,version]=({"version":version,"commit":commit,"manifest_sha256":digest(manifest)},
                                       manifest,(signer/"sig").read_bytes(),metadata)
        shutil.rmtree(signer)
    assert keys["worker"][0]!=keys["updater"][0]
    return bundles,keys


def prefix(component):
    return "release-" if component=="worker" else "updater-release-"


def trust_snapshot(home,component):
    return {p.name:hash_file(p) for p in home.glob(prefix(component)+"*")}


def qualify(base,kind,account):
    root=base/(kind+"-sequence")
    root.mkdir(mode=0o700)
    gw=root/"gateway"
    gw.mkdir(mode=0o700)
    services=Services(root,base.name.split(".")[-1]+"-"+kind)
    try:
        p1,p2=port(),port()
        assert p1!=p2
        origin,trial=f"https://127.0.0.1:{p1}",f"https://127.0.0.1:{p2}"
        config={"port":p1,"admin_username":"fixture-admin","admin_password":uuid.uuid4().hex,
                "session_secret":uuid.uuid4().hex+uuid.uuid4().hex,
                "application_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
        (gw/"mcp_worker.sqlite").touch(mode=0o600)
        write_json(gw/"config.json",config)
        tls(gw)
        bundles,keys=signed_bundles(base,root)
        kinds={"target":kind,"peer":"updater" if kind=="worker" else "worker"}
        ids={}
        helper=hash_file(base/"worker-3.0.5")
        for role,component in kinds.items():
            home=root/role
            home.mkdir(mode=0o700)
            (home/"logs").mkdir(mode=0o700)
            work=root/(role+"-work")
            work.mkdir(mode=0o700)
            (work/"probe.txt").write_text(role+"-online")
            (home/"fixture-only").write_text("mcp-updater-disposable-fixture\n")
            version=VERSIONS[component][0]
            shutil.copyfile(base/(component+"-"+version),home/"worker")
            (home/"worker").chmod(0o700)
            shutil.copyfile(gw/"ca.pem",home/"ca.pem")
            (home/"ca.pem").chmod(0o600)
            if component=="updater":
                shutil.copyfile(base/"worker-3.0.5",home/"worker-maintenance")
                (home/"worker-maintenance").chmod(0o500)
            release=bundles[component,version][0]
            for name,value in release.items():
                (home/(prefix(component)+name.replace("_","-"))).write_text(value)
            (home/(prefix(component)+"key-sha256")).write_text(keys[component][0])
            (home/(prefix(component)+"public-key.pem")).write_bytes(keys[component][1])
            run("openssl","genpkey","-algorithm","ED25519","-out",home/"worker.key")
            run("openssl","pkey","-in",home/"worker.key","-pubout","-out",home/"worker.pub")
            ids[role]=str(uuid.uuid4())
            now=datetime.datetime.now(datetime.timezone.utc).isoformat()
            write_json(home/"config.json",{"server_url":origin,"worker_name":role,"profile_name":role,
                       "tmux_session":"","tmux_created_by_worker":False,"allowed_roots":[str(work)],
                       "allow_shell":False,"allow_insecure_http":False,"max_job_ms":300000,"updated_at":now})
            write_json(home/"state.json",{"private_key":text(home/"worker.key"),"public_key":text(home/"worker.pub"),
                       "worker_id":ids[role],"name":role,"server_url":origin,"enrolled_at":now})
            (home/"worker.key").unlink()
        target,peer=root/"target",root/"peer"
        identity=lambda home:(home.stat().st_ino,hash_file(home/"state.json"),hash_file(home/"config.json"))
        original_identity=identity(target),identity(peer)
        peer_trust=trust_snapshot(peer,kinds["peer"])
        own(root,account)
        bootstrap=services.start("bootstrap",[base/"gateway","dev-serve",gw])
        wait_until(lambda:"Development gateway listening" in text(bootstrap[2]))
        services.stop(bootstrap)
        token=uuid.uuid4().hex+uuid.uuid4().hex
        with sqlite3.connect(gw/"mcp_worker.sqlite") as db:
            for role in kinds:
                db.execute("INSERT INTO workers (id,name,public_key,capabilities_json,created_at,updated_at) VALUES (?,?,?,?,?,?)",
                           (ids[role],role,text(root/role/"worker.pub"),'["artifact.collect"]',"2026-12-15","2026-12-15"))
            db.execute("INSERT INTO mcp_oauth_clients (id,client_id,client_secret_hash,display_name,principal_id,profile_id,redirect_uris_json,allowed_scopes_json,created_at,updated_at) VALUES ('test-row','test-client','synthetic','test-dev','principal-test','profile-test','[]','[\"mcp_worker.terminal\"]','2026-12-15','2026-12-15')")
            db.execute("INSERT INTO mcp_oauth_access_tokens (id,token_hash,client_id,principal_id,resource,scopes_json,expires_at,created_at) VALUES ('test-token',?,'test-client','principal-test',?,'[\"mcp_worker.terminal\"]','2099-12-31T00:00:00Z','2026-12-15')",
                       (digest(token.encode()),origin+"/mcp"))
        ctx=ssl.create_default_context(cafile=str(gw/"ca.pem"))
        def rpc(name,args):
            payload={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}}
            req=urllib.request.Request(origin+"/mcp",data=json.dumps(payload).encode(),
                   headers={"Authorization":"Bearer "+token,"Accept":"application/json, text/event-stream",
                            "Content-Type":"application/json","MCP-Protocol-Version":"2025-03-26"})
            with urllib.request.urlopen(req,context=ctx,timeout=8) as response:
                body=response.read().decode()
            reply=json.loads(body) if body.startswith("{") else next(json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ") and '"id"' in line)
            return reply["result"]
        def probe(role):
            result=rpc("artifact_collect",{"worker":ids[role],"path":str(root/(role+"-work")/"probe.txt")})
            return not result.get("isError") and result.get("structuredContent",{}).get("text")==role+"-online"
        floor=VERSIONS[kind][0]
        archives={}
        for number,mode in enumerate(("accept","invalid_signature","preparation","applying","verifying",
                                      "restart_before","partial_commit","restart_after"),1):
            services.round=number
            next_version=VERSIONS[kind][1] if number==1 else VERSIONS[kind][2]
            previous=bundles[kind,floor][0]
            release,manifest,signature,metadata=bundles[kind,next_version]
            shutil.copyfile(base/(kind+"-"+next_version),target/"candidate-input")
            (target/"candidate-input").chmod(0o700)
            for name,body in [("signed-manifest",manifest),("signed-manifest.sig",signature),("signed-metadata",metadata)]:
                (target/name).write_bytes(b"invalid signature" if mode=="invalid_signature" and name=="signed-manifest.sig" else body)
            app={"transaction":str(uuid.uuid4()),"target":ids["target"],"peer":ids["peer"],
                 "previous_sha256":hash_file(target/"worker"),"peer_sha256":hash_file(peer/"worker"),
                 "version":next_version,"artifact_sha256":hash_file(target/"candidate-input")}
            write_json(gw/"pair-approval.json",app,0o444)
            write_json(peer/"pair-approval.json",app,0o400)
            approval_pin=hash_file(gw/"pair-approval.json")
            evidence={"transaction":app["transaction"],"target_id":ids["target"],"peer_id":ids["peer"],
                      "approval_sha256":approval_pin,"artifact_sha256":app["artifact_sha256"],"release":release,"key_sha256":keys[kind][0]}
            if kind=="updater":
                evidence["component"]="updater"
            write_json(gw/"pair-acceptance.json",evidence,0o444)
            config["pair_trial"]={"port":p2,"approval_sha256":approval_pin,"owner_user_id":None,
                                  "mcp_client_id":"test-client","signed_acceptance_sha256":hash_file(gw/"pair-acceptance.json")}
            write_json(gw/"config.json",config)
            own(root,account)
            g=services.start("gateway",[base/"gateway","dev-serve",gw])
            wait_until(lambda:"DEV_PAIR_LISTENING" in text(g[2]) and "Development gateway listening" in text(g[2]))
            peer_args=[peer/"worker","dev-owner",helper,"dev-maintenance-daemon",peer] if kind=="worker" else [peer/"worker","dev-pair-daemon",peer]
            p=services.start("peer",peer_args,{"HOME":str(peer),"SSL_CERT_FILE":str(peer/"ca.pem"),"MCP_WORKER_PAIR_APPROVAL_SHA256":approval_pin})
            wait_until(lambda:(peer/"connection-receipt.json").exists())
            peer_pid=services.pid(p)
            wait_until(lambda:probe("peer"))
            hp="-" if kind=="worker" else helper
            # The instrumented fixture differs only by a SIGSTOP after the
            # first durable trust field write. Never use it for normal trials.
            executor=base/("executor-partial" if mode in ("partial_commit","restart_after") else "executor")
            t=services.start("target",[executor,"dev-pair-trial",target,peer,peer_pid,"signed-"+kind,hp,
                gw/"pair-approval.json",approval_pin,release["version"],release["commit"],release["manifest_sha256"],trial])
            j=target/"journal.json"
            intent=target/"recovery.json"
            owner_pid=wait_until(lambda:services.pid(t) or None)
            def phase():
                return json.loads(text(j))["phase"] if j.exists() else None

            def checkpoint():
                with sqlite3.connect(gw/"mcp_worker.sqlite",timeout=2) as db:
                    row=db.execute("SELECT value FROM system_settings WHERE key=?",("dev.signed_pair."+app["transaction"],)).fetchone()
                    return json.loads(row[0]) if row else None

            def restart_gateway():
                # Only the exact disposable Gateway unit is killed. Its
                # database and private config survive. No new admission.
                old_receipt=text(peer/"connection-receipt.json")
                run("systemctl","kill","--kill-whom=all","--signal=SIGKILL",g[0])
                assert g[1].wait(timeout=20)!=0
                restarted=services.start("gateway-restarted",[base/"gateway","dev-serve",gw])
                wait_until(lambda:"Development gateway listening" in text(restarted[2]))
                wait_until(lambda:(peer/"connection-receipt.json").exists()
                           and text(peer/"connection-receipt.json")!=old_receipt)
                return restarted

            if mode=="invalid_signature":
                wait_until(lambda:"DEV_PAIR_PREPARATION_ABORTED" in text(t[2]))
                assert not j.exists() and not intent.exists()
                marker=target/("preparation-abort-"+app["transaction"].replace("-","")+".json")
                assert marker.exists() and hash_file(target/"worker")==app["previous_sha256"]
                wait_until(lambda:probe("target"))
                assert checkpoint()["terminal"]["phase"]=="preparation_aborted"
                assert rpc("code_mode",{"worker":ids["target"],"cross_update":app["transaction"]}).get("isError")
                run("systemctl","kill","--kill-whom=main","--signal=SIGTERM",t[0])
                assert t[1].wait(timeout=20)!=0
                assert probe("peer") and services.pid(p)==peer_pid
                assert (identity(target),identity(peer))==original_identity
                print("NATIVE_SIGNED_ABORT_PASS",kind,"floor="+floor,flush=True)
                services.stop(p)
                services.stop(g)
                continue
            if mode=="preparation":
                wait_until(intent.exists,delay=0.0005)
                os.kill(owner_pid,signal.SIGSTOP)
                assert not j.exists(),"missed preparation crash boundary"
                recovery_pin=hash_file(intent)
                rid=app["transaction"].replace("-","")
                run("systemctl","kill","--kill-whom=all","--signal=SIGKILL",t[0])
                assert t[1].wait(timeout=20)!=0
            else:
                wait_until(lambda:phase()=="staged")
                assert not probe("target"),"fenced target accepted an ordinary job"
                assert probe("peer")
                initial=json.loads(text(j))
                rid,recovery_pin=initial["transaction_id"],initial["recovery_sha256"]
                errors=[]
                paused=[]
                def crash():
                    try:
                        boundary="applying" if mode=="restart_before" else "verifying" if mode=="partial_commit" else mode
                        if mode in ("partial_commit","restart_after"):
                            # The disposable instrumented executor has stopped
                            # itself after syncing the first trust rename.
                            wait_until(lambda:phase()=="verifying"
                                and text(target/(prefix(kind)+"version"))==next_version
                                and "\nState:\tT" in Path(f"/proc/{owner_pid}/status").read_text())
                            assert text(target/(prefix(kind)+"manifest-sha256"))==previous["manifest_sha256"]
                            assert (target/"signed-acceptance.json").exists()
                            assert checkpoint()["accepted_commit"]==release["commit"]
                            assert checkpoint()["terminal"] is None
                            if mode=="restart_after":
                                paused.append(owner_pid)
                                return
                        else:
                            wait_until(lambda:phase()==boundary,delay=0.0005)
                            os.kill(owner_pid,signal.SIGSTOP)
                            assert phase()==boundary,"missed crash boundary"
                        if mode=="restart_before":
                            assert checkpoint()["accepted_commit"] is None
                        run("systemctl","kill","--kill-whom=all","--signal=SIGKILL",t[0])
                    except Exception as exc:
                        errors.append(str(exc))
                thread=threading.Thread(target=crash) if mode!="accept" else None
                if thread:
                    thread.start()
                reply=rpc("code_mode",{"worker":ids["target"],"cross_update":app["transaction"]})
                assert reply["structuredContent"]["state"]=="admitted",reply
                if thread:
                    thread.join(timeout=30)
                    assert not thread.is_alive() and not errors,errors
                    if mode=="restart_after":
                        assert phase()=="verifying"
                        assert checkpoint()["accepted_commit"]==release["commit"]
                        assert checkpoint()["terminal"] is None
                        target_receipt=text(target/"connection-receipt.json")
                        g=restart_gateway()
                        assert checkpoint()["accepted_commit"]==release["commit"]
                        assert checkpoint()["terminal"] is None
                        assert checkpoint()["unknown_reported"]
                        wait_until(lambda:(target/"connection-receipt.json").exists()
                                   and text(target/"connection-receipt.json")!=target_receipt)
                        assert not probe("target"),"partial trust must remain fenced after restart"
                        assert rpc("code_mode",{"worker":ids["target"],"cross_update":app["transaction"]}).get("isError")
                        for executor_pid in paused:
                            os.kill(executor_pid,signal.SIGCONT)
                        wait_until(lambda:phase()=="accepted")
                        wait_until(lambda:probe("peer"))
                    else:
                        assert t[1].wait(timeout=20)!=0
                        assert phase()==("applying" if mode=="restart_before" else "verifying" if mode=="partial_commit" else mode)
                        if mode=="restart_before":
                            g=restart_gateway()
                            assert checkpoint()["principal"] is not None
                            assert checkpoint()["accepted_commit"] is None
                            assert checkpoint()["unknown_reported"]
                            assert rpc("code_mode",{"worker":ids["target"],"cross_update":app["transaction"]}).get("isError")
                            wait_until(lambda:probe("peer"))
            local_args=[target,"signed-"+kind,hp,rid,recovery_pin]
            if mode in ("accept","restart_after"):
                wait_until(lambda:"DEV_PAIR_ACCEPTED" in text(t[2]) or t[1].poll() is not None)
                assert t[1].poll() is None,text(t[2])
                assert phase()=="accepted" and hash_file(target/"worker")==app["artifact_sha256"]
                floor=next_version
                expected=release
                active=t
            else:
                assert probe("peer") and services.pid(p)==peer_pid
                bad=services.start("wrong-pin",[base/"executor","dev-pair-recover",*local_args[:-1],"0"*64])
                assert bad[1].wait(timeout=20)!=0
                active=services.start("recover",[base/"executor","dev-pair-recover",*local_args])
                wait_until(lambda:"DEV_PAIR_RECOVERED" in text(active[2]) or active[1].poll() is not None)
                assert active[1].poll() is None,text(active[2])
                assert phase()=="rolled_back" and hash_file(target/"worker")==app["previous_sha256"]
                expected=previous
            wait_until(lambda:probe("target"),seconds=20)
            terminal=checkpoint()["terminal"]
            assert terminal["phase"]==("accepted" if mode in ("accept","restart_after") else "rolled_back"),terminal
            if mode=="accept":
                # Test-only exact byte perturbation: an accepted journal
                # alone is insufficient if its current trust no longer matches.
                field=target/(prefix(kind)+"manifest-sha256")
                original=field.read_bytes()
                field.write_text(previous["manifest_sha256"])
                assert not probe("target"),"changed terminal trust authorized ordinary work"
                field.write_bytes(original)
                wait_until(lambda:probe("target"))
            assert rpc("code_mode",{"worker":ids["target"],"cross_update":app["transaction"]}).get("isError")
            assert probe("peer") and services.pid(p)==peer_pid
            services.stop(active,graceful=True)
            for name,value in expected.items():
                assert text(target/(prefix(kind)+name.replace("_","-")))==value
            assert trust_snapshot(peer,kinds["peer"])==peer_trust
            assert (identity(target),identity(peer))==original_identity
            retained={name:hash_file(target/name) for name in ("journal.json","recovery.json","previous","candidate","signed-acceptance.json") if (target/name).exists()}
            archive=services.start("archive",[base/"executor","dev-pair-archive",*local_args])
            assert archive[1].wait(timeout=30)==0,text(archive[2])
            archives[rid]=retained
            for old_id,files in archives.items():
                hist=target/("history-"+old_id)
                assert (hist/"retired.json").exists()
                assert all(hash_file(hist/name)==value for name,value in files.items())
            assert all(not (target/name).exists() for name in retained)
            print("NATIVE_SIGNED_SEQUENCE_PASS",kind,mode,"floor="+floor,"archives="+str(len(archives)),flush=True)
            services.stop(p)
            services.stop(g)
        assert floor==VERSIONS[kind][2] and len(archives)==7
        with sqlite3.connect(gw/"mcp_worker.sqlite") as db:
            rows=db.execute("SELECT request_payload,response_payload FROM mcp_request_audit WHERE tool_name='cross_update' AND mcp_method='code_mode/subcall'").fetchall()
            per_uuid={}
            for request,response in rows:
                if request and response:
                    per_uuid.setdefault(json.loads(request)["invocation"],[]).append(json.loads(response)["phase"])
            records=[json.loads(row[0]) for row in db.execute("SELECT value FROM system_settings WHERE key LIKE 'dev.signed_pair.%'")]
        assert len(records)==8
        for record in records:
            transaction=record["approval"]["transaction"]
            phases=per_uuid.get(transaction,[])
            if record["principal"] is None:
                assert "admitted" not in phases and "committed_reported" not in phases and "rolled_back_reported" not in phases
            else:
                assert phases.count("admitted")==1,phases
                assert phases.count("signed_acceptance_authorized")==int(record["accepted_commit"] is not None),phases
                assert phases.count("outcome_unknown")==int(record["unknown_reported"]),phases
                outcome="committed_reported" if record["terminal"]["phase"]=="accepted" else "rolled_back_reported"
                assert phases.count(outcome)==1,phases
                assert phases.count("committed_reported")+phases.count("rolled_back_reported")==1,phases
        print("AUDIT_PER_TRANSACTION_PASS",kind,len(records),flush=True)
    except Exception:
        for path in root.glob("*.log"):
            print(path.name,text(path)[-1800:],flush=True)
        raise
    finally:
        services.cleanup()
        shutil.rmtree(root)


def main():
    assert os.geteuid()==0 and sys.platform=="linux"
    assert slice_empty()
    assert run("systemctl","show",SLICE,"-p","Delegate","--value").strip()=="no"
    assert run("systemctl","show",SLICE,"-p","ControlGroup","--value").strip()=="/rust.slice/rust-worker.slice/rust-worker-dev.slice"
    base=Path(sys.argv[1])
    assert base==base.resolve() and base.parent==Path("/tmp") and base.name.startswith("batch3-signed-")
    assert text(base/"fixture-only")=="signed native DEV qualification\n"
    for path in [base/"gateway",base/"executor",base/"executor-partial",*(base/(kind+"-"+v) for kind,versions in VERSIONS.items() for v in versions)]:
        assert path.is_file() and not path.is_symlink()
    account=pwd.getpwnam("rust-worker-dev")
    os.umask(0o077)
    own(base,account)
    for kind in ("worker","updater"):
        qualify(base,kind,account)
    print("ALL_NATIVE_SIGNED_SEQUENCE_CASES_PASS",flush=True)


if __name__=="__main__":
    main()
