#!/usr/bin/env python3
"""Local build driver. No Git writes, approval creation or deployment."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
COMPONENTS = {"gateway": "gateway", "worker": "worker",
              "updater": "updater", "ui": "web"}
GNU = "rust@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c"
MUSL = "rust@sha256:1516edc7c08f794dd10cb88f2d23e07d1b95867cd381c1c2178030918166d391"
NODE = "node@sha256:2d178f2785b96dfbf62a416ca2e40f50e30150b4ff3320d706f0d96e90600eb3"
COMMON = [".cargo/config.toml", "scripts/Dockerfile.builder", "rust-toolchain.toml",
          "scripts/build.sh", "scripts/verify.sh"]


def require(condition, message):
    if not condition:
        raise SystemExit("Direct build refused: " + message)


def run(*args, capture=False):
    return subprocess.run(args, cwd=ROOT, check=True, text=capture,
                          stdout=subprocess.PIPE if capture else None).stdout


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def input_names(component, names):
    crate = COMPONENTS[component]
    if component == "ui":
        names = [name for name in names if name.startswith(("web/src/", "web/public/"))
                 or name.startswith(("web/tsconfig.", "web/vite.config.")) or name in {"web/index.html", "web/package.json", "web/package-lock.json",
                             "web/vite.config.ts", "web/tsconfig.json", "web/tsconfig.app.json",
                             "web/tsconfig.node.json", "web/.oxlintrc.json"}]
    else:
        names = [name for name in names if name.startswith(
            (crate + "/src/", crate + "/installers/"))
            or name in {crate + "/" + item for item in
                        ("Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain.toml",
                         "tests/fixtures/baseline-contracts.json")}]
        names += COMMON
    return sorted(set(names))


def source_files(component):
    crate = COMPONENTS[component]
    names = run("git", "ls-files", "-z", "--cached", "--others",
                "--exclude-standard", "--", crate, capture=True).split("\0")
    if component != "ui":
        for name in (".cargo/config", crate + "/.cargo/config", crate + "/.cargo/config.toml"):
            require(not (ROOT / name).exists() and not (ROOT / name).is_symlink(),
                    "unexpected Cargo configuration " + name)
    result = {}
    for name in input_names(component, names):
        path = ROOT / name
        if not path.exists() and not path.is_symlink():
            require(name not in COMMON, "missing builder input " + name)
            continue
        require(path.is_file() and not path.is_symlink(), "non-regular source " + name)
        result[name] = sha(path)
    require(bool(result), "empty source inventory")
    return result


def fingerprint_files(component, files):
    image = NODE if component == "ui" else GNU if component == "gateway" else MUSL
    inputs = {"files": files, "builder": image}
    return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()


def fingerprint(component):
    return fingerprint_files(component, source_files(component))


def inventory(directory):
    files = {}
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink(), "symlink in output " + str(path))
        if path.is_dir():
            continue
        require(path.is_file(), "non-regular output " + str(path))
        name = path.relative_to(directory).as_posix()
        require(re.fullmatch(r"[A-Za-z0-9_./-]+", name), "unsafe output name " + name)
        if name != "SHA256SUMS":
            files[name] = sha(path)
    return files


def manifest(directory, write=False):
    expected = "".join(f"{digest}  {name}\n" for name, digest in sorted(inventory(directory).items()))
    path = directory / "SHA256SUMS"
    if write:
        path.write_text(expected)
    else:
        require(path.is_file() and not path.is_symlink() and path.read_text() == expected,
                "manifest mismatch: " + str(directory))


def load(directory=DIST):
    manifest(directory)
    records = json.loads((directory / "BUILD_INPUTS").read_text())
    require(set(records) == set(COMPONENTS), "invalid build input inventory")
    manifest(directory / "worker")
    metadata = json.loads((directory / "worker/RELEASE_METADATA.json").read_text())
    require(metadata["canonical_signed_release"] is False and metadata["platform"] == "linux/amd64",
            "unexpected Worker trust channel")
    require(metadata["redistribution_notices_sha256"] == sha(directory / "worker/THIRD_PARTY_NOTICES.tar.gz"),
            "owner redistribution notices mismatch")
    require(records["gateway"]["output"] == "mcp-worker" and
            records["ui"]["output"] == "ui/index.html", "unexpected output path")
    for component in ("worker", "updater"):
        record = records[component]
        version_tuple(record["version"])
        suffix = "worker_mcp-linux-amd64" if component == "worker" else "mcp-worker-updater-linux-amd64"
        expected = f"owner-managed-{record['version']}-{suffix}"
        require(record["output"] == "worker/" + expected, "unexpected owner bundle path")
        source = metadata["source"][component]
        require(source["version"] == record["version"] and source["source_commit"] == record["source_commit"]
                and metadata["assets"][expected]["sha256"] == record["sha256"], "owner metadata mismatch")
    ui = directory / "ui"
    entry = json.loads((ui / ".vite/manifest.json").read_text())["index.html"]
    for name in [entry["file"], *entry.get("css", []), *entry.get("assets", [])]:
        require(re.fullmatch(r"assets/[A-Za-z0-9_.-]+", name) and (ui / name).is_file(),
                "missing or invalid UI entry asset")
    for name in [entry["file"], *entry.get("css", [])]:
        require("/assets/ui/" + name in (ui / "index.html").read_text(), "incorrect UI asset base")
    for component, record in records.items():
        path = directory / record["output"]
        require(path.is_file(), "missing output " + component)
        require(sha(path) == record["sha256"], "output pin mismatch " + component)
    return records


def lockfile(component):
    return ROOT / COMPONENTS[component] / ("package-lock.json" if component == "ui" else "Cargo.lock")


def package_version(component):
    return tomllib.loads((ROOT / COMPONENTS[component] / "Cargo.toml").read_text())["package"]["version"]


def rust_dependency_inventory(lock_text, root_name):
    lock = tomllib.loads(lock_text)
    roots = [package for package in lock["package"]
             if package["name"] == root_name and "source" not in package]
    require(len(roots) == 1, "ambiguous or missing local Cargo package")
    # Ignore only the local package version; retain all dependency edges,
    # external versions, checksums, sources and other lock metadata.
    roots[0].pop("version")
    return lock


def rust_dependency_digest(component):
    root_name = tomllib.loads((ROOT / COMPONENTS[component] / "Cargo.toml").read_text())["package"]["name"]
    inventory = rust_dependency_inventory(lockfile(component).read_text(), root_name)
    return hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest()


def update_gateway_dependency_review(record, new_lock, inventory_digest):
    previous_inventory = record.get("dependency_inventory_sha256")
    inventory_changed = (previous_inventory != inventory_digest if previous_inventory is not None
                         else new_lock != record["dependency_lock_sha256"])
    if inventory_changed:
        record["dependency_review_required"] = True
        record.pop("dependency_review", None)
    # Never clear an existing pending review during a build.
    record["dependency_inventory_sha256"] = inventory_digest


def version_tuple(version):
    require(re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version),
            "noncanonical version " + version)
    return tuple(map(int, version.split(".")))


def owner_source(component, record):
    paths = source_files(component)
    # Check every present input against the committed blob, including new files.
    require(not run("git", "status", "--porcelain", "--", COMPONENTS[component], *COMMON,
                    capture=True).strip(), "commit the Worker/Updater source and builder first")
    commit = run("git", "rev-parse", "HEAD", capture=True).strip()
    version = package_version(component)
    require(version_tuple(version) > version_tuple(record["version"]),
            component + " requires a higher technical version")
    # Existing notices can only be reused when dependency inventory is unchanged.
    # Resolve the lockfile at the artifact source commit, not at current HEAD.
    commit_paths = [COMPONENTS[component] + "/Cargo.lock",
                    {"worker": "worker-rust", "updater": "updater-rust"}[component] + "/Cargo.lock"]
    historical = run("git", "ls-tree", "--name-only", record["source_commit"],
                     "--", *commit_paths, capture=True).splitlines()
    require(len(historical) == 1, "ambiguous or missing historical Cargo.lock")
    old_lock = run("git", "show", record["source_commit"] + ":" + historical[0], capture=True)
    old = tomllib.loads(old_lock)
    new = tomllib.loads(lockfile(component).read_text())
    root_name = tomllib.loads((ROOT / COMPONENTS[component] / "Cargo.toml").read_text())["package"]["name"]
    for lock in (old, new):
        for package in lock["package"]:
            if package["name"] == root_name and "source" not in package:
                package.pop("version", None)
    require(old == new, component + " dependency inventory changed; review notices using existing owner-managed workflow")
    for name, digest in paths.items():
        committed = subprocess.check_output(["git", "show", commit + ":" + name], cwd=ROOT)
        require(hashlib.sha256(committed).hexdigest() == digest, "uncommitted owner input " + name)
    require(paths == source_files(component), "source changed during preflight")
    return commit, version


def build_rust(component, directory, source_commit=None):
    # Existing populated, dedicated local cache; no downloads or host installs.
    cache = Path(os.environ.get("MCP_BUILD_CACHE", str(ROOT / ".direct-build"))).resolve()
    registry = cache / ("gnu-registry" if component == "gateway" else "musl-registry")
    require(registry.is_dir(), "missing offline registry " + str(registry))
    target = cache / (component + "-target")
    target.mkdir(exist_ok=True)
    home = cache / "home"
    home.mkdir(exist_ok=True)
    uid, gid = registry.stat().st_uid, registry.stat().st_gid
    require(uid != 0 and gid != 0, "builder registry must belong to non-root build account")
    for path in (target, home):
        if path.stat().st_uid != uid or path.stat().st_gid != gid:
            require(os.geteuid() == 0 and not any(path.iterdir()), "builder directory ownership mismatch")
            os.chown(path, uid, gid)
    cargo_home = home / "cargo"
    cargo_home.mkdir(exist_ok=True)
    if cargo_home.stat().st_uid != uid or cargo_home.stat().st_gid != gid:
        require(os.geteuid() == 0 and not any(cargo_home.iterdir()), "Cargo home ownership mismatch")
        os.chown(cargo_home, uid, gid)
    image = GNU if component == "gateway" else MUSL
    cmd = ["docker", "run", "--rm", "--pull=never", "--network", "none",
           "--read-only", "--user", f"{uid}:{gid}", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges", "--cpus", "2", "--memory", "5g",
           "--pids-limit", "256", "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m,mode=1777",
           "--mount", f"type=bind,src={ROOT},dst=/src,readonly",
           "--mount", f"type=bind,src={registry},dst=/home/builder/cargo/registry",
           "--mount", f"type=bind,src={target},dst=/target",
           "--mount", f"type=bind,src={home},dst=/home/builder",
           "-e", "HOME=/home/builder", "-e", "CARGO_HOME=/home/builder/cargo",
           "-e", "MCP_DIRECT_BUILD=1",
           "-w", "/src", image, "sh", "/src/scripts/build.sh", component, "/target"]
    # Export only actual build inputs to the non-root container. The private
    # checkout itself stays mode 0700; no chmod or secret mount is needed.
    with tempfile.TemporaryDirectory(prefix="source-", dir=directory.parent.parent) as work:
        snapshot = Path(work)
        snapshot.chmod(0o755)
        for name, digest in source_files(component).items():
            data = (subprocess.check_output(["git", "show", source_commit + ":" + name], cwd=ROOT)
                    if source_commit else (ROOT / name).read_bytes())
            require(hashlib.sha256(data).hexdigest() == digest, "source changed " + name)
            path = snapshot / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o755 if name in ("scripts/build.sh", "scripts/verify.sh") else 0o644)
        for path in snapshot.rglob("*"):
            if path.is_dir():
                path.chmod(0o755)
        cmd[cmd.index(f"type=bind,src={ROOT},dst=/src,readonly")] = f"type=bind,src={snapshot},dst=/src,readonly"
        if source_commit:
            cmd += ["/src/" + COMPONENTS[component], source_commit]
        run(*cmd)
    binary = {"gateway": "mcp-worker-v4-poc", "worker": "worker-rust",
              "updater": "mcp-worker-updater"}[component]
    relative = Path("release") / binary
    if component != "gateway":
        relative = Path("x86_64-unknown-linux-musl") / relative
    shutil.copy2(target / relative, directory)
    directory.chmod(0o755)
    run(str(ROOT / "scripts/verify.sh"), component, str(directory))


def build_ui(directory):
    require((ROOT / "web/node_modules").is_dir(), "install locked UI dependencies on DEV first")
    # Validate the installed lock inventory instead of silently building with
    # stale node_modules. Optional platform packages may be absent.
    web = ROOT / "web"
    require(not any(p.name != ".env.example" for p in web.glob(".env*")),
            "unexpected local UI environment file")
    expected = json.loads((web / "package-lock.json").read_text())["packages"]
    installed = json.loads((web / "node_modules/.package-lock.json").read_text())["packages"]
    for name, package in installed.items():
        if not name:
            continue
        require(name in expected and package.get("version") == expected[name].get("version")
                and package.get("integrity") == expected[name].get("integrity"),
                "UI dependencies differ from lock; run locked npm ci on DEV")
    for name, package in expected.items():
        if name and not package.get("optional"):
            require(name in installed, "missing UI dependency " + name)
    run("docker", "run", "--rm", "--pull=never", "--network", "none",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--cpus", "2",
        "--memory", "2g", "--mount", f"type=bind,src={ROOT / 'web'},dst=/app",
        "-w", "/app", NODE, "sh", "-c", "npm run build && npm run lint")
    shutil.rmtree(directory)
    shutil.copytree(ROOT / "web/dist", directory)


def auto(records, changed):
    if not changed:
        print("No input changes; all four outputs retained. No compiler invoked.")
        return
    owner = {component: owner_source(component, records[component])
             for component in changed if component in ("worker", "updater")}
    # Build into a sibling temporary tree; no partial update of the usable dist.
    with tempfile.TemporaryDirectory(prefix=".direct-stage-", dir=ROOT) as work:
        stage = Path(work) / "dist"
        shutil.copytree(DIST, stage)
        before = {component: fingerprint(component) for component in COMPONENTS}
        for component in changed:
            record = records[component]
            if component in owner:
                commit, version = owner[component]
                filename = (f"owner-managed-{version}-worker_mcp-linux-amd64" if component == "worker"
                            else f"owner-managed-{version}-mcp-worker-updater-linux-amd64")
                output = "worker/" + filename
                build_rust(component, stage / output, commit)
                command = "version" if component == "worker" else "release-version"
                identity = run(str(stage / output), command, capture=True).strip()
                prefix = "worker_mcp" if component == "worker" else "mcp-worker-updater"
                require(identity == f"{prefix} {version} commit={commit} runtime=rustc1.100.1 linux/amd64",
                        "embedded owner identity mismatch")
                (stage / record["output"]).unlink()
                record.update(output=output, source_commit=commit, version=version,
                              status="candidate_pending_qualification")
            elif component == "gateway":
                build_rust(component, stage / record["output"])
                record.update(source_commit=None, version=package_version(component),
                              status="candidate_pending_qualification")
            else:
                build_ui(stage / "ui")
                record.update(source_commit=None, version=None, status="candidate_pending_qualification")
            new_lock = sha(lockfile(component))
            if component == "gateway":
                update_gateway_dependency_review(record, new_lock, rust_dependency_digest(component))
            elif new_lock != record["dependency_lock_sha256"] and component not in owner:
                record["dependency_review_required"] = True
            record.pop("origin_artifact_commit", None)
            record.pop("origin_manifest_sha256", None)
            if component in owner:
                for key in ("observed_dev_source_commit", "observed_dev_lock_sha256", "note"):
                    record.pop(key, None)
            record.update(input_sha256=before[component], sha256=sha(stage / record["output"]),
                          dependency_lock_sha256=new_lock)
            print("BUILT " + component)
        if owner:
            bundle = stage / "worker"
            metadata = json.loads((bundle / "RELEASE_METADATA.json").read_text())
            for component in owner:
                record = records[component]
                metadata["source"][component] = {
                    "version": record["version"], "source_commit": record["source_commit"],
                    "cargo_toml_sha256": sha(ROOT / COMPONENTS[component] / "Cargo.toml"),
                    "cargo_lock_sha256": sha(lockfile(component))}
            metadata["assets"] = {
                Path(records[c]["output"]).name: {"sha256": records[c]["sha256"],
                    "bytes": (stage / records[c]["output"]).stat().st_size}
                for c in ("worker", "updater")}
            metadata.update(status="LOCAL_CANDIDATE_PENDING_QUALIFICATION",
                            publication_authorized=False, deployment=False, stable=False,
                            canonical_signed_release=False, canonical_signed_distribution=False,
                            independent_manifest_pin_approved=False,
                            qualification={"build_identity": "PASS", "compatibility": "NOT RUN",
                                           "native_lifecycle": "NOT RUN"})
            metadata.pop("qualification_evidence_manifest_sha256", None)
            metadata["distribution"] = "Direct Git owner-managed candidate; not approved"
            metadata["limits"] = ["Independent owner review, compatibility and lifecycle qualification required"]
            metadata["toolchain"] = "Pinned MUSL builder; retained component provenance in source"
            metadata["security"] = {"notices": "Prior inventory retained only after unchanged dependency check",
                                    "advisories": "New candidate review required"}
            (bundle / "RELEASE_METADATA.json").write_text(json.dumps(metadata, indent=2) + "\n")
            (bundle / "RELEASE_NOTES.md").write_text("Local Direct Git candidate. Qualification and owner approval required.\n")
            manifest(bundle, write=True)
        require(before == {c: fingerprint(c) for c in COMPONENTS}, "inputs changed during build")
        (stage / "BUILD_INPUTS").write_text(json.dumps(records, indent=2) + "\n")
        manifest(stage, write=True)
        load(stage)
        # Local-only replacement; restore the old tree if the final rename fails.
        old = Path(work) / "previous"
        DIST.rename(old)
        try:
            stage.rename(DIST)
        except BaseException:
            old.rename(DIST)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--plan", action="store_true")
    group.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    require(DIST.is_dir() and not DIST.is_symlink(), "dist not initialized")
    # Lock the Git common directory, not a tracked output file.
    git_dir = Path(run("git", "rev-parse", "--absolute-git-dir", capture=True).strip())
    with (git_dir / "direct-build.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        records = load()
        changed = [component for component in COMPONENTS
                   if fingerprint(component) != records[component]["input_sha256"]]
        for component in COMPONENTS:
            print(component + ": " + ("BUILD_REQUIRED" if component in changed else
                                      "UNCHANGED (" + records[component]["status"] + ")"))
        if args.verify:
            require(not changed, "stale build inputs")
        elif not args.plan:
            auto(records, changed)
            load()


if __name__ == "__main__":
    main()
