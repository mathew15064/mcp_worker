# Deploy

Five steps. Nothing else is required.

## 1. Code

```sh
cd /root/dev/mcp-worker
git checkout dev/no-approval-gate
```

## 2. Test

```sh
cd worker
cargo test --release --offline --locked
```

Expect `0 failed`. Current: 160 passed, 2 ignored.

## 3. Build

Static musl worker binary (Worker 3.0.11).

```sh
cd /root/dev/mcp-worker/worker

target=x86_64-unknown-linux-musl
s=$(rustc --print sysroot)
mkdir -p target/.native-unwind
ln -sfn $s/lib/rustlib/$target/lib/self-contained/libunwind.a target/.native-unwind/libunwind.a

WORKER_RELEASE_COMMIT=0a91686e673a40de81166204e97dc238a8d40013 \
WORKER_RELEASE_RUSTC_VERSION=1.100.1 \
LIBRARY_PATH=$PWD/target/.native-unwind \
RUSTFLAGS="-C target-feature=+crt-static -C relocation-model=static \
           -C link-self-contained=no -L native=/usr/lib/musl/lib" \
CARGO_PROFILE_RELEASE_STRIP=true \
cargo build --release --locked --offline --target $target
```

Result: `target/$target/release/worker-rust`, ~3.7 MB static ELF.
Check: `./target/$target/release/worker-rust version`.

Package it:

```sh
OUT=/root/dev/pkg-nogate
rm -rf $OUT && mkdir -p $OUT
cp target/$target/release/worker-rust $OUT/owner-managed-3.0.11-worker_mcp-linux-amd64
chmod 500 $OUT/owner-managed-3.0.11-worker_mcp-linux-amd64
cd $OUT
echo placeholder > LICENSE
echo "Local build." > RELEASE_NOTES.md
tar czf THIRD_PARTY_NOTICES.tar.gz LICENSE
python3 - <<'PY'
import json, hashlib, pathlib
p = pathlib.Path(".")
sha = lambda f: hashlib.sha256((p / f).read_bytes()).hexdigest()
name = "owner-managed-3.0.11-worker_mcp-linux-amd64"
meta = {
    "status": "LOCAL_BUILD_APPROVAL_GATE_REMOVED",
    "canonical_signed_release": False,
    "platform": "linux/amd64",
    "target": "x86_64-unknown-linux-musl",
    "linkage": "static",
    "source": {
        "worker": {"version": "3.0.11",
                   "source_commit": "0a91686e673a40de81166204e97dc238a8d40013"},
        "updater": {"version": "0.1.9",
                    "source_commit": "d9b6e8da85c9408d40e5eba812bc143f5a6f3800"},
    },
    "assets": {name: {"sha256": sha(name), "bytes": (p / name).stat().st_size}},
}
(p / "RELEASE_METADATA.json").write_text(json.dumps(meta, indent=2) + "\n")
PY
sha256sum LICENSE RELEASE_METADATA.json RELEASE_NOTES.md THIRD_PARTY_NOTICES.tar.gz \
  owner-managed-3.0.11-worker_mcp-linux-amd64 | sort -k2 > SHA256SUMS
sha256sum --strict -c SHA256SUMS
```

## 4. Commit

```sh
cd /root/dev/mcp-worker
git add -A
git commit -m "build(worker): ..."
```

## 5. Deploy

Copy the package to interdata, then on interdata:

```sh
/root/worker-peer/mcp-peer deploy a /root/pkg-nogate
/root/worker-peer/mcp-peer deploy b /root/pkg-nogate
/root/worker-peer/mcp-peer status
```

`a` and `b` are the two independent Workers on interdata. Either can be
deployed from a connection to the other; the caller keeps running.

Rollback: `/root/worker-peer/mcp-peer rollback a|b`.

## Transfer to interdata

Interdata is not SSH-reachable. Archive is small, so over the tailnet:

```sh
# arch
nft insert rule inet filter input ip saddr 100.96.204.59 tcp dport 8200 accept
(cd /root/dev/pkg-nogate && setsid python3 -m http.server 8200 --bind 100.101.170.2 &)

# interdata
mkdir -p /root/pkg-nogate && cd /root/pkg-nogate
for f in LICENSE RELEASE_METADATA.json RELEASE_NOTES.md SHA256SUMS \
         THIRD_PARTY_NOTICES.tar.gz owner-managed-3.0.11-worker_mcp-linux-amd64; do
  curl -fsS -o "$f" "http://100.101.170.2:8200/$f"
done
sha256sum --strict -c SHA256SUMS

# arch: remove the temporary rule and server
h=$(nft -a list chain inet filter input | grep 8200 | sed 's/.*# handle //')
nft delete rule inet filter input handle $h
pkill -f "http.server 8200"
```

## Notes

- The Worker binary carries no approval.json and no `MCP_WORKER_OWNER_APPROVAL*`
  environment pin (that gate was removed in this branch).
- `mcp-peer` source is `/root/dev/peer` on arch; binary at
  `/root/worker-peer/mcp-peer` on interdata.
- Gateway is not rebuilt here; it runs as a Docker container on interdata.
