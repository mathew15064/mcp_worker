//! Private Personal Worker bundle: mandatory commit and manifest SHA-256 pins.
use std::io::Read;
use std::path::PathBuf;
use std::os::unix::fs::MetadataExt;

use ring::digest::{digest,SHA256};
use serde::Serialize;
use serde_json::{Value,json};

const ARTIFACTS:[&str;8] = [
    "worker_mcp-darwin-amd64","worker_mcp-darwin-arm64","worker_mcp-linux-386",
    "worker_mcp-linux-amd64","worker_mcp-linux-arm64","worker_mcp-linux-armv7",
    "worker_mcp-windows-amd64.exe","worker_mcp-windows-arm64.exe",
];
const RELEASE_FILE:&str = "WORKER_RELEASE";
const MANIFEST_FILE:&str = "SHA256SUMS";
const MAX_ARTIFACT_BYTES:u64 = 32*1024*1024;

pub struct PersonalWorkerBundle {
    directory:PathBuf,
    expected_commit:String,
    expected_manifest:String,
}

#[derive(Serialize)]
struct Artifact {
    file:&'static str,
    sha256:String,
}

#[derive(Serialize)]
#[serde(rename_all="camelCase")]
struct Manifest {
    version:String,
    commit:String,
    manifest_sha256:String,
    artifacts:Vec<Artifact>,
}

impl PersonalWorkerBundle {

    /// pinned_personal
    ///
    /// @description Bind the private bundle to an explicit immutable manifest digest.
    pub(crate) fn pinned_personal(directory:PathBuf,expected_commit:String,expected_manifest:String) -> Option<Self> {

        if !lower_hex(&expected_commit,40) || !lower_hex(&expected_manifest,64) { return None; }
        let bundle = Self {directory,expected_commit,expected_manifest};
        bundle.manifest()?;
        Some(bundle)
    }

    /// personal_manifest
    ///
    /// @description Return checksum metadata without claiming public signature approval.
    pub(crate) fn personal_manifest(&self,base:&str) -> Option<Value> {

        let origin = https_origin(base)?;
        let manifest = self.manifest()?;
        let response = json!({"version":manifest.version,"commit":manifest.commit,
            "manifestSha256":manifest.manifest_sha256,"artifacts":manifest.artifacts,
            "origin":origin,"distribution":"PERSONAL_HTTPS_SHA256"});
        Some(response)
    }

    /// linux_installer
    ///
    /// @description Render only validated immutable metadata into the personal
    /// installer. No enrollment grant or request-controlled origin is embedded.
    pub(crate) fn linux_installer(&self,base:&str) -> Option<String> {

        let origin = https_origin(base)?;
        if !origin.bytes().all(|byte| byte.is_ascii_alphanumeric() || b":/.-[]".contains(&byte)) {
            return None;
        }
        let manifest = self.manifest()?;
        let mut script = format!("#!/bin/sh\norigin='{origin}'\ncommit='{}'\n",manifest.commit);
        for (architecture,file) in [
            ("amd64","worker_mcp-linux-amd64"),("arm64","worker_mcp-linux-arm64"),
            ("386","worker_mcp-linux-386"),("armv7","worker_mcp-linux-armv7"),
        ] {
            let artifact = manifest.artifacts.iter().find(|artifact|artifact.file==file)?;
            script.push_str(&format!("hash_{architecture}='{}'\n",artifact.sha256));
        }
        script.push_str(include_str!("../../installers/personal-linux.sh"));
        Some(script)
    }

    /// native_installer
    ///
    /// @description Render a separate per-user personal installer with fixed
    /// manifest pins. Only the configured HTTPS origin enters the script.
    pub(crate) fn native_installer(&self,base:&str,windows:bool) -> Option<String> {

        let origin = https_origin(base)?;
        if !origin.bytes().all(|byte| byte.is_ascii_alphanumeric() || b":/.-[]".contains(&byte)) {
            return None;
        }
        let manifest = self.manifest()?;
        let prefix = if windows {"worker_mcp-windows-"} else {"worker_mcp-darwin-"};
        let suffix = if windows {".exe"} else {""};
        let amd64 = manifest.artifacts.iter().find(|artifact|artifact.file==format!("{prefix}amd64{suffix}"))?;
        let arm64 = manifest.artifacts.iter().find(|artifact|artifact.file==format!("{prefix}arm64{suffix}"))?;
        let mut script = if windows {
            format!("$origin='{origin}'\n$commit='{}'\n$hashAmd64='{}'\n$hashArm64='{}'\n",manifest.commit,amd64.sha256,arm64.sha256)
        } else {
            format!("#!/bin/sh\norigin='{origin}'\ncommit='{}'\nhash_amd64='{}'\nhash_arm64='{}'\n",manifest.commit,amd64.sha256,arm64.sha256)
        };
        if windows {
            script.push_str(include_str!("../../installers/personal-windows.ps1"));
        } else {
            script.push_str(include_str!("../../installers/personal-macos.sh"));
        }
        Some(script)
    }

    /// personal_installer_status
    ///
    /// @description A distinct UI capability, never signed release approval.
    pub(crate) fn personal_installer_status(&self,base:&str) -> Option<Value> {

        self.linux_installer(base)?;
        self.native_installer(base,false)?;
        self.native_installer(base,true)?;
        let manifest = self.manifest()?;
        let origin = https_origin(base)?;
        Some(json!({"available":true,"origin":origin,"version":manifest.version,
            "commit":manifest.commit,"manifestSha256":manifest.manifest_sha256,"platforms":["linux","macos","windows"]}))
    }

    /// read_artifact
    ///
    /// @description Authorize only an exact manifest entry and return bytes
    /// whose SHA-256 actually matches it. No arbitrary filesystem paths.
    pub fn read_artifact(&self,base:&str,commit:&str,sha256:&str,file:&str) -> Option<Vec<u8>> {

        https_origin(base)?;
        if commit!=self.expected_commit || !lower_hex(sha256,64) {
            return None;
        }
        let manifest = self.manifest()?;
        let artifact = manifest.artifacts.iter().find(|artifact| artifact.file==file && artifact.sha256==sha256)?;
        let bytes = self.read_regular(artifact.file,MAX_ARTIFACT_BYTES)?;
        if sha256_bytes(&bytes)!=artifact.sha256 {
            return None;
        }

        Some(bytes)
    }

    fn manifest(&self) -> Option<Manifest> {

        let release = self.read_regular(RELEASE_FILE,256)?;
        let metadata = std::str::from_utf8(&release).ok()?;
        let (version_line,commit_line) = metadata.strip_suffix('\n')?.split_once('\n')?;
        let version = version_line.strip_prefix("version=")?;
        let commit = commit_line.strip_prefix("commit=")?;
        if commit!=self.expected_commit || !valid_version(version) {
            return None;
        }
        let sums = self.read_regular(MANIFEST_FILE,4096)?;
        if self.expected_manifest!=sha256_bytes(&sums) {
            return None;
        }
        let manifest_text = std::str::from_utf8(&sums).ok()?.strip_suffix('\n')?;
        let mut lines = manifest_text.split('\n');
        let mut artifacts = Vec::with_capacity(ARTIFACTS.len());
        for file in ARTIFACTS {
            let sha256 = manifest_entry(lines.next()?,file)?;
            self.regular_file(file,MAX_ARTIFACT_BYTES)?;
            artifacts.push(Artifact {file,sha256:sha256.to_owned()});
        }
        let release_sha = manifest_entry(lines.next()?,RELEASE_FILE)?;
        if release_sha!=sha256_bytes(&release) || lines.next().is_some() {
            return None;
        }
        let manifest = Manifest {version:version.to_owned(),commit:commit.to_owned(),
            manifest_sha256:sha256_bytes(&sums),artifacts};

        Some(manifest)
    }

    fn regular_file(&self,file:&str,limit:u64) -> Option<(PathBuf,u64)> {

        if self.directory.canonicalize().ok().as_ref()!=Some(&self.directory) {
            return None;
        }
        let path = self.directory.join(file);
        let metadata = std::fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file() || metadata.nlink()!=1 || metadata.len()==0 || metadata.len()>limit {
            return None;
        }

        Some((path,metadata.len()))
    }

    fn read_regular(&self,file:&str,limit:u64) -> Option<Vec<u8>> {

        let (path,length) = self.regular_file(file,limit)?;
        let handle = std::fs::File::open(path).ok()?;
        let metadata = handle.metadata().ok()?;
        if !metadata.is_file() || metadata.nlink()!=1 || metadata.len()!=length {
            return None;
        }
        let mut bytes = Vec::with_capacity(length as usize);
        handle.take(limit+1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64!=length {
            return None;
        }

        Some(bytes)
    }
}

fn https_origin(base:&str) -> Option<String> {

    let url = url::Url::parse(base).ok()?;
    if url.scheme()!="https" || url.host_str().is_none() || !url.username().is_empty()
        || url.password().is_some() || url.path()!="/" || url.query().is_some() || url.fragment().is_some()
    {
        return None;
    }

    Some(url.origin().ascii_serialization())
}

fn valid_version(version:&str) -> bool {

    let parts:Vec<&str> = version.split('.').collect();
    parts.len()==3 && parts.iter().all(|part| !part.is_empty()
        && part.bytes().all(|byte| byte.is_ascii_digit()) && (part.len()==1 || !part.starts_with('0')))
}

fn lower_hex(value:&str,length:usize) -> bool {

    value.len()==length && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn manifest_entry<'a>(line:&'a str,file:&str) -> Option<&'a str> {

    let (hash,name) = line.split_once("  ")?;
    if name!=file || !lower_hex(hash,64) {
        return None;
    }

    Some(hash)
}

fn sha256_bytes(bytes:&[u8]) -> String {

    hex::encode(digest(&SHA256,bytes).as_ref())
}
