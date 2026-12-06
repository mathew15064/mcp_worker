package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Stage only. A native maintenance script must stop the service and replace
// the executable after this process exits (especially for locked Windows EXEs).
func stagePersonalUpdate(options cliOptions) error {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		return fail("WORKER_PERSONAL_UPDATE_NATIVE_REQUIRED", "Use personal-update on Linux.")
	}
	if err := validateLifecycleOptions(options, "version", "commit", "manifest-sha256"); err != nil {
		return err
	}
	target, source, pin := options["version"], options["commit"], options["manifest-sha256"]
	relation, err := compareReleaseVersion(target, version)
	if err != nil || relation <= 0 || !releaseCommit.MatchString(source) || !releaseSHA.MatchString(pin) {
		return fail("WORKER_PERSONAL_UPDATE_PINS", "Provide strictly higher version and exact commit and manifest SHA-256.")
	}
	home, err := os.UserHomeDir()
	if err != nil || os.Getenv("MCP_WORKER_WORKER_HOME") != "" {
		return fail("WORKER_PERSONAL_UPDATE_INSTALL", "Standard local home required.")
	}
	stateDir := filepath.Join(home, ".mcp_worker")
	root := filepath.Join(home, ".local", "share", "mcp_worker-personal")
	if workerHome() != stateDir {
		return fail("WORKER_PERSONAL_UPDATE_INSTALL", "Legacy home refused.")
	}
	for _, dir := range []string{home, filepath.Join(home, ".local"), filepath.Join(home, ".local", "share"), root, stateDir} {
		info, err := os.Lstat(dir)
		resolved, resolveErr := filepath.EvalSymlinks(dir)
		if err != nil || resolveErr != nil || !info.IsDir() || !sameNativePath(resolved, dir) {
			return fail("WORKER_PERSONAL_UPDATE_INSTALL", "Unsafe personal directory.")
		}
	}
	for _, name := range []string{"release-version", "release-commit", "release-key-sha256", "release-manifest-sha256", "release-public-key.pem", "local-dev-install"} {
		if !pathAbsent(filepath.Join(stateDir, name)) {
			return fail("WORKER_PERSONAL_UPDATE_SIGNED", "Other installation trust records present.")
		}
	}
	expectedMode := "personal-launchagent"
	binaryName := "mcp_worker"
	stageName := "mcp_worker.personal-stage"
	if runtime.GOOS == "windows" {
		expectedMode = "personal-scheduled-task"
		binaryName += ".exe"
		stageName += ".exe"
	}
	binary := filepath.Join(root, binaryName)
	stagePath := filepath.Join(root, stageName)
	pinPath := filepath.Join(stateDir, "personal-artifact-sha256")
	for _, file := range []string{binary, pinPath, serviceModePath(), configPath(), statePath()} {
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() {
			return fail("WORKER_PERSONAL_UPDATE_INSTALL", "Unsafe personal file.")
		}
	}
	exe, err := os.Executable()
	if err != nil || !sameNativePath(exe, binary) || readText(serviceModePath()) != expectedMode {
		return fail("WORKER_PERSONAL_UPDATE_INSTALL", "Run the installed native Personal binary.")
	}
	installedHash := readText(pinPath)
	if !releaseSHA.MatchString(installedHash) {
		return fail("WORKER_PERSONAL_UPDATE_INSTALL", "Installed artifact pin missing.")
	}
	info, err := os.Stat(binary)
	if err != nil || info.Size() > personalArtifactLimit {
		return fail("WORKER_PERSONAL_UPDATE_INSTALL", "Invalid installed executable.")
	}
	installed, err := os.ReadFile(binary)
	if err != nil || sha256Text(installed) != installedHash {
		return fail("WORKER_PERSONAL_UPDATE_INSTALL", "Installed executable differs from pin.")
	}
	nextPinPath := filepath.Join(stateDir, ".personal-next-pin")
	if !pathAbsent(stagePath) || !pathAbsent(nextPinPath) || !pathAbsent(filepath.Join(root, personalNativeRecovery)) {
		return fail("WORKER_PERSONAL_UPDATE_RECOVERY", "Inspect previous recovery before retrying.")
	}
	var cfg Config
	var state State
	ok, err := readJSON(configPath(), &cfg)
	if err != nil || !ok || cfg.AllowInsecureHTTP {
		return fail("WORKER_PERSONAL_UPDATE_ORIGIN", "Valid enrolled HTTPS config required.")
	}
	ok, err = readJSON(statePath(), &state)
	if err != nil || !ok || state.WorkerID == "" || state.ServerURL != cfg.ServerURL {
		return fail("WORKER_PERSONAL_UPDATE_ORIGIN", "Enrolled identity and config origin differ.")
	}
	base, err := hostedReleaseBase(cfg.ServerURL)
	if err != nil || strings.TrimSuffix(base, "/worker/dist") != cfg.ServerURL {
		return fail("WORKER_PERSONAL_UPDATE_ORIGIN", "Exact enrolled HTTPS origin required.")
	}
	artifact, err := downloadPersonalArtifact(cfg.ServerURL, target, source, pin)
	if err != nil {
		return err
	}
	stage, err := os.OpenFile(stagePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.Remove(stagePath)
		}
	}()
	_, err = stage.Write(artifact)
	if err == nil {
		err = stage.Sync()
	}
	closeErr := stage.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	// Derive the handoff from the authenticated bytes in memory, never
	// from the staged file after handing control back to the shell.
	expectedDigest := sha256Text(artifact)
	stagedInfo, err := os.Lstat(stagePath)
	if err != nil || !stagedInfo.Mode().IsRegular() || stagedInfo.Size() != int64(len(artifact)) {
		return fail("WORKER_PERSONAL_UPDATE_HASH", "Staged artifact size or path differs.")
	}
	stagedBytes, err := os.ReadFile(stagePath)
	if err != nil || sha256Text(stagedBytes) != expectedDigest {
		return fail("WORKER_PERSONAL_UPDATE_HASH", "Staged artifact differs from authenticated digest.")
	}
	if err := verifyPersonalBinary(stagePath, target, source); err != nil {
		return err
	}
	if err := writePersonalStagePin(nextPinPath, expectedDigest); err != nil {
		return err
	}
	complete = true
	fmt.Println("[mcp_worker] Native update artifact verified and staged; maintenance script controls replacement.")
	return nil
}

const personalNativeRecovery = "mcp_worker.personal-recovery"

func sameNativePath(left, right string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(left, right)
	}
	return left == right
}

// writePersonalStagePin records the exact authenticated artifact digest.
// An existing record is recovery evidence, not a file to overwrite.
func writePersonalStagePin(path, digest string) error {
	if !releaseSHA.MatchString(digest) {
		return fail("WORKER_PERSONAL_UPDATE_HASH", "Invalid authenticated artifact digest.")
	}
	record, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = record.WriteString(digest + "\n")
	if err == nil {
		err = record.Sync()
	}
	closeErr := record.Close()
	if err != nil {
		return err
	}
	return closeErr
}
