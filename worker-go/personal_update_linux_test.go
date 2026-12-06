//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersonalManifestPins(t *testing.T) {
	const origin = "https://fixture.invalid"
	const target = "2.4.1"
	source := strings.Repeat("a", 40)
	manifest := personalManifest{Version: target, Commit: source, Origin: origin, Distribution: "PERSONAL_HTTPS_SHA256"}
	var inventory strings.Builder
	for _, file := range canonicalReleaseFiles[:8] {
		hash := sha256Text([]byte(file))
		manifest.Artifacts = append(manifest.Artifacts, struct {
			File   string
			SHA256 string
		}{file, hash})
		fmt.Fprintf(&inventory, "%s  %s\n", hash, file)
	}
	fmt.Fprintf(&inventory, "%s  WORKER_RELEASE\n", sha256Text([]byte("version="+target+"\ncommit="+source+"\n")))
	pin := sha256Text([]byte(inventory.String()))
	manifest.ManifestSHA256 = pin
	body, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := personalManifestHash(body, origin, target, source, pin, "worker_mcp-linux-amd64")
	if err != nil || hash != sha256Text([]byte("worker_mcp-linux-amd64")) {
		t.Fatal("valid inventory refused", err)
	}
	manifest.Artifacts[0].SHA256 = strings.Repeat("0", 64)
	body, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := personalManifestHash(body, origin, target, source, pin, "worker_mcp-linux-amd64"); err == nil {
		t.Fatal("tampered inventory accepted")
	}
	if _, err := personalManifestHash(body, "https://other.invalid", target, source, pin, "worker_mcp-linux-amd64"); err == nil {
		t.Fatal("wrong origin accepted")
	}
}

func TestPersonalUpdateRejectsSignedTrust(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MCP_WORKER_WORKER_HOME", "")
	if err := os.Mkdir(filepath.Join(home, ".mcp_worker"), 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(home, ".mcp_worker", "release-version")
	if err := os.WriteFile(record, []byte("2.4.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := personalUpdatePaths(); errorCode(err) != "WORKER_PERSONAL_UPDATE_SIGNED" {
		t.Fatal("signed install guard failed", err)
	}
	if !exactRegularFile(record, []byte("2.4.0\n")) {
		t.Fatal("signed trust changed")
	}
}

func TestPersonalUpdateRollback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MCP_WORKER_WORKER_HOME", "")
	paths := localDevPaths{home: filepath.Join(home, ".mcp_worker"), binary: filepath.Join(home, "worker")}
	if err := os.Mkdir(paths.home, 0700); err != nil {
		t.Fatal(err)
	}
	old := []byte("#!/bin/sh\n[ \"$1\" = start ] || exit 1\nprintf restarted > \"$HOME/restarted\"\n")
	if err := os.WriteFile(paths.binary, old, 0700); err != nil {
		t.Fatal(err)
	}
	source := strings.Repeat("a", 40)
	candidate := []byte("#!/bin/sh\nif [ \"$1\" = version ]; then echo 'worker_mcp 2.4.1 commit=" + source + " runtime=fixture'; exit 0; fi\nexit 1\n")
	stage := filepath.Join(home, "stage")
	if err := os.WriteFile(stage, candidate, 0700); err != nil {
		t.Fatal(err)
	}
	recovery := filepath.Join(home, personalRecoveryName)
	state := filepath.Join(paths.home, "state.json")
	config := filepath.Join(paths.home, "config.json")
	for _, file := range []string{state, config} {
		if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	err := replacePersonalBinary(paths, stage, recovery, false, "2.4.1", source)
	if errorCode(err) != "WORKER_PERSONAL_UPDATE_ROLLED_BACK" {
		t.Fatal("rollback failed", err)
	}
	if !exactRegularFile(paths.binary, old) || !pathAbsent(recovery) || !exactRegularFile(filepath.Join(home, "restarted"), []byte("restarted")) || !exactRegularFile(state, []byte("fixture")) || !exactRegularFile(config, []byte("fixture")) {
		t.Fatal("rollback changed identity or did not restart previous binary")
	}
}
