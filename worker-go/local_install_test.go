//go:build linux

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalDevCanonicalPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MCP_WORKER_WORKER_HOME", "")
	if workerHome() != filepath.Join(home, ".mcp_worker") {
		t.Fatal("New home not canonical")
	}
	legacy := filepath.Join(home, ".worker_mcp")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if workerHome() != legacy {
		t.Fatal("Legacy identity path not preserved")
	}
	if _, err := canonicalDevPaths(); errorCode(err) != "WORKER_INSTALL_EXISTING" {
		t.Fatalf("Expected legacy installation guard: %v", err)
	}
}

func TestLocalDevInstallLifecycle(t *testing.T) {
	base := t.TempDir()
	binary := filepath.Join(base, "download")
	cmd := exec.Command("go", "build", "-o", binary, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	home := filepath.Join(base, "home")
	if err := os.Mkdir(home, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("MCP_WORKER_WORKER_HOME", "")
	run := func(exe string, wantOK bool, args ...string) string {
		out, err := exec.Command(exe, args...).CombinedOutput()
		if (err == nil) != wantOK {
			t.Fatalf("%s %v: %v %s", exe, args, err, out)
		}
		return string(out)
	}
	run(binary, false, "install", "--sha256", strings.Repeat("0", 64))
	if !pathAbsent(filepath.Join(home, ".mcp_worker")) {
		t.Fatal("Bad checksum created state")
	}
	run(binary, true, "install", "--sha256", digest)
	installed := filepath.Join(home, ".local", "bin", "mcp_worker")
	alias := filepath.Join(home, ".local", "bin", "worker_mcp")
	run(installed, true, "version")
	run(alias, true, "version")
	run(binary, false, "install", "--sha256", digest)
	state := filepath.Join(home, ".mcp_worker", "config.json")
	fixture := []byte("{\"fixture\":true}\n")
	if err := os.WriteFile(state, fixture, 0600); err != nil {
		t.Fatal(err)
	}
	run(installed, false, "uninstall")
	run(installed, true, "uninstall", "--yes", "--keep-config")
	if !pathAbsent(installed) || !pathAbsent(alias) || !exactRegularFile(state, fixture) {
		t.Fatal("Retained-state uninstall mismatch")
	}
	run(binary, true, "install", "--sha256", digest)
	if !exactRegularFile(state, fixture) {
		t.Fatal("Reinstall changed retained config")
	}
	run(installed, true, "uninstall", "--yes")
	if !pathAbsent(filepath.Join(home, ".mcp_worker")) || !pathAbsent(installed) || !pathAbsent(alias) {
		t.Fatal("Uninstall left managed paths")
	}
}

func TestMigrationPreservesSignedTrustGuard(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("MCP_WORKER_WORKER_HOME", "")
	legacy := filepath.Join(home, ".worker_mcp")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(legacy, "release-version")
	if err := os.WriteFile(record, []byte("2.0.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := migrateLocalDev(cliOptions{"check": "true"}); errorCode(err) != "WORKER_MIGRATION_REVIEW_REQUIRED" {
		t.Fatalf("Expected signed guard: %v", err)
	}
	if !exactRegularFile(record, []byte("2.0.0\n")) || !pathAbsent(filepath.Join(home, ".mcp_worker")) {
		t.Fatal("Read-only check changed signed record")
	}
}
