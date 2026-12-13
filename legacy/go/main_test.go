package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func testEchoCommand(value string) string {
	if runtime.GOOS == "windows" {
		return "Write-Output '" + value + "'"
	}
	return "printf '" + value + "'"
}
func testProcessCommand() string {
	if runtime.GOOS == "windows" {
		return "Write-Output 'process-ok'; Start-Sleep -Milliseconds 100"
	}
	return "printf process-ok; sleep 0.1"
}
func testLongCommand() string {
	if runtime.GOOS == "windows" {
		return "Start-Sleep -Seconds 30"
	}
	return "sleep 30"
}

func parsePublicKeyForTest(t *testing.T, text string) ed25519.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		t.Fatal("missing public PEM block")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		t.Fatal("not Ed25519 public key")
	}
	return pub
}

func TestIdentityUsesNodeCompatiblePKCS8AndSPKIPEM(t *testing.T) {
	privatePEM, publicPEM, err := generateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := parsePrivateKey(privatePEM)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := parsePublicKeyForTest(t, publicPEM)
	message := []byte("worker-id\n1800000000000\nnonce_abcdefghijklmnop\n/worker/v1/connect")
	signature := ed25519.Sign(privateKey, message)
	if !ed25519.Verify(publicKey, message, signature) {
		t.Fatal("generated key pair cannot verify canonical worker signature")
	}
}

func TestAllowedPathRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("nope"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("Windows symlink privilege unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if _, err := assertAllowedPath(filepath.Join(root, "escape", "secret.txt"), []string{root}, true); err == nil || errorCode(err) != "WORKER_PATH_DENIED" {
		t.Fatalf("expected WORKER_PATH_DENIED, got %v", err)
	}
	inside := filepath.Join(root, "ok.txt")
	if err := os.WriteFile(inside, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := assertAllowedPath(inside, []string{root}, true); err != nil || got != inside {
		t.Fatalf("expected inside path, got %q %v", got, err)
	}
}

func TestLoginDefaultsToOSPermissionsWithoutWorkspaceRoots(t *testing.T) {
	t.Setenv("MCP_WORKER_WORKER_HOME", filepath.Join(t.TempDir(), "worker-home"))
	t.Setenv("MCP_WORKER_WORKER_ALLOWED_ROOTS", "")
	t.Setenv("MCP_WORKER_WORKER_ALLOW_SHELL", "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/worker/v1/enroll" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"worker_id":"11111111-2222-4333-8444-555555555555","name":"Fixture","profile":{"id":"profile-1","name":"Fixture"}}`))
	}))
	defer server.Close()

	err := login(cliOptions{
		"server": server.URL, "insecure-http": "true", "token": "br_enroll_fixture",
		"name": "Fixture", "no-start": "true",
	})
	if err != nil {
		t.Fatalf("login without roots or --allow-shell: %v", err)
	}
	var cfg Config
	if ok, err := readJSON(configPath(), &cfg); !ok || err != nil {
		t.Fatalf("read config: ok=%v err=%v", ok, err)
	}
	if len(cfg.AllowedRoots) != 0 || !cfg.AllowShell {
		t.Fatalf("expected unrestricted roots and default OS-user shell, got %#v", cfg)
	}
	agent, err := newAgent()
	if err != nil {
		t.Fatalf("empty-roots agent should start: %v", err)
	}
	defer agent.shutdown()
	if err := agent.requireShell(); err != nil {
		t.Fatalf("default shell should be enabled: %v", err)
	}
}

func TestEmptyRootConfigStillRespectsExplicitShellDisable(t *testing.T) {
	root := t.TempDir()
	if roots, err := normalizeRoots(""); err != nil || len(roots) != 0 {
		t.Fatalf("empty roots should mean no path allowlist: %v %v", roots, err)
	}
	if _, err := assertAllowedPath(root, nil, true); err != nil {
		t.Fatalf("unrestricted path should be accepted: %v", err)
	}
	a := &Agent{cfg: Config{AllowShell: false}}
	if err := a.requireShell(); errorCode(err) != "WORKER_SHELL_DISABLED" {
		t.Fatalf("explicit shell disabled must remain enforceable: %v", err)
	}
}

func TestStandaloneAgentAuthenticatesAndExecutesTypedWorkspaceJob(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "worker-home")
	if err := os.MkdirAll(home, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MCP_WORKER_WORKER_HOME", home)

	privatePEM, publicPEM, err := generateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	workerID := "11111111-2222-4333-8444-555555555555"
	resultCh := make(chan map[string]any, 1)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != connectPath {
			http.NotFound(w, r)
			return
		}
		timestamp := r.Header.Get("x-br-worker-timestamp")
		nonce := r.Header.Get("x-br-worker-nonce")
		signatureText := r.Header.Get("x-br-worker-signature")
		canonical := workerID + "\n" + timestamp + "\n" + nonce + "\n" + connectPath
		signature, err := base64.StdEncoding.DecodeString(signatureText)
		if err != nil || !ed25519.Verify(parsePublicKeyForTest(t, publicPEM), []byte(canonical), signature) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("x-br-worker-runtime") != "go" {
			http.Error(w, "missing runtime header", http.StatusBadRequest)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		job := map[string]any{"type": "job", "job_id": "job_test", "operation": "workspace.exec", "payload": map[string]any{"command": testEchoCommand("go-worker-ok"), "cwd": root, "timeout_ms": 5000}, "timeout_ms": 5000}
		if err := conn.WriteJSON(job); err != nil {
			return
		}
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var result map[string]any
			if json.Unmarshal(raw, &result) != nil || result["type"] != "result" {
				continue
			}
			resultCh <- result
			break
		}
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "test-done"), time.Now().Add(time.Second))
	}))
	defer server.Close()

	cfg := Config{ServerURL: server.URL, WorkerName: "Go Test Worker", ProfileName: "Go Test", TmuxSession: "main", AllowedRoots: []string{root}, AllowShell: true, AllowInsecureHTTP: true, MaxJobMS: defaultMaxJobMS}
	state := State{PrivateKey: privatePEM, PublicKey: publicPEM, WorkerID: workerID, Name: "Go Test Worker", ServerURL: server.URL}
	if err := writeJSONAtomic(configPath(), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONAtomic(statePath(), &state); err != nil {
		t.Fatal(err)
	}

	agent, err := newAgent()
	if err != nil {
		t.Fatal(err)
	}
	_, err = agent.connectOnce()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-resultCh:
		if result["ok"] != true {
			t.Fatalf("job failed: %#v", result)
		}
		payload, _ := result["result"].(map[string]any)
		if strings.TrimSpace(payload["stdout"].(string)) != "go-worker-ok" {
			t.Fatalf("unexpected stdout: %#v", payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for worker result")
	}
}

func TestLiveWebSocketOwnerRevocationStopsWorkAndDisconnects(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix process group fixture; Windows requires native runtime verification")
	}
	root := t.TempDir()
	home := filepath.Join(root, "worker-home")
	t.Setenv("MCP_WORKER_WORKER_HOME", home)
	t.Setenv("TMPDIR", t.TempDir())
	privatePEM, publicPEM, err := generateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != connectPath {
			http.NotFound(w, r)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(4003, "owner-disabled"), time.Now().Add(time.Second))
	}))
	defer server.Close()
	cfg := Config{
		ServerURL: server.URL, WorkerName: "Revoked Worker", ProfileName: "Revoked",
		AllowedRoots: []string{root}, AllowShell: true,
		AllowInsecureHTTP: true, MaxJobMS: defaultMaxJobMS,
	}
	state := State{
		PrivateKey: privatePEM, PublicKey: publicPEM,
		WorkerID: "11111111-2222-4333-8444-555555555555", Name: "Revoked Worker",
		ServerURL: server.URL,
	}
	if err := writeJSONAtomic(configPath(), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONAtomic(statePath(), &state); err != nil {
		t.Fatal(err)
	}
	agent, err := newAgent()
	if err != nil {
		t.Fatal(err)
	}
	// A managed process survives a regular network outage; a server-issued
	// owner revocation must terminate it before connectOnce returns.
	started, err := agent.startManagedProcess(map[string]any{
		"cwd": root, "command": "sleep 10",
	})
	if err != nil {
		agent.shutdown()
		t.Fatal(err)
	}
	id := started.(map[string]any)["process_id"].(string)
	record, err := agent.getProcess(id)
	if err != nil {
		agent.shutdown()
		t.Fatal(err)
	}
	stopped, err := agent.connectOnce()
	if err != nil {
		agent.shutdown()
		t.Fatal(err)
	}
	if !stopped || !agent.shutting.Load() {
		agent.shutdown()
		t.Fatal("revocation must stop the daemon and prevent automatic reconnect")
	}
	select {
	case <-record.done:
	case <-time.After(2 * time.Second):
		t.Fatal("server revocation left managed process running")
	}
}

func TestHandshakeAuthRejectionStopsPreviouslyManagedWorkloads(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix managed-process fixture; Windows needs native runtime QA")
	}
	for _, tc := range []struct {
		name    string
		status  int
		payload string
		stop    bool
	}{
		{"disabled-worker", 403, `{"code":"WORKER_DISABLED"}`, false},
		{"unknown-forbidden", 403, `{"code":"FORBIDDEN"}`, true},
		{"disabled-code-with-401", 401, `{"code":"WORKER_DISABLED"}`, true},
		{"disabled-owner", 403, `{"code":"WORKER_OWNER_DISABLED"}`, true},
		{"invalid-identity", 401, `{"code":"WORKER_AUTH_INVALID"}`, true},
		{"owner-status-unavailable", 503, `{"code":"WORKER_OWNER_UNAVAILABLE"}`, true},
		{"transient-service-error", 503, `{"code":"SERVICE_UNAVAILABLE"}`, false},
		{"transient-upstream-error", 502, `{"code":"BAD_GATEWAY"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("MCP_WORKER_WORKER_HOME", filepath.Join(root, "worker-home"))
			t.Setenv("TMPDIR", t.TempDir())
			privatePEM, publicPEM, err := generateIdentity()
			if err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != connectPath {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.payload))
			}))
			defer server.Close()
			cfg := Config{
				ServerURL: server.URL, WorkerName: "Fixture Worker", ProfileName: "Fixture",
				AllowedRoots: []string{root}, AllowShell: true,
				AllowInsecureHTTP: true, MaxJobMS: defaultMaxJobMS,
			}
			state := State{
				PrivateKey: privatePEM, PublicKey: publicPEM,
				WorkerID: "11111111-2222-4333-8444-555555555555",
				Name:     "Fixture Worker", ServerURL: server.URL,
			}
			if err := writeJSONAtomic(configPath(), &cfg); err != nil {
				t.Fatal(err)
			}
			if err := writeJSONAtomic(statePath(), &state); err != nil {
				t.Fatal(err)
			}
			agent, err := newAgent()
			if err != nil {
				t.Fatal(err)
			}
			defer agent.shutdown()
			started, err := agent.startManagedProcess(map[string]any{
				"cwd": root, "command": "sleep 10",
			})
			if err != nil {
				t.Fatal(err)
			}
			record, err := agent.getProcess(started.(map[string]any)["process_id"].(string))
			if err != nil {
				t.Fatal(err)
			}
			stopped, connectErr := agent.connectOnce()
			if tc.name == "disabled-worker" {
				if stopped || connectErr == nil || agent.shutting.Load() {
					t.Fatalf("temporary disable must preserve reconnect: stopped=%v err=%v", stopped, connectErr)
				}
				select {
				case <-record.done:
				case <-time.After(2 * time.Second):
					t.Fatal("temporary disable left managed process running")
				}
			} else if tc.stop {
				if !stopped || connectErr != nil || !agent.shutting.Load() {
					t.Fatalf("auth rejection must stop workloads without reconnect: stopped=%v err=%v", stopped, connectErr)
				}
				select {
				case <-record.done:
				case <-time.After(2 * time.Second):
					t.Fatal("auth rejection left managed process running")
				}
			} else {
				if stopped || connectErr == nil || agent.shutting.Load() {
					t.Fatalf("transient failure must preserve retry: stopped=%v err=%v", stopped, connectErr)
				}
				select {
				case <-record.done:
					t.Fatal("transient failure unexpectedly stopped managed process")
				default:
				}
			}
		})
	}
}

func TestDirectWorkerShellUsesPersistentPTYWithoutTmux(t *testing.T) {
	root := t.TempDir()
	agent := &Agent{
		cfg:       Config{AllowShell: true},
		roots:     []string{root},
		maxJob:    10 * time.Second,
		processes: map[string]*managedProcess{},
		shells:    map[string]*shellSession{},
	}
	defer agent.shutdown()

	inspected, err := agent.executeOperation("shell.inspect", map[string]any{"session_key": "profile:test-direct-shell"})
	if err != nil {
		t.Fatal(err)
	}
	info := inspected.(map[string]any)
	if info["target_pane"] != "shell" || info["pane_count"] != 1 {
		t.Fatalf("unexpected shell inspection: %#v", info)
	}

	_, err = agent.executeOperation("shell.send", map[string]any{
		"session_key": "profile:test-direct-shell",
		"text":        testEchoCommand("__direct_shell_ok__"),
		"submit":      true,
	})
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		read, err := agent.executeOperation("shell.read", map[string]any{"session_key": "profile:test-direct-shell", "lines": 50})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(read.(map[string]any)["text"].(string), "__direct_shell_ok__") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("direct shell output not observed: %#v", read)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestStandaloneOperationsCoverFileArtifactAndProcessLifecycle(t *testing.T) {
	root := t.TempDir()
	agent := &Agent{
		cfg:       Config{AllowShell: true},
		roots:     []string{root},
		maxJob:    10 * time.Second,
		processes: map[string]*managedProcess{},
	}

	filePath := filepath.Join(root, "nested", "worker.txt")
	written, err := agent.executeOperation("file.write", map[string]any{"path": filePath, "content": "standalone-file\n", "create_dirs": true})
	if err != nil {
		t.Fatal(err)
	}
	if written.(map[string]any)["path"] != filePath {
		t.Fatalf("unexpected file.write result: %#v", written)
	}

	artifact, err := agent.executeOperation("artifact.collect", map[string]any{"path": filePath, "max_bytes": 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	artifactMap := artifact.(map[string]any)
	if artifactMap["text"] != "standalone-file\n" || artifactMap["is_text"] != true {
		t.Fatalf("unexpected artifact: %#v", artifactMap)
	}

	executed, err := agent.executeOperation("workspace.exec", map[string]any{"command": testEchoCommand("standalone-exec"), "cwd": root, "timeout_ms": 5000})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(executed.(map[string]any)["stdout"].(string)) != "standalone-exec" {
		t.Fatalf("unexpected exec result: %#v", executed)
	}

	started, err := agent.executeOperation("process.start", map[string]any{"command": testProcessCommand(), "cwd": root})
	if err != nil {
		t.Fatal(err)
	}
	processID := started.(map[string]any)["process_id"].(string)
	deadline := time.Now().Add(3 * time.Second)
	for {
		status, err := agent.executeOperation("process.status", map[string]any{"process_id": processID, "lines": 20})
		if err != nil {
			t.Fatal(err)
		}
		statusMap := status.(map[string]any)
		if statusMap["state"] == "EXITED" {
			if !strings.Contains(statusMap["output_tail"].(string), "process-ok") {
				t.Fatalf("missing process output: %#v", statusMap)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("managed process did not exit")
		}
		time.Sleep(20 * time.Millisecond)
	}

	logs, err := agent.executeOperation("process.logs", map[string]any{"process_id": processID, "cursor": 0, "max_bytes": 1024})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.(map[string]any)["text"].(string), "process-ok") {
		t.Fatalf("unexpected process logs: %#v", logs)
	}

	longRun, err := agent.executeOperation("process.start", map[string]any{"command": testLongCommand(), "cwd": root})
	if err != nil {
		t.Fatal(err)
	}
	longID := longRun.(map[string]any)["process_id"].(string)
	stopped, err := agent.executeOperation("process.stop", map[string]any{"process_id": longID, "grace_ms": 50, "force": true})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := stopped.(map[string]any)["forced"]; !ok {
		t.Fatalf("missing forced field: %#v", stopped)
	}
}

func TestStandaloneCleanupPlanRemovesOnlyInstallerManagedPaths(t *testing.T) {
	base := t.TempDir()
	userHome := filepath.Join(base, "user")
	t.Setenv("HOME", userHome)
	installRoot := filepath.Join(base, "share", "worker_mcp")
	runtimeDir := filepath.Join(installRoot, "current")
	workerStateHome := filepath.Join(userHome, ".worker_mcp")
	binDir := filepath.Join(userHome, ".local", "bin")
	binPath := filepath.Join(binDir, "worker_mcp")
	if err := os.MkdirAll(runtimeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workerStateHome, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	binaryPath := filepath.Join(runtimeDir, "worker_mcp")
	if err := os.WriteFile(binaryPath, []byte("fixture"), 0755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		binPath = binaryPath
	} else if err := os.Symlink(binaryPath, binPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workerStateHome, "install-root"), []byte(installRoot+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workerStateHome, "bin-path"), []byte(binPath+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workerStateHome, "config.json"), []byte(`{"tmux_created_by_worker":false}`), 0600); err != nil {
		t.Fatal(err)
	}

	plan, err := buildCleanupPlanFor(runtimeDir, workerStateHome)
	if err != nil {
		t.Fatal(err)
	}
	if plan.installRoot != installRoot || (runtime.GOOS != "windows" && !plan.removeBin) {
		t.Fatalf("unexpected cleanup plan: %#v", plan)
	}
	result, err := applyCleanupPlan(plan)
	if err != nil {
		t.Fatal(err)
	}
	if result["code"] != "UNINSTALLED" {
		t.Fatalf("unexpected cleanup result: %#v", result)
	}
	deadline := time.Now().Add(6 * time.Second)
	for _, target := range []string{workerStateHome, installRoot, binPath} {
		for {
			_, statErr := os.Lstat(target)
			if os.IsNotExist(statErr) {
				break
			}
			if runtime.GOOS != "windows" || time.Now().After(deadline) {
				t.Fatalf("expected removed path %s, got %v", target, statErr)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

func TestResourceGuardStopsWorkerManagedProcessAndBlocksNewExecution(t *testing.T) {
	root := t.TempDir()
	agent := &Agent{
		cfg:       Config{AllowShell: true},
		roots:     []string{root},
		maxJob:    5 * time.Second,
		processes: map[string]*managedProcess{},
		commands:  map[int]*exec.Cmd{},
		shells:    map[string]*shellSession{},
	}
	started, err := agent.startManagedProcess(map[string]any{"command": testLongCommand(), "cwd": root})
	if err != nil {
		t.Fatal(err)
	}
	processID := started.(map[string]any)["process_id"].(string)
	time.Sleep(50 * time.Millisecond)
	stopped := agent.stopWorkerOwnedWorkloads()
	if stopped.ManagedProcesses != 1 {
		t.Fatalf("expected one managed process stopped, got %+v", stopped)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		status, statusErr := agent.processStatus(map[string]any{"process_id": processID, "lines": 10})
		if statusErr != nil {
			t.Fatal(statusErr)
		}
		if status.(map[string]any)["state"] == "EXITED" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	agent.resourceEmergency.Store(true)
	_, err = agent.startManagedProcess(map[string]any{"command": testEchoCommand("should-not-run"), "cwd": root})
	if err == nil || errorCode(err) != "WORKER_MEMORY_EMERGENCY" {
		t.Fatalf("expected WORKER_MEMORY_EMERGENCY, got %v", err)
	}
	if !resourceGuardBlocksOperation("workspace.exec") || !resourceGuardBlocksOperation("process.start") || resourceGuardBlocksOperation("process.status") {
		t.Fatal("resource emergency operation policy is incorrect")
	}
}

func TestTaskScopedMemoryGuardDecisions(t *testing.T) {
	cases := []struct {
		name            string
		snapshot        memorySnapshot
		expectEmergency bool
	}{
		{"unknown total", memorySnapshot{}, false},
		{"old threshold", memorySnapshot{TotalBytes: 1000, AvailableBytes: 100}, false},
		{"below limit", memorySnapshot{TotalBytes: 1000, AvailableBytes: 21}, false},
		{"exact limit", memorySnapshot{TotalBytes: 1000, AvailableBytes: 20}, true},
		{"above limit", memorySnapshot{TotalBytes: 1000, AvailableBytes: 19}, true},
		{"no available memory", memorySnapshot{TotalBytes: 1000}, true},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if resourceGuardShouldRejectStart(testCase.snapshot) != testCase.expectEmergency {
				t.Fatal("unexpected task start decision")
			}
			if resourceGuardShouldStopActiveTask(true, testCase.snapshot) != testCase.expectEmergency {
				t.Fatal("unexpected active task decision")
			}
			if resourceGuardShouldStopActiveTask(false, testCase.snapshot) {
				t.Fatal("idle Worker must ignore host RAM")
			}
		})
	}
	if resourceGuardBlocksOperation("file.write") || resourceGuardBlocksOperation("process.stop") || resourceGuardBlocksOperation("shell.read") {
		t.Fatal("recovery/read operations must remain available during high RAM")
	}
	if !resourceGuardBlocksOperation("workspace.exec") || !resourceGuardBlocksOperation("process.start") || !resourceGuardBlocksOperation("shell.send") || !resourceGuardBlocksOperation("tmux.send") {
		t.Fatal("execution operations must use RAM preflight")
	}
}

func TestMemoryGuardErrorContract(t *testing.T) {
	snapshot := memorySnapshot{TotalBytes: 1000, AvailableBytes: 20}
	startErr := taskStartMemoryError(snapshot)
	stopErr := (&Agent{}).resourceEmergencyError()
	if errorCode(startErr) != "WORKER_MEMORY_EMERGENCY" || errorCode(stopErr) != "WORKER_MEMORY_EMERGENCY" {
		t.Fatal("RAM guard error code changed")
	}
	if !strings.Contains(startErr.Error(), "hard limit of 98%") || !strings.Contains(stopErr.Error(), "hard limit of 98%") {
		t.Fatalf("unexpected RAM guard messages: %v; %v", startErr, stopErr)
	}
}

func TestMemoryGuardAlertContract(t *testing.T) {
	alerts := make(chan map[string]any, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for range 2 {
			var alert map[string]any
			if err := conn.ReadJSON(&alert); err != nil {
				return
			}
			alerts <- alert
		}
	}))
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	agent := &Agent{state: State{WorkerID: "fixture-id", Name: "fixture-worker"}}
	socket := &safeSocket{ws: conn}
	snapshot := memorySnapshot{TotalBytes: 1000, AvailableBytes: 20}
	agent.sendResourceAlert(socket, "WORKER_MEMORY_EMERGENCY", "critical", "task_start", snapshot, stoppedWorkloads{})
	agent.sendResourceAlert(socket, "WORKER_MEMORY_EMERGENCY", "critical", "task_running", snapshot, stoppedWorkloads{WorkspaceCommands: 2, ManagedProcesses: 1})
	for _, phase := range []string{"task_start", "task_running"} {
		select {
		case alert := <-alerts:
			if alert["type"] != "resource_alert" || alert["code"] != "WORKER_MEMORY_EMERGENCY" || alert["severity"] != "critical" || alert["phase"] != phase ||
				alert["threshold_percent"] != float64(98) || alert["memory_used_percent"] != float64(98) ||
				alert["memory_total_bytes"] != float64(1000) || alert["memory_available_bytes"] != float64(20) ||
				alert["worker_id"] != "fixture-id" || alert["worker_name"] != "fixture-worker" {
				t.Fatalf("unexpected %s alert: %+v", phase, alert)
			}
			if _, err := time.Parse(time.RFC3339Nano, payloadString(alert, "at")); err != nil {
				t.Fatalf("invalid alert timestamp: %v", err)
			}
			stopped, ok := alert["stopped"].(map[string]any)
			if !ok {
				t.Fatal("missing stopped workload counts")
			}
			workspaceCount, processCount := float64(0), float64(0)
			if phase == "task_running" {
				workspaceCount, processCount = 2, 1
			}
			if stopped["workspace_commands"] != workspaceCount || stopped["managed_processes"] != processCount || stopped["shell_sessions"] != float64(0) {
				t.Fatalf("unexpected stopped counts: %+v", stopped)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for resource alert")
		}
	}
}

func TestPlatformMemorySnapshotIsSane(t *testing.T) {
	snapshot, err := platformMemorySnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.TotalBytes == 0 || snapshot.AvailableBytes > snapshot.TotalBytes {
		t.Fatalf("invalid memory snapshot: %+v", snapshot)
	}
	used := snapshot.usedPercent()
	if used < 0 || used > 100 {
		t.Fatalf("invalid used percent: %f", used)
	}
}

func TestLiveWebSocketWorkerDisableEnableReconnect(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix PTY and process-group fixture; Windows requires native QA")
	}
	root := t.TempDir()
	t.Setenv("MCP_WORKER_WORKER_HOME", filepath.Join(root, "worker-home"))
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("MCP_WORKER_WORKER_DISABLE_SYSTEMD_SCOPES", "1")
	privatePEM, publicPEM, err := generateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	publicKey := parsePublicKeyForTest(t, publicPEM)
	const workerID = "11111111-2222-4333-8444-555555555555"
	marker := filepath.Join(root, "marker.txt")
	if err := os.WriteFile(marker, []byte("same-root"), 0600); err != nil {
		t.Fatal(err)
	}
	var phase atomic.Int32
	disable := make(chan struct{})
	remove := make(chan struct{})
	rejected := make(chan struct{}, 8)
	nonces := make(chan string, 16)
	reconnected := make(chan map[string]any, 4)
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := r.Header.Get("x-br-worker-nonce")
		canonical := workerID + "\n" + r.Header.Get("x-br-worker-timestamp") + "\n" + nonce + "\n" + connectPath
		signature, err := base64.StdEncoding.DecodeString(r.Header.Get("x-br-worker-signature"))
		if r.URL.Path != connectPath || r.Header.Get("x-br-worker-id") != workerID || err != nil ||
			!ed25519.Verify(publicKey, []byte(canonical), signature) {
			http.Error(w, "invalid signature", 401)
			return
		}
		nonces <- nonce
		currentPhase := phase.Load()
		if currentPhase == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "WORKER_DISABLED"})
			rejected <- struct{}{}
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(12 * time.Second))
		_ = conn.WriteJSON(map[string]any{"type": "connected", "worker_id": workerID})
		_ = conn.WriteJSON(map[string]any{"type": "heartbeat_ack", "server_time": time.Now().UTC().Format(time.RFC3339Nano)})
		if currentPhase == 0 {
			_ = conn.WriteJSON(map[string]any{"type": "job", "job_id": "old-job", "operation": "workspace.exec", "timeout_ms": 30000,
				"payload": map[string]any{"command": testLongCommand(), "cwd": root, "timeout_ms": 30000}})
			_ = conn.WriteJSON(map[string]any{"type": "stream_open", "stream_id": "old-stream", "operation": "shell.attach",
				"payload": map[string]any{"session_key": "lifecycle-shell"}})
			select {
			case <-disable:
			case <-time.After(8 * time.Second):
				return
			}
			phase.Store(1)
			// Queue another open just before revocation: cancellation must not
			// allow a late PTY to survive into the next connection.
			_ = conn.WriteJSON(map[string]any{"type": "stream_open", "stream_id": "late-stream", "operation": "shell.attach",
				"payload": map[string]any{"session_key": "late-shell"}})
			_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(4003, "worker-disabled"), time.Now().Add(time.Second))
			return
		}
		_ = conn.WriteJSON(map[string]any{"type": "job", "job_id": "new-file", "operation": "artifact.collect", "timeout_ms": 5000,
			"payload": map[string]any{"path": marker}})
		_ = conn.WriteJSON(map[string]any{"type": "job", "job_id": "new-job", "operation": "workspace.exec", "timeout_ms": 5000,
			"payload": map[string]any{"command": testEchoCommand("reconnected"), "cwd": root}})
		_ = conn.WriteJSON(map[string]any{"type": "stream_open", "stream_id": "new-stream", "operation": "shell.attach",
			"payload": map[string]any{"session_key": "lifecycle-shell"}})
		for count := 0; count < 3; {
			var message map[string]any
			if err := conn.ReadJSON(&message); err != nil {
				return
			}
			if message["type"] == "result" || message["type"] == "stream_state" {
				reconnected <- message
				count++
			}
		}
		select {
		case <-remove:
		case <-time.After(8 * time.Second):
			return
		}
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(4004, "worker-removed"), time.Now().Add(time.Second))
	}))
	defer server.Close()
	cfg := Config{ServerURL: server.URL, WorkerName: "Lifecycle Fixture", ProfileName: "Fixture",
		AllowedRoots: []string{root}, AllowShell: true, AllowInsecureHTTP: true, MaxJobMS: defaultMaxJobMS}
	state := State{PrivateKey: privatePEM, PublicKey: publicPEM, WorkerID: workerID, Name: cfg.WorkerName, ServerURL: server.URL}
	if err := writeJSONAtomic(configPath(), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONAtomic(statePath(), &state); err != nil {
		t.Fatal(err)
	}
	agent, err := newAgent()
	if err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	started, err := agent.startManagedProcess(map[string]any{"cwd": root, "command": testLongCommand()})
	if err != nil {
		t.Fatal(err)
	}
	record, err := agent.getProcess(started.(map[string]any)["process_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- agent.run() }()
	var oldShell *shellSession
	deadline := time.Now().Add(5 * time.Second)
	for {
		agent.shellMu.Lock()
		oldShell = agent.shells["lifecycle-shell"]
		agent.shellMu.Unlock()
		agent.commandMu.Lock()
		commands := len(agent.commands)
		agent.commandMu.Unlock()
		if oldShell != nil && commands == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fixture did not start the initial PTY and job")
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(disable)
	// Observe more than one rejected handshake. A systemd restart is not involved.
	for i := 0; i < 2; i++ {
		select {
		case <-rejected:
		case err := <-runDone:
			t.Fatalf("agent exited while disabled: %v", err)
		case <-time.After(8 * time.Second):
			t.Fatal("no disabled handshake retry")
		}
	}
	if agent.shutting.Load() || agent.jobCount.Load() != 0 {
		t.Fatal("temporary disable must drain jobs without shutting down")
	}
	select {
	case <-record.done:
	default:
		t.Fatal("managed process survived disable")
	}
	select {
	case <-oldShell.done:
	default:
		t.Fatal("PTY survived disable")
	}
	agent.shellMu.Lock()
	shellCount := len(agent.shells)
	agent.shellMu.Unlock()
	if shellCount != 0 {
		t.Fatalf("old or late shell survived disable: %d", shellCount)
	}
	agent.commandMu.Lock()
	commandCount := len(agent.commands)
	agent.commandMu.Unlock()
	if commandCount != 0 {
		t.Fatal("workspace command survived disable")
	}
	if _, err := os.Stat(connectionReceiptPath()); !os.IsNotExist(err) {
		t.Fatalf("disabled Worker retained connection receipt: %v", err)
	}
	phase.Store(2)
	results := map[string]bool{}
	for len(results) < 3 {
		select {
		case message := <-reconnected:
			if message["type"] == "stream_state" && message["stream_id"] == "new-stream" && message["state"] == "CONNECTED" {
				results["shell"] = true
				continue
			}
			payload, _ := message["result"].(map[string]any)
			if message["ok"] != true {
				t.Fatalf("job after enable failed: %#v", message)
			}
			switch message["job_id"] {
			case "new-file":
				results["file"] = payload["text"] == "same-root"
				if !results["file"] {
					t.Fatalf("anchored root was not reusable: %#v", payload)
				}
			case "new-job":
				results["job"] = payload["stdout"] == "reconnected"
				if !results["job"] {
					t.Fatalf("new job failed: %#v", payload)
				}
			}
		case err := <-runDone:
			t.Fatalf("agent exited before reconnect: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("enable did not restore jobs and PTY")
		}
	}
	agent.shellMu.Lock()
	newShell := agent.shells["lifecycle-shell"]
	agent.shellMu.Unlock()
	if newShell == nil || newShell == oldShell {
		t.Fatal("new connection reused revoked shell")
	}
	var receipt connectionReceipt
	if ok, err := readJSON(connectionReceiptPath(), &receipt); err != nil || !ok || receipt.WorkerID != workerID || receipt.PID != os.Getpid() {
		t.Fatalf("missing authenticated receipt for same PID and identity: %v", err)
	}
	seen := map[string]bool{}
	for len(nonces) > 0 {
		nonce := <-nonces
		if nonce == "" || seen[nonce] {
			t.Fatal("reconnect reused a signed nonce")
		}
		seen[nonce] = true
	}
	if len(seen) < 4 {
		t.Fatalf("expected initial, disabled retries and enabled signed handshakes: %d", len(seen))
	}
	close(remove)
	select {
	case err := <-runDone:
		if err != nil || !agent.shutting.Load() {
			t.Fatalf("permanent removal must stop the agent: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("permanent removal did not stop the agent")
	}
}
