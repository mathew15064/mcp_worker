package main

import (
	"os"
	"strconv"
	"testing"
	"time"
)

func TestConnectionReceiptRejectsStaleOrMismatchedState(t *testing.T) {
	t.Setenv("MCP_WORKER_WORKER_HOME", t.TempDir())
	cfg := Config{ServerURL: "https://example.invalid"}
	state := State{WorkerID: "fixture-worker"}
	if err := writeJSONAtomic(configPath(), cfg); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONAtomic(statePath(), state); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pidPath(), []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-time.Second)
	receipt := connectionReceipt{PID: os.Getpid(), WorkerID: state.WorkerID, ConfigHash: configFingerprint(cfg), ReceivedAt: time.Now().Add(-time.Millisecond), ServerTime: time.Now().UTC().Format(time.RFC3339Nano)}
	save := func() {
		t.Helper()
		if err := writeJSONAtomic(connectionReceiptPath(), receipt); err != nil {
			t.Fatal(err)
		}
	}
	save()
	if _, err := readCurrentReceipt(os.Getpid(), since); err != nil {
		t.Fatal(err)
	}
	if _, err := readCurrentReceipt(os.Getpid(), time.Now()); errorCode(err) != "WORKER_CONNECTION_UNCONFIRMED" {
		t.Fatalf("stale receipt: %v", err)
	}
	receipt.WorkerID = "other-worker"
	save()
	if _, err := readCurrentReceipt(os.Getpid(), since); errorCode(err) != "WORKER_CONNECTION_UNCONFIRMED" {
		t.Fatalf("wrong identity: %v", err)
	}
	receipt.WorkerID = state.WorkerID
	receipt.ConfigHash = "other-config"
	save()
	if _, err := readCurrentReceipt(os.Getpid(), since); errorCode(err) != "WORKER_CONFIG_CHANGED" {
		t.Fatalf("wrong config: %v", err)
	}
}
