package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// This receipt is written by the running daemon after an authenticated
// broker heartbeat acknowledgement, not by the CLI opening a second socket.
// A second connection for the same identity would displace the live Worker.
type connectionReceipt struct {
	PID        int       `json:"pid"`
	WorkerID   string    `json:"worker_id"`
	ConfigHash string    `json:"config_sha256"`
	ReceivedAt time.Time `json:"received_at"`
	ServerTime string    `json:"server_time"`
}

func connectionReceiptPath() string { return filepath.Join(workerHome(), "connection-receipt.json") }
func configFingerprint(cfg Config) string {
	data, _ := json.Marshal(cfg)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
func (a *Agent) recordConnectionReceipt(serverTime string) {
	if _, err := time.Parse(time.RFC3339Nano, serverTime); err != nil {
		return
	}
	receipt := connectionReceipt{PID: os.Getpid(), WorkerID: a.state.WorkerID, ConfigHash: configFingerprint(a.cfg), ReceivedAt: time.Now().UTC(), ServerTime: serverTime}
	if err := writeJSONAtomic(connectionReceiptPath(), receipt); err != nil {
		fmt.Fprintln(a.logOutput(), "[WORKER] cannot write connection receipt:", err)
	}
}
func readCurrentReceipt(pid int, since time.Time) (connectionReceipt, error) {
	var cfg Config
	var state State
	var receipt connectionReceipt
	ok, err := readJSON(configPath(), &cfg)
	if err != nil || !ok {
		return receipt, fail("WORKER_CONFIG_INVALID", "Cannot read Worker configuration.")
	}
	ok, err = readJSON(statePath(), &state)
	if err != nil || !ok || state.WorkerID == "" {
		return receipt, fail("WORKER_NOT_LOGGED_IN", "Run mcp_worker login first.")
	}
	if readPID() != pid || !processAlive(pid) {
		return receipt, fail("WORKER_NOT_RUNNING", "Worker process is not running.")
	}
	ok, err = readJSON(connectionReceiptPath(), &receipt)
	if err != nil || !ok || receipt.PID != pid || receipt.WorkerID != state.WorkerID || !receipt.ReceivedAt.After(since) || receipt.ReceivedAt.After(time.Now()) {
		return receipt, fail("WORKER_CONNECTION_UNCONFIRMED", "Waiting for a fresh Server heartbeat acknowledgement.")
	}
	if receipt.ConfigHash != configFingerprint(cfg) {
		return receipt, fail("WORKER_CONFIG_CHANGED", "Configuration differs from the running Worker; restart after reviewing it.")
	}
	return receipt, nil
}
func connectionTest(options cliOptions) error {
	if err := validateLifecycleOptions(options, "action"); err != nil {
		return err
	}
	if options["action"] != "test" {
		return fail("CLI_ARGUMENT_INVALID", "Usage: mcp_worker connection test")
	}
	pid := readPID()
	if !processAlive(pid) {
		return fail("WORKER_NOT_RUNNING", "Worker is stopped. Run mcp_worker start first.")
	}
	since := time.Now()
	deadline := since.Add(26 * time.Second)
	for time.Now().Before(deadline) {
		receipt, err := readCurrentReceipt(pid, since)
		if err == nil {
			fmt.Printf("connection: VERIFIED\nworker_id: %s\npid: %d\nserver_ack: %s\n", receipt.WorkerID, receipt.PID, receipt.ServerTime)
			return nil
		}
		if errorCode(err) != "WORKER_CONNECTION_UNCONFIRMED" {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fail("WORKER_CONNECT_TIMEOUT", "No fresh authenticated Server heartbeat acknowledgement within 26 seconds. Check connectivity, configuration and Server logs.")
}
