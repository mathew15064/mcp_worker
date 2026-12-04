package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Migrate only stopped, unsigned manual installations with the conventional
// layout. Signed installations and systemd overrides require separate review.
func migrateLocalDev(options cliOptions) (resultErr error) {
	if runtime.GOOS != "linux" {
		return fail("WORKER_MIGRATION_UNSUPPORTED", "Legacy Dev migration is Linux only.")
	}
	if err := validateLifecycleOptions(options, "check", "sha256", "yes"); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || home == "/" || os.Getenv("MCP_WORKER_WORKER_HOME") != "" {
		return fail("WORKER_MIGRATION_UNSAFE", "Use the original OS user with the default Worker home.")
	}
	legacy := filepath.Join(home, ".worker_mcp")
	canonical := filepath.Join(home, ".mcp_worker")
	legacyRoot := filepath.Join(home, ".local", "share", "worker_mcp")
	legacyBin := filepath.Join(home, ".local", "bin", "worker_mcp")
	legacyExe := filepath.Join(legacyRoot, "current", "worker_mcp")
	for _, p := range []string{legacy, legacyRoot, filepath.Dir(legacyBin), canonical, filepath.Join(home, ".local", "share", "mcp_worker")} {
		if canonicalBoundaryPath(p) != filepath.Clean(p) {
			return fail("WORKER_MIGRATION_UNSAFE", "Unexpected symlink in migration paths.")
		}
	}
	for _, p := range []string{canonical, filepath.Join(home, ".local", "share", "mcp_worker"), filepath.Join(home, ".local", "bin", "mcp_worker")} {
		if !pathAbsent(p) {
			return fail("WORKER_MIGRATION_EXISTING", "Canonical installation already exists.")
		}
	}
	info, err := os.Lstat(legacy)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fail("WORKER_MIGRATION_UNSAFE", "Legacy state must be a private directory.")
	}
	for _, name := range []string{"release-version", "release-commit", "release-key-sha256", "release-manifest-sha256", "release-public-key.pem", "service-mode", devInstallMarker} {
		if !pathAbsent(filepath.Join(legacy, name)) {
			return fail("WORKER_MIGRATION_REVIEW_REQUIRED", "Signed, managed or previously migrated installation detected; no automatic trust or service migration.")
		}
	}
	if os.Geteuid() == 0 && home == "/root" {
		for _, path := range []string{canonicalUnitPath, canonicalSystemBin, "/etc/systemd/system/worker_mcp.service", "/etc/systemd/system/worker_mcp.service.d", "/usr/local/sbin/worker_mcp"} {
			if !pathAbsent(path) {
				return fail("WORKER_MIGRATION_REVIEW_REQUIRED", "Existing system installation requires reviewed maintenance.")
			}
		}
	}
	if readPID() != 0 && processAlive(readPID()) {
		return fail("WORKER_MIGRATION_RUNNING", "Stop the legacy Worker locally before migration.")
	}
	for _, name := range []string{"config.json", "state.json"} {
		i, e := os.Lstat(filepath.Join(legacy, name))
		if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0077 != 0 {
			return fail("WORKER_MIGRATION_UNSAFE", "Legacy state and config must be private regular files.")
		}
	}
	var cfg Config
	var state State
	ok, err := readJSON(filepath.Join(legacy, "config.json"), &cfg)
	if err != nil || !ok {
		return fail("WORKER_CONFIG_INVALID", "Legacy configuration cannot be parsed.")
	}
	ok, err = readJSON(filepath.Join(legacy, "state.json"), &state)
	if err != nil || !ok || state.WorkerID == "" || state.ServerURL != cfg.ServerURL {
		return fail("WORKER_MIGRATION_UNSAFE", "Legacy identity and configuration do not match.")
	}
	if _, err := validateServerURL(cfg.ServerURL, cfg.AllowInsecureHTTP); err != nil {
		return err
	}
	if _, err := normalizeRoots(strings.Join(cfg.AllowedRoots, ",")); err != nil {
		return err
	}
	priv, err := parsePrivateKey(state.PrivateKey)
	if err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(priv.Public())
	block, _ := pem.Decode([]byte(state.PublicKey))
	if err != nil || block == nil || string(block.Bytes) != string(pub) {
		return fail("WORKER_MIGRATION_UNSAFE", "Legacy identity key pair does not match.")
	}
	if !pathAbsent(legacyRoot) {
		i, e := os.Lstat(legacyRoot)
		if e != nil || !i.IsDir() || readText(filepath.Join(legacy, "install-root")) != legacyRoot {
			return fail("WORKER_MIGRATION_UNSAFE", "Legacy install root is not recorded.")
		}
	}
	if !pathAbsent(legacyBin) && (!exactLink(legacyBin, legacyExe) || readText(filepath.Join(legacy, "bin-path")) != legacyBin) {
		return fail("WORKER_MIGRATION_UNSAFE", "Legacy CLI is not the recorded installation link.")
	}
	if options["check"] == "true" {
		fmt.Println("migration: READY_OFFLINE_UNSIGNED_MANUAL")
		return nil
	}
	if options["yes"] != "true" {
		return fail("WORKER_MIGRATION_CONFIRMATION_REQUIRED", "Review migrate --check, then use --yes with the verified SHA256.")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if isWithinRoot(exe, legacy) || isWithinRoot(exe, legacyRoot) {
		return fail("WORKER_MIGRATION_UNSAFE", "Run the new downloaded binary from a separate private directory.")
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != options["sha256"] {
		return fail("WORKER_INSTALL_CHECKSUM", "Downloaded Dev binary checksum does not match.")
	}
	owner, err := openLogOwner(legacy)
	if err != nil {
		return fail("WORKER_MIGRATION_RUNNING", "Legacy Worker home is locked.")
	}
	defer owner.Close()
	if readPID() != 0 && processAlive(readPID()) {
		return fail("WORKER_MIGRATION_RUNNING", "Worker became active.")
	}
	archive, err := os.MkdirTemp(home, ".mcp_worker-legacy-")
	if err != nil {
		return err
	}
	type move struct{ from, to string }
	moves := []move{}
	markerCreated := false
	committed := false
	defer func() {
		if committed {
			return
		}
		if markerCreated {
			_ = os.Remove(filepath.Join(canonical, devInstallMarker))
		}
		for i := len(moves) - 1; i >= 0; i-- {
			m := moves[i]
			if err := os.Rename(m.to, m.from); err != nil {
				resultErr = fmt.Errorf("Migration rollback incomplete; inspect %s: %w", archive, err)
				return
			}
		}
		_ = os.Remove(archive)
	}()
	relocate := func(from, to string) error {
		if pathAbsent(from) {
			return nil
		}
		if err := os.Rename(from, to); err != nil {
			return err
		}
		moves = append(moves, move{from, to})
		return nil
	}
	if err := relocate(legacyRoot, filepath.Join(archive, "install")); err != nil {
		return err
	}
	if err := relocate(legacyBin, filepath.Join(archive, "cli")); err != nil {
		return err
	}
	if err := relocate(legacy, canonical); err != nil {
		return err
	}
	for _, name := range []string{"install-root", "bin-path"} {
		if err := relocate(filepath.Join(canonical, name), filepath.Join(archive, name)); err != nil {
			return err
		}
	}
	if err := createFile(filepath.Join(canonical, devInstallMarker), []byte("retained\n"), 0600); err != nil {
		return err
	}
	markerCreated = true
	if err := installLocalDev(cliOptions{"sha256": options["sha256"]}); err != nil {
		return err
	}
	committed = true
	fmt.Printf("migration: INSTALLED_OFFLINE\nlegacy_runtime_archive: %s\nRun mcp_worker start, connection test, then verify the same Worker ID on Server.\n", archive)
	return nil
}
