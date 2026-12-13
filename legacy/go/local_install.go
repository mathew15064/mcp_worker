package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const devInstallMarker = "local-dev-install"
const canonicalUnitPath = "/etc/systemd/system/mcp_worker.service"
const canonicalSystemBin = "/usr/local/sbin/mcp_worker"

// Local Dev setup consumes only an already downloaded, explicitly pinned binary.
// It never downloads, enrolls, replaces a signed install, or changes trust records.
func validateLifecycleOptions(options cliOptions, allowed ...string) error {
	for key := range options {
		valid := false
		for _, name := range allowed {
			if key == name {
				valid = true
				break
			}
		}
		if !valid {
			return fail("CLI_ARGUMENT_INVALID", "Unsupported lifecycle option: "+key)
		}
	}
	return nil
}

func stopManagedWorker(options cliOptions) error {
	if err := platformManageService("stop"); err != nil {
		return err
	}
	if options["disable"] == "true" {
		return platformManageService("disable")
	}
	return nil
}

type localDevPaths struct{ home, root, binary, alias, legacyAlias string }

func canonicalDevPaths() (localDevPaths, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || home == "/" {
		return localDevPaths{}, fmt.Errorf("Invalid OS home")
	}
	home = filepath.Clean(home)
	p := localDevPaths{home: filepath.Join(home, ".mcp_worker"), root: filepath.Join(home, ".local", "share", "mcp_worker"), alias: filepath.Join(home, ".local", "bin", "mcp_worker"), legacyAlias: filepath.Join(home, ".local", "bin", "worker_mcp")}
	p.binary = filepath.Join(p.root, "current", "mcp_worker")
	if os.Getenv("MCP_WORKER_WORKER_HOME") != "" && filepath.Clean(os.Getenv("MCP_WORKER_WORKER_HOME")) != p.home {
		return p, fail("WORKER_INSTALL_UNSAFE", "Custom Worker home requires explicit maintenance.")
	}
	for _, legacy := range []string{filepath.Join(home, ".worker_mcp"), filepath.Join(home, ".local", "share", "worker_mcp")} {
		if !pathAbsent(legacy) {
			return p, fail("WORKER_INSTALL_EXISTING", "Legacy installation detected. Preserve its identity and use a reviewed migration.")
		}
	}
	// Do not write through symlinked parent directories.
	for _, target := range []string{p.home, p.root, filepath.Dir(p.binary), filepath.Dir(p.alias)} {
		if canonicalBoundaryPath(target) != filepath.Clean(target) {
			return p, fail("WORKER_INSTALL_UNSAFE", "Unexpected symlink in installation path.")
		}
	}
	return p, nil
}
func pathAbsent(p string) bool { _, err := os.Lstat(p); return errors.Is(err, os.ErrNotExist) }
func exactRegularFile(p string, data []byte) bool {
	i, err := os.Lstat(p)
	if err != nil || !i.Mode().IsRegular() {
		return false
	}
	b, err := os.ReadFile(p)
	return err == nil && string(b) == string(data)
}
func exactLink(p, target string) bool { v, e := os.Readlink(p); return e == nil && v == target }
func createFile(p string, data []byte, mode os.FileMode) error {
	f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if e != nil {
		return e
	}
	_, e = f.Write(data)
	closeErr := f.Close()
	if e != nil {
		_ = os.Remove(p)
		return e
	}
	if closeErr != nil {
		_ = os.Remove(p)
		return closeErr
	}
	return nil
}
func localDevUnit() []byte {
	return []byte("[Unit]\nDescription=mcp_worker local Dev Worker\nAfter=network-online.target\nWants=network-online.target\nConditionPathExists=/root/.mcp_worker/state.json\n\n[Service]\nType=simple\nUser=root\nEnvironment=HOME=/root\nEnvironment=MCP_WORKER_WORKER_HOME=/root/.mcp_worker\nExecStart=/usr/local/sbin/mcp_worker run\nNoNewPrivileges=true\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=10\nMemoryMax=512M\nTasksMax=128\n\n[Install]\nWantedBy=multi-user.target\n")
}
func localSystemctl(args ...string) error {
	output, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s failed: %s", args[0], strings.TrimSpace(string(output)))
	}
	return nil
}
func installLocalDev(options cliOptions) error {
	if runtime.GOOS != "linux" {
		return fail("WORKER_INSTALL_UNSUPPORTED", "Local Dev install is currently Linux only.")
	}
	if err := validateLifecycleOptions(options, "sha256", "systemd"); err != nil {
		return err
	}
	p, err := canonicalDevPaths()
	if err != nil {
		return err
	}
	managed := options["systemd"] == "true"
	if managed && (os.Geteuid() != 0 || p.home != "/root/.mcp_worker") {
		return fail("WORKER_INSTALL_PERMISSION", "Systemd install requires explicit root execution with HOME=/root; omit --systemd for a manual user install.")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != options["sha256"] {
		return fail("WORKER_INSTALL_CHECKSUM", "Provide the exact SHA256 displayed by the authenticated Dev download.")
	}
	if !pathAbsent(p.root) || !pathAbsent(p.alias) || !pathAbsent(p.legacyAlias) {
		return fail("WORKER_INSTALL_EXISTING", "Installation or CLI path already exists; refusing replacement.")
	}
	retained := !pathAbsent(p.home)
	if retained {
		if !exactRegularFile(filepath.Join(p.home, devInstallMarker), []byte("retained\n")) {
			return fail("WORKER_INSTALL_EXISTING", "Existing state is not a retained local Dev installation.")
		}
		for _, name := range []string{"release-version", "release-commit", "release-key-sha256", "release-manifest-sha256", "release-public-key.pem", "service-mode"} {
			if !pathAbsent(filepath.Join(p.home, name)) {
				return fail("WORKER_INSTALL_EXISTING", "Existing trust or service state requires reviewed migration.")
			}
		}
		if readPID() != 0 && processAlive(readPID()) {
			return fail("WORKER_INSTALL_EXISTING", "Retained state still has a running process.")
		}
	}
	if managed {
		for _, f := range []string{canonicalUnitPath, canonicalSystemBin, "/etc/systemd/system/worker_mcp.service", "/usr/local/sbin/worker_mcp", canonicalUnitPath + ".d"} {
			if !pathAbsent(f) {
				return fail("WORKER_INSTALL_EXISTING", "Existing system installation requires reviewed migration.")
			}
		}
		for _, unit := range []string{"mcp_worker.service", "worker_mcp.service"} {
			output, err := exec.Command("systemctl", "show", unit, "--property=LoadState", "--value").Output()
			if err != nil || strings.TrimSpace(string(output)) != "not-found" {
				return fail("WORKER_INSTALL_EXISTING", "Cannot verify that both service names are unused.")
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(p.root), 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.alias), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(p.root, 0700); err != nil {
		return err
	}
	// Undo only files this invocation created; never remove existing retained state.
	createdHome := false
	createdUnit := false
	created := []string{}
	committed := false
	defer func() {
		if !committed {
			if createdUnit && exactRegularFile(canonicalUnitPath, localDevUnit()) {
				_ = localSystemctl("disable", "mcp_worker.service")
			}
			for i := len(created) - 1; i >= 0; i-- {
				_ = os.Remove(created[i])
			}
			_ = os.Remove(filepath.Dir(p.binary))
			_ = os.Remove(p.root)
			if createdHome {
				_ = os.Remove(p.home)
			}
			if managed {
				_ = localSystemctl("daemon-reload")
			}
		}
	}()
	if !retained {
		if err := os.Mkdir(p.home, 0700); err != nil {
			return err
		}
		createdHome = true
	}
	if err := os.Mkdir(filepath.Dir(p.binary), 0700); err != nil {
		return err
	}
	if err := createFile(p.binary, data, 0755); err != nil {
		return err
	}
	created = append(created, p.binary)
	for _, a := range []string{p.alias, p.legacyAlias} {
		if err := os.Symlink(p.binary, a); err != nil {
			return err
		}
		created = append(created, a)
	}
	if managed {
		if err := os.Symlink(p.binary, canonicalSystemBin); err != nil {
			return err
		}
		created = append(created, canonicalSystemBin)
		if err := createFile(canonicalUnitPath, localDevUnit(), 0644); err != nil {
			return err
		}
		created = append(created, canonicalUnitPath)
		createdUnit = true
		if err := createFile(filepath.Join(p.home, "service-mode"), []byte("systemd:mcp_worker.service\n"), 0600); err != nil {
			return err
		}
		created = append(created, filepath.Join(p.home, "service-mode"))
		if err := localSystemctl("daemon-reload"); err != nil {
			return err
		}
		if err := localSystemctl("enable", "mcp_worker.service"); err != nil {
			return err
		}
	}
	marker := filepath.Join(p.home, devInstallMarker)
	markerData := []byte("installed-manual\n")
	if managed {
		markerData = []byte("installed-systemd\n")
	}
	if retained {
		if err := os.WriteFile(marker, markerData, 0600); err != nil {
			return err
		}
	} else {
		if err := createFile(marker, markerData, 0600); err != nil {
			return err
		}
		created = append(created, marker)
	}
	committed = true
	fmt.Printf("[mcp_worker] Dev installed: %s\nAdd %s to PATH if needed. Next: mcp_worker login or start (if already enrolled).\n", p.binary, filepath.Dir(p.alias))
	return nil
}

func uninstallCommand(options cliOptions) error {
	if err := validateLifecycleOptions(options, "yes", "keep-config"); err != nil {
		return err
	}
	if options["yes"] != "true" {
		fmt.Print("Uninstall local Worker? Type yes to confirm: ")
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(answer) != "yes" {
			return fail("WORKER_UNINSTALL_CANCELLED", "Uninstall cancelled.")
		}
	}
	if !pathAbsent(filepath.Join(workerHome(), devInstallMarker)) {
		return uninstallLocalDev(options["keep-config"] == "true")
	}
	if options["keep-config"] == "true" {
		return fail("WORKER_UNINSTALL_UNSUPPORTED", "Retained-state uninstall is supported for the new local Dev installation.")
	}
	return uninstallLocal()
}
func uninstallLocalDev(keep bool) error {
	if runtime.GOOS != "linux" {
		return fail("WORKER_INSTALL_UNSUPPORTED", "Local Dev uninstall is currently Linux only.")
	}
	p, err := canonicalDevPaths()
	if err != nil {
		return err
	}
	marker := filepath.Join(p.home, devInstallMarker)
	managed := exactRegularFile(marker, []byte("installed-systemd\n"))
	if (!managed && !exactRegularFile(marker, []byte("installed-manual\n"))) || managed != serviceManaged() {
		return fail("WORKER_UNINSTALL_UNSAFE", "Local Dev installation record and service mode do not match.")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil || exe != p.binary {
		return fail("WORKER_UNINSTALL_UNSAFE", "Run uninstall using the installed mcp_worker CLI.")
	}
	for _, a := range []string{p.alias, p.legacyAlias} {
		if !exactLink(a, p.binary) {
			return fail("WORKER_UNINSTALL_UNSAFE", "CLI path was modified; refusing removal.")
		}
	}
	for _, dir := range []string{p.root, filepath.Dir(p.binary)} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		expected := "current"
		if dir == filepath.Dir(p.binary) {
			expected = "mcp_worker"
		}
		if len(entries) != 1 || entries[0].Name() != expected {
			return fail("WORKER_UNINSTALL_UNSAFE", "Unexpected installation contents; refusing removal.")
		}
	}
	originalPID := readPID()
	if managed {
		if os.Geteuid() != 0 || p.home != "/root/.mcp_worker" || serviceUnitName() != "mcp_worker.service" || !exactRegularFile(canonicalUnitPath, localDevUnit()) || !exactLink(canonicalSystemBin, p.binary) || !pathAbsent(canonicalUnitPath+".d") {
			return fail("WORKER_UNINSTALL_UNSAFE", "Managed unit differs from local Dev installation.")
		}
		output, e := exec.Command("systemctl", "show", "mcp_worker.service", "-p", "FragmentPath", "-p", "DropInPaths").Output()
		if e != nil || !strings.Contains(string(output), "FragmentPath="+canonicalUnitPath+"\n") || !strings.Contains(string(output), "DropInPaths=\n") {
			return fail("WORKER_UNINSTALL_UNSAFE", "Cannot verify active unit ownership.")
		}
		if err := stopManagedWorker(cliOptions{"disable": "true"}); err != nil {
			return err
		}
	} else {
		if pid := readPID(); processAlive(pid) {
			actual, e := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
			if e != nil || actual != p.binary {
				return fail("WORKER_UNINSTALL_UNSAFE", "PID does not identify the installed Worker.")
			}
		}
		if err := stopWorker(); err != nil {
			return err
		}
	}
	if clearStalePID() != 0 {
		return fail("WORKER_UNINSTALL_UNSAFE", "Worker is still running.")
	}
	if originalPID > 1 {
		if actual, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", originalPID)); err == nil && actual == p.binary {
			return fail("WORKER_UNINSTALL_UNSAFE", "Worker process did not exit.")
		}
	}
	// Delete exact managed files, not arbitrary directory trees.
	if managed {
		for _, f := range []string{canonicalUnitPath, canonicalSystemBin, filepath.Join(p.home, "service-mode")} {
			if err := os.Remove(f); err != nil {
				return err
			}
		}
		if err := localSystemctl("daemon-reload"); err != nil {
			return err
		}
	}
	for _, f := range []string{p.alias, p.legacyAlias, p.binary, filepath.Dir(p.binary), p.root} {
		if err := os.Remove(f); err != nil {
			return err
		}
	}
	if keep {
		if err := os.WriteFile(filepath.Join(p.home, devInstallMarker), []byte("retained\n"), 0600); err != nil {
			return err
		}
	} else {
		if err := os.RemoveAll(p.home); err != nil {
			return err
		}
	}
	fmt.Println("[mcp_worker] Local Dev installation removed. Remove the server record separately if no longer needed.")
	return nil
}
