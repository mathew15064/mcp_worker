//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const personalRecoveryName = "mcp_worker.personal-recovery"

// Explicit unsigned local lifecycle only. The signed update implementation
// remains independent, including its pinned public key and downgrade checks.
func updatePersonal(options cliOptions) error {
	if err := validateLifecycleOptions(options, "version", "commit", "manifest-sha256"); err != nil {
		return err
	}
	target, source, pin := options["version"], options["commit"], options["manifest-sha256"]
	relation, err := compareReleaseVersion(target, version)
	if err != nil || relation <= 0 || !releaseCommit.MatchString(source) || !releaseSHA.MatchString(pin) {
		return fail("WORKER_PERSONAL_UPDATE_PINS", "Provide a strictly higher version and exact commit and manifest SHA-256.")
	}
	paths, managed, err := personalUpdatePaths()
	if err != nil {
		return err
	}
	var config Config
	var state State
	ok, err := readJSON(configPath(), &config)
	if err != nil || !ok || config.AllowInsecureHTTP {
		return fail("WORKER_PERSONAL_UPDATE_ORIGIN", "Valid enrolled HTTPS config required.")
	}
	ok, err = readJSON(statePath(), &state)
	if err != nil || !ok || state.WorkerID == "" || state.ServerURL != config.ServerURL {
		return fail("WORKER_PERSONAL_UPDATE_ORIGIN", "Enrolled identity and config origin differ.")
	}
	releaseBase, err := hostedReleaseBase(config.ServerURL)
	if err != nil || strings.TrimSuffix(releaseBase, "/worker/dist") != config.ServerURL {
		return fail("WORKER_PERSONAL_UPDATE_ORIGIN", "Exact enrolled HTTPS origin required.")
	}
	origin := config.ServerURL
	// An interrupted update leaves its recovery file; never overwrite it.
	recovery := filepath.Join(filepath.Dir(paths.binary), personalRecoveryName)
	if !pathAbsent(recovery) {
		return fail("WORKER_PERSONAL_UPDATE_RECOVERY", "Previous update recovery file exists; inspect before retrying.")
	}
	lock, err := os.OpenFile(filepath.Join(paths.home, ".personal-update.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	lockInfo, err := lock.Stat()
	if err != nil || !lockInfo.Mode().IsRegular() {
		return fail("WORKER_PERSONAL_UPDATE_BUSY", "Unsafe update lock.")
	}
	lockStat, statOK := lockInfo.Sys().(*syscall.Stat_t)
	if !statOK || lockStat.Nlink != 1 || lockStat.Uid != uint32(os.Geteuid()) || lockInfo.Mode().Perm()&0077 != 0 {
		return fail("WORKER_PERSONAL_UPDATE_BUSY", "Unsafe update lock ownership.")
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail("WORKER_PERSONAL_UPDATE_BUSY", "Another personal update is active.")
	}
	if !pathAbsent(recovery) {
		return fail("WORKER_PERSONAL_UPDATE_RECOVERY", "Previous update recovery file exists.")
	}
	artifact, err := downloadPersonalArtifact(origin, target, source, pin)
	if err != nil {
		return err
	}
	stage, err := os.CreateTemp(filepath.Dir(paths.binary), ".personal-stage-")
	if err != nil {
		return err
	}
	stagePath := stage.Name()
	defer os.Remove(stagePath)
	_, writeErr := stage.Write(artifact)
	if writeErr == nil {
		writeErr = stage.Chmod(0755)
	}
	if writeErr == nil {
		writeErr = stage.Sync()
	}
	closeErr := stage.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := verifyPersonalBinary(stagePath, target, source); err != nil {
		return err
	}
	// Revalidate the installation and current running executable after download.
	if _, _, err := personalUpdatePaths(); err != nil {
		return err
	}
	oldPID := readPID()
	if oldPID <= 1 {
		return fail("WORKER_PERSONAL_UPDATE_STOPPED", "Start the enrolled Worker before updating.")
	}
	if err := stopPersonalProcess(paths.binary, oldPID, managed); err != nil {
		return err
	}
	if err := replacePersonalBinary(paths, stagePath, recovery, managed, target, source); err != nil {
		return err
	}
	fmt.Printf("[mcp_worker] Personal update complete: %s -> %s; identity and service registration retained.\n", version, target)
	return nil
}

func personalUpdatePaths() (localDevPaths, bool, error) {
	paths, err := canonicalDevPaths()
	if err != nil {
		return paths, false, err
	}
	for _, name := range []string{"release-version", "release-commit", "release-key-sha256", "release-manifest-sha256", "release-public-key.pem"} {
		if !pathAbsent(filepath.Join(paths.home, name)) {
			return paths, false, fail("WORKER_PERSONAL_UPDATE_SIGNED", "Signed trust records present; use signed update only.")
		}
	}
	marker := filepath.Join(paths.home, devInstallMarker)
	managed := exactRegularFile(marker, []byte("installed-systemd\n"))
	if !managed && !exactRegularFile(marker, []byte("installed-manual\n")) {
		return paths, false, fail("WORKER_PERSONAL_UPDATE_INSTALL", "Only an explicit unsigned local installation is eligible.")
	}
	exe, err := os.Executable()
	if err != nil {
		return paths, false, err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil || exe != paths.binary || !exactLink(paths.alias, paths.binary) || !exactLink(paths.legacyAlias, paths.binary) {
		return paths, false, fail("WORKER_PERSONAL_UPDATE_INSTALL", "Run the installed canonical CLI; installation aliases must match.")
	}
	for _, name := range []string{paths.binary, configPath(), statePath(), marker} {
		info, err := os.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return paths, false, fail("WORKER_PERSONAL_UPDATE_INSTALL", "Unsafe installation file.")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
			return paths, false, fail("WORKER_PERSONAL_UPDATE_INSTALL", "Installation file ownership or links are unsafe.")
		}
	}
	if managed {
		if os.Geteuid() != 0 || paths.home != "/root/.mcp_worker" || !exactRegularFile(serviceModePath(), []byte("systemd:mcp_worker.service\n")) ||
			!exactRegularFile(canonicalUnitPath, localDevUnit()) || !exactLink(canonicalSystemBin, paths.binary) || !pathAbsent(canonicalUnitPath+".d") {
			return paths, false, fail("WORKER_PERSONAL_UPDATE_SERVICE", "Managed unit differs from local installation.")
		}
		output, err := exec.Command("systemctl", "show", "mcp_worker.service", "-p", "FragmentPath", "-p", "DropInPaths").Output()
		if err != nil || !strings.Contains(string(output), "FragmentPath="+canonicalUnitPath+"\n") || !strings.Contains(string(output), "DropInPaths=\n") {
			return paths, false, fail("WORKER_PERSONAL_UPDATE_SERVICE", "Cannot verify active unit ownership.")
		}
	} else if !pathAbsent(serviceModePath()) {
		return paths, false, fail("WORKER_PERSONAL_UPDATE_SERVICE", "Unexpected service mode.")
	}
	return paths, managed, nil
}

// A pidfd prevents signaling a recycled unrelated PID. Verify the opened
// process executable before signaling; do not trust the PID file alone.
func stopPersonalProcess(binary string, pid int, managed bool) error {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fail("WORKER_PERSONAL_UPDATE_PID", "Cannot safely open the running Worker process.")
	}
	defer unix.Close(fd)
	actual, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil || actual != binary {
		return fail("WORKER_PERSONAL_UPDATE_PID", "PID is not the installed Worker.")
	}
	installedInfo, err := os.Stat(binary)
	processInfo, processErr := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil || processErr != nil || !os.SameFile(installedInfo, processInfo) {
		return fail("WORKER_PERSONAL_UPDATE_PID", "Worker executable identity differs.")
	}
	if managed {
		mainPID, err := exec.Command("systemctl", "show", "mcp_worker.service", "--property=MainPID", "--value").Output()
		if err != nil || strings.TrimSpace(string(mainPID)) != fmt.Sprint(pid) {
			return fail("WORKER_PERSONAL_UPDATE_SERVICE", "Unit MainPID differs from Worker PID.")
		}
		if err := serviceSystemctl("stop"); err != nil {
			return err
		}
	} else if err := unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0); err != nil {
		return err
	}
	events := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	count, err := unix.Poll(events, 15000)
	if err != nil || count != 1 || events[0].Revents&unix.POLLIN == 0 {
		return fail("WORKER_PERSONAL_UPDATE_STOP", "Worker did not exit; no binary replacement.")
	}
	if processAlive(readPID()) {
		return fail("WORKER_PERSONAL_UPDATE_STOP", "Worker PID remains active; no replacement.")
	}
	return nil
}

func startPersonalBinary(binary string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, binary, "start").Run(); err != nil {
		return fail("WORKER_PERSONAL_UPDATE_START", "Worker did not confirm a fresh connection.")
	}
	return nil
}

func replacePersonalBinary(paths localDevPaths, stage, recovery string, managed bool, target, source string) error {
	// Cooperate with the existing single-process Worker lock during replacement.
	owner, err := openLogOwner(paths.home)
	if err != nil {
		return fmt.Errorf("Worker stopped; cannot acquire replacement lock: %w", err)
	}
	if err := os.Link(paths.binary, recovery); err != nil {
		owner.Close()
		if restartErr := startPersonalBinary(paths.binary); restartErr != nil {
			return fmt.Errorf("cannot create recovery link: %w; previous Worker reconnect failed: %v", err, restartErr)
		}
		return fmt.Errorf("cannot create recovery link; previous Worker reconnected: %w", err)
	}
	if err := os.Rename(stage, paths.binary); err != nil {
		_ = os.Remove(recovery)
		owner.Close()
		if restartErr := startPersonalBinary(paths.binary); restartErr != nil {
			return fmt.Errorf("%w; previous Worker reconnect failed: %v", err, restartErr)
		}
		return err
	}
	owner.Close()
	verifyErr := verifyPersonalBinary(paths.binary, target, source)
	if verifyErr == nil {
		verifyErr = startPersonalBinary(paths.binary)
	}
	if verifyErr == nil {
		if err := os.Remove(recovery); err != nil {
			return fmt.Errorf("updated, but recovery file requires inspection: %w", err)
		}
		return nil
	}
	// Do not restore a file beneath a running candidate. Stop only the
	// verified process, then hold the owner lock through atomic restoration.
	if pid := readPID(); processAlive(pid) {
		if err := stopPersonalProcess(paths.binary, pid, managed); err != nil {
			return fmt.Errorf("%w; recovery retained at %s: %v", verifyErr, recovery, err)
		}
	} else if managed {
		if err := serviceSystemctl("stop"); err != nil {
			return fmt.Errorf("%w; recovery retained at %s: %v", verifyErr, recovery, err)
		}
	}
	owner, err = openLogOwner(paths.home)
	if err != nil {
		return fmt.Errorf("%w; recovery retained at %s: %v", verifyErr, recovery, err)
	}
	err = os.Rename(recovery, paths.binary)
	owner.Close()
	if err != nil {
		return fmt.Errorf("%w; recovery retained at %s: %v", verifyErr, recovery, err)
	}
	if err := startPersonalBinary(paths.binary); err != nil {
		return fmt.Errorf("%w; previous binary restored but reconnect failed: %v", verifyErr, err)
	}
	return fail("WORKER_PERSONAL_UPDATE_ROLLED_BACK", "Candidate failed; previous binary restored and reconnected.")
}
