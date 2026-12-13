//go:build windows

package main

func platformStartManagedService() error {
	if readText(serviceModePath()) == "personal-scheduled-task" {
		return fail("WORKER_SERVICE_NATIVE_MAINTENANCE", "Personal Scheduled Task uses the native manager and installed maintenance script; direct CLI lifecycle is disabled.")
	}
	return fail("WORKER_SERVICE_UNSUPPORTED", "Managed Windows Service startup is not enabled for this build yet; run worker_mcp start after login.")
}

func platformRestartManagedService() error {
	if readText(serviceModePath()) == "personal-scheduled-task" {
		return fail("WORKER_SERVICE_NATIVE_MAINTENANCE", "Personal Scheduled Task uses the native manager and installed maintenance script; direct CLI lifecycle is disabled.")
	}
	return fail("WORKER_SERVICE_UNSUPPORTED", "Managed service restart is not enabled for this build yet.")
}

func platformManageService(action string) error {
	if readText(serviceModePath()) == "personal-scheduled-task" {
		return fail("WORKER_SERVICE_NATIVE_MAINTENANCE", "Personal Scheduled Task uses the native manager and installed maintenance script; direct CLI lifecycle is disabled.")
	}
	return fail("WORKER_SERVICE_UNSUPPORTED", "systemd-managed Worker services are supported on Linux only.")
}
