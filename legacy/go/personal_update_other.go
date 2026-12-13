//go:build !linux

package main

func updatePersonal(options cliOptions) error {
	return fail("WORKER_PERSONAL_UPDATE_NATIVE_REQUIRED", "Personal version update is currently Linux only. Run the installed Personal maintenance script with the exact target pins. Direct binary replacement is disabled.")
}
