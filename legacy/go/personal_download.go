package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

const personalArtifactLimit = 32 * 1024 * 1024

type personalManifest struct {
	Version        string
	Commit         string
	ManifestSHA256 string
	Origin         string
	Distribution   string
	Artifacts      []struct {
		File   string
		SHA256 string
	}
}

// downloadPersonalArtifact uses the installed HTTPS origin and explicit owner pins.
func downloadPersonalArtifact(origin, target, source, pin string) ([]byte, error) {
	filename, err := releaseArtifactName()
	if err != nil {
		return nil, err
	}
	grant, err := hiddenPrompt("One-time download grant (hidden)")
	if err != nil {
		return nil, err
	}
	if len(grant) != 53 || !strings.HasPrefix(grant, "br_enroll_") {
		return nil, fail("WORKER_PERSONAL_UPDATE_GRANT", "Invalid download grant.")
	}
	for _, character := range grant {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-", character) {
			return nil, fail("WORKER_PERSONAL_UPDATE_GRANT", "Invalid download grant.")
		}
	}
	client := &http.Client{Timeout: 120 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	manifestBytes, err := personalDownload(client, origin+"/worker/personal/manifest", grant, 8192)
	if err != nil {
		return nil, err
	}
	artifactHash, err := personalManifestHash(manifestBytes, origin, target, source, pin, filename)
	if err != nil {
		return nil, err
	}
	artifact, err := personalDownload(client, origin+"/worker/personal/artifact/"+source+"/"+artifactHash+"/"+filename, grant, personalArtifactLimit)
	grant = ""
	if err != nil {
		return nil, err
	}
	if sha256Text(artifact) != artifactHash {
		return nil, fail("WORKER_PERSONAL_UPDATE_HASH", "Downloaded artifact checksum mismatch.")
	}
	return artifact, nil
}

func personalDownload(client *http.Client, address, grant string, limit int64) ([]byte, error) {
	request, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+grant)
	response, err := client.Do(request)
	if err != nil {
		return nil, fail("WORKER_PERSONAL_UPDATE_DOWNLOAD", "HTTPS download failed.")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fail("WORKER_PERSONAL_UPDATE_DOWNLOAD", fmt.Sprintf("Download refused (HTTP %d).", response.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return nil, fail("WORKER_PERSONAL_UPDATE_DOWNLOAD", "Incomplete or oversized download.")
	}
	return data, nil
}

// Reconstruct the canonical pinned SHA256SUMS inventory, rather than trusting
// only the manifest's self-reported digest. The artifact hash is bound to it.
func personalManifestHash(data []byte, origin, target, source, pin, filename string) (string, error) {
	var manifest personalManifest
	if err := json.Unmarshal(data, &manifest); err != nil || manifest.Distribution != "PERSONAL_HTTPS_SHA256" || manifest.Origin != origin ||
		manifest.Version != target || manifest.Commit != source || manifest.ManifestSHA256 != pin || len(manifest.Artifacts) != 8 {
		return "", fail("WORKER_PERSONAL_UPDATE_MANIFEST", "Manifest does not match approved pins.")
	}
	var inventory strings.Builder
	artifactHash := ""
	for index, artifact := range manifest.Artifacts {
		if artifact.File != canonicalReleaseFiles[index] || !releaseSHA.MatchString(artifact.SHA256) {
			return "", fail("WORKER_PERSONAL_UPDATE_MANIFEST", "Invalid platform inventory.")
		}
		fmt.Fprintf(&inventory, "%s  %s\n", artifact.SHA256, artifact.File)
		if artifact.File == filename {
			artifactHash = artifact.SHA256
		}
	}
	metadata := []byte("version=" + target + "\ncommit=" + source + "\n")
	fmt.Fprintf(&inventory, "%s  WORKER_RELEASE\n", sha256Text(metadata))
	if artifactHash == "" || sha256Text([]byte(inventory.String())) != pin {
		return "", fail("WORKER_PERSONAL_UPDATE_MANIFEST", "Checksum inventory differs from approved manifest.")
	}
	return artifactHash, nil
}

func verifyPersonalBinary(binary, target, source string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, binary, "version").Output()
	expected := "worker_mcp " + target + " commit=" + source + " runtime="
	if err != nil || len(output) > 512 || bytes.Count(output, []byte("\n")) != 1 || !bytes.HasPrefix(output, []byte(expected)) {
		return fail("WORKER_PERSONAL_UPDATE_RUNTIME", "Candidate version/commit verification failed.")
	}
	return nil
}
