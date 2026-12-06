package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersonalStagePinExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".personal-next-pin")
	expected := strings.Repeat("a", 64)
	if err := writePersonalStagePin(path, "invalid"); err == nil {
		t.Fatal("invalid digest accepted")
	}
	if !pathAbsent(path) {
		t.Fatal("invalid digest created a record")
	}
	if err := writePersonalStagePin(path, expected); err != nil {
		t.Fatal(err)
	}
	if err := writePersonalStagePin(path, strings.Repeat("b", 64)); err == nil {
		t.Fatal("existing recovery pin overwritten")
	}
	if !exactRegularFile(path, []byte(expected+"\n")) {
		t.Fatal("authenticated digest record changed")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("digest record not private")
	}
}
