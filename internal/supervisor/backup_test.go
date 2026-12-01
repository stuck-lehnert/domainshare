package supervisor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stuck-lehnert/domainshare/internal/config"
)

func TestBackupStartsResumeWorkerWithScheduleDisabled(t *testing.T) {
	root := t.TempDir()
	store, err := config.Open(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	checkpoint := filepath.Join(root, "backup-pending", "work")
	if err := os.MkdirAll(checkpoint, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkpoint, "job.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	binary, args := filepath.Join(root, "backup-worker"), filepath.Join(root, "args")
	script := []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$BACKUP_TEST_ARGS\"\n")
	if err := os.WriteFile(binary, script, 0700); err != nil {
		t.Fatal(err)
	}
	run := runner{store: store, options: Options{Native: true, Binary: binary}}
	snapshot := config.Snapshot{Phase: "configured", Values: config.Values{
		"BACKUP_DESTINATION": "sftp://backup.example.test/data", "BACKUP_AUTO_ENABLED": false,
	}}
	now := time.Now().UTC()
	env := map[string]string{"BACKUP_TEST_ARGS": args}
	if err := run.backupTick(t.Context(), snapshot, env, now); err != nil {
		t.Fatal(err)
	}
	if run.backup == nil {
		t.Fatal("supervisor did not start a resume worker")
	}
	defer run.backup.stop()
	select {
	case <-run.backup.done:
	case <-time.After(5 * time.Second):
		t.Fatal("resume worker did not exit")
	}
	if data, err := os.ReadFile(args); err != nil || !strings.HasSuffix(string(data), "\n--resume\n") {
		t.Fatalf("unexpected backup worker arguments: %q, %v", data, err)
	}
	if err := run.backupTick(t.Context(), snapshot, env, now); err != nil || run.backup != nil {
		t.Fatalf("supervisor launched a second resume attempt: %v", err)
	}
}
