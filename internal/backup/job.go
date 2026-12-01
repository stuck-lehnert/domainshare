package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

type backupJob struct {
	Snapshot  string   `json:"snapshot"`
	StartedAt string   `json:"startedAt"`
	Trigger   string   `json:"trigger"`
	Profile   string   `json:"profile"`
	Sources   []Source `json:"sources,omitempty"`
	Sizes     []int64  `json:"sizes,omitempty"`
	Next      int      `json:"next"`
	Published bool     `json:"published,omitempty"`
}

func backupWork(root string) string { return filepath.Join(root, pendingDirectory, "work") }

func jobPath(work string) string { return filepath.Join(work, "job.json") }

// HasPendingJob allows the supervisor to resume a backup independently of its schedule.
func HasPendingJob(root string) bool {
	_, err := os.Stat(jobPath(backupWork(root)))
	return err == nil
}

func backupProfile(options Options, destination destination) string {
	data, _ := json.Marshal([]any{filepath.Base(journalPath(options.StateRoot, destination)),
		options.Encrypted, options.KeyID, options.KeyFormat, options.Password,
		options.StateDBPath, options.DocumentDir, options.Sources})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func readJob(work string) (*backupJob, error) {
	data, err := os.ReadFile(jobPath(work))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var job backupJob
	if err := json.Unmarshal(data, &job); err != nil {
		return nil, fmt.Errorf("read backup job: %w", err)
	}
	if !validSnapshot(job.Snapshot) || job.Profile == "" || job.Next < 0 ||
		job.Next > len(job.Sources) || len(job.Sources) != len(job.Sizes) {
		return nil, errors.New("invalid backup job checkpoint")
	}
	return &job, nil
}

func (job *backupJob) save(work string) error {
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}
	return writeAtomic(jobPath(work), data, true)
}

// A checkpoint is a directory published with a single rename. If staging was
// interrupted only that unfinished directory is rebuilt on the next run.
func stageCheckpoint(dir string, build func(string) error) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if !info.IsDir() {
			return errors.New("backup checkpoint is not a directory")
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	temp := dir + ".partial"
	if err := os.RemoveAll(temp); err != nil {
		return err
	}
	if err := os.Mkdir(temp, 0700); err != nil {
		return err
	}
	if err := build(temp); err != nil {
		return err
	}
	return os.Rename(temp, dir)
}
