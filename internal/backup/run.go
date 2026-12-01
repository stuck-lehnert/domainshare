package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Run stages, uploads, and applies retention to a single backup. An empty
// destination or another process holding the lock is a successful no-op.
func Run(ctx context.Context, options Options) error {
	if strings.TrimSpace(options.Destination) == "" {
		log := newLogger(options)
		defer log.close()
		log.print("BACKUP_DESTINATION is unset, skipping backup")
		return nil
	}
	err := RunConfigured(ctx, options.StateRoot, func() (Options, error) { return options, nil })
	if errors.Is(err, ErrBusy) {
		log := newLogger(options)
		defer log.close()
		log.print("Another backup process is already running; skipping this cycle")
		return nil
	}
	return err
}

// RunConfigured reads options while holding the same lock taken by settings
// writes. A pending worker cannot start with an outdated destination or key.
func RunConfigured(ctx context.Context, root string, load func() (Options, error)) error {
	return runConfigured(ctx, root, load, false)
}

// ResumeConfigured only continues a job that was already started.
func ResumeConfigured(ctx context.Context, root string, load func() (Options, error)) error {
	return runConfigured(ctx, root, load, true)
}

func runConfigured(ctx context.Context, root string, load func() (Options, error), resumeOnly bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if root == "" {
		return errors.New("STATE_ROOT is required for a backup")
	}
	if err := os.MkdirAll(root, 0755); err != nil {
		return err
	}
	lock, err := AcquireLock(root)
	if err != nil {
		return err
	}
	defer lock.Close()

	options, err := load()
	if err != nil {
		return err
	}
	if options.StateRoot != root {
		return errors.New("backup options do not match the locked state directory")
	}
	if strings.TrimSpace(options.Destination) == "" {
		return nil
	}
	return runLocked(ctx, options, resumeOnly)
}

func runLocked(ctx context.Context, options Options, resumeOnly bool) (err error) {
	log := newLogger(options)
	defer log.close()

	d, parseErr := parseDestination(strings.TrimSpace(options.Destination), options.Namespace)
	work := backupWork(options.StateRoot)
	job, err := readJob(work)
	if err != nil {
		return err
	}
	profile := backupProfile(options, d)
	resuming := job != nil && job.Profile == profile
	if resumeOnly && !resuming {
		return nil
	}
	trigger := options.Trigger
	if trigger == "" {
		trigger = "manual"
	}
	if resuming {
		trigger = job.Trigger
	}
	status := newStatus(options.StatusPath, d.redacted, trigger, log)
	defer func() {
		if err != nil {
			message := redactError(err.Error(), options.Password, d.password)
			log.print("ERROR: %s", message)
			status.finish(false, message)
			if message != err.Error() {
				err = errors.New(message)
			}
		}
	}()
	if parseErr != nil {
		return parseErr
	}
	if resuming {
		status.write(map[string]any{"startedAt": job.StartedAt, "snapshot": job.Snapshot, "message": "Resuming backup"})
		log.print("Resuming snapshot %s", job.Snapshot)
	}

	b, err := openBackend(ctx, d)
	if err != nil {
		return err
	}
	defer b.close()
	pendingPath := journalPath(options.StateRoot, d)

	if !resuming {
		if err := cleanupPending(ctx, b, pendingPath, log); err != nil {
			return err
		}
		if err := os.RemoveAll(work); err != nil {
			return err
		}
	}
	existing, err := b.directories(ctx)
	if err != nil {
		return err
	}
	var complete bool
	if resuming {
		complete = job.Published
		if !complete && slices.Contains(existing, job.Snapshot) {
			complete, err = b.hasMarker(ctx, job.Snapshot)
			if err != nil {
				return err
			}
		} else if !complete && job.Next > 0 {
			job.Next = 0
			if err := job.save(work); err != nil {
				return err
			}
		}
	} else {
		now := time.Now()
		name, err := chooseSnapshotName(now, existing)
		if err != nil {
			return err
		}
		job = &backupJob{Snapshot: name, StartedAt: timestamp(now), Trigger: trigger, Profile: profile}
		if err := job.save(work); err != nil {
			return err
		}
		log.print("Starting backup to %s", d.redacted)
		log.print("Creating snapshot %s", name)
		status.write(map[string]any{"snapshot": name, "startedAt": job.StartedAt})
	}

	if !complete && len(job.Sources) == 0 {
		job.Sources, err = stageSources(ctx, options, work, status, log)
		if err != nil {
			return err
		}
		if len(job.Sources) == 0 {
			message := "No backup sources are available, skipping backup"
			log.print("%s", message)
			if err := os.RemoveAll(work); err != nil {
				return err
			}
			status.finish(true, message)
			return nil
		}
		status.write(map[string]any{"message": "Measuring backup payload"})
		job.Sizes, err = measurePayload(ctx, job.Sources)
		if err != nil {
			return err
		}
		if err := job.save(work); err != nil {
			return err
		}
	}
	var total int64
	for _, size := range job.Sizes {
		total += size
	}
	log.print("Backup payload size: %s", formatSize(total))
	status.write(map[string]any{"state": "running", "totalBytes": total, "message": "Backup payload: " + formatSize(total)})
	if !complete {
		if err := writeAtomic(pendingPath, []byte(job.Snapshot+"\n"), true); err != nil {
			return err
		}
		if err := upload(ctx, b, job, work, options, total, status, log); err != nil {
			return err
		}
	}
	if !job.Published {
		job.Published = true
		if err := job.save(work); err != nil {
			return err
		}
	}

	retained, err := prune(ctx, b, options.Retention, log)
	if err != nil {
		return err
	}
	if err := os.Remove(pendingPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	status.finish(true, fmt.Sprintf("Backup completed; %d snapshot(s) retained", retained))
	return nil
}

func redactError(message string, secrets ...string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		message = strings.ReplaceAll(message, secret, "***")
		message = strings.ReplaceAll(message, url.QueryEscape(secret), "***")
		message = strings.ReplaceAll(message, url.PathEscape(secret), "***")
	}
	return message
}

func stageSources(ctx context.Context, options Options, work string, status *runStatus, log *runLogger) ([]Source, error) {
	if options.Encrypted && options.Password == "" {
		return nil, errors.New("BACKUP_ARCHIVE_PASSWORD must be set when encryption is enabled")
	}
	if err := validatePassword(options.Password); err != nil {
		return nil, err
	}

	var sources []Source
	destinations := make(map[string]bool)
	for _, source := range options.Sources {
		name := source.Destination
		if !filepath.IsLocal(name) || name == "." || name != filepath.Clean(name) || strings.ContainsAny(name, "\\:\r\n\x00") {
			return nil, errors.New("backup source must be a relative snapshot path")
		}
		if options.Encrypted {
			name = strings.ReplaceAll(name, "/", "-")
		}
		if destinations[name] {
			return nil, fmt.Errorf("duplicate backup source destination: %s", name)
		}
		destinations[name] = true

		path, err := filepath.Abs(source.Path)
		if err != nil {
			return nil, err
		}
		source.Path = path
		switch {
		case source.Destination == "state":
			status.write(map[string]any{"message": "Creating consistent state database snapshot"})
			checkpoint := filepath.Join(work, "state")
			if err := stageCheckpoint(checkpoint, func(stage string) error {
				return stageState(ctx, path, filepath.Join(stage, "state"), options, log)
			}); err != nil {
				return nil, err
			}
			source.Path = filepath.Join(checkpoint, "state")
		case source.Destination == "data/groups" && !options.Encrypted:
			status.write(map[string]any{"state": "running", "currentSource": "data/groups", "message": "Creating group archives"})
			password := options.Password
			if options.KeyID != "" {
				password = ""
			}
			source.Path = filepath.Join(work, "groups")
			if err := stageCheckpoint(source.Path, func(stage string) error {
				return stageGroups(ctx, path, stage, password, status, log)
			}); err != nil {
				return nil, err
			}
		case !options.Encrypted:
			info, err := os.Stat(path)
			if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.IsDir()) {
				log.print("Skipping missing source: %s", path)
				continue
			}
			if err != nil {
				return nil, err
			}
		}
		sources = append(sources, source)
	}
	if options.Encrypted && len(sources) > 0 {
		return stageEncrypted(ctx, sources, work, options, status, log)
	}
	return sources, nil
}

func measurePayload(ctx context.Context, sources []Source) ([]int64, error) {
	sizes := make([]int64, len(sources))
	for i, source := range sources {
		err := filepath.WalkDir(source.Path, func(path string, entry fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			rootTrash := entry.Name() == trashDirectory && excludesRootTrash(source.Destination) && filepath.Dir(path) == source.Path
			if path != source.Path && (isOfficeLock(path) || (rootTrash && entry.IsDir())) {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if !entry.Type().IsRegular() {
				return nil
			}
			info, err := entry.Info()
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			sizes[i] += info.Size()
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return sizes, nil
}

func upload(ctx context.Context, b backend, job *backupJob, work string, options Options, total int64, status *runStatus, log *runLogger) error {
	interval := options.ProgressInterval
	if interval <= 0 {
		interval = 10 * time.Second
	}
	interactive := options.ProgressMode == "always"
	if options.ProgressMode != "never" && !interactive {
		if file, ok := log.stderr.(*os.File); ok {
			interactive = isTTY(file)
		}
	}
	var base int64
	for _, size := range job.Sizes[:job.Next] {
		base += size
	}
	for index := job.Next; index < len(job.Sources); index++ {
		source, size := job.Sources[index], job.Sizes[index]
		log.print("Syncing %s", source.Destination)
		progress := &transferProgress{source: source, sourceSize: size, base: base,
			total: total, interval: interval, log: log, status: status, interactive: interactive}
		progress.resetAttempt()
		progress.report(time.Now(), true)
		err := b.syncSource(ctx, job.Snapshot, source, progress)
		if err == nil {
			progress.maxTransferred = size
			clear(progress.active)
		}
		progress.report(time.Now(), true)
		if interactive {
			fmt.Fprint(log.stderr, "\r\x1b[K")
		}
		if err != nil {
			return err
		}
		job.Next = index + 1
		if err := job.save(work); err != nil {
			return err
		}
		base += size
	}
	return b.writeMarker(ctx, job.Snapshot)
}
