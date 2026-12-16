package documents

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const journalCheckInterval = 5 * time.Minute
const journalTrimSize = 64 << 20

func (index indexer) maintainJournal(ctx context.Context) {
	for ctx.Err() == nil {
		info, err := os.Stat(filepath.Join(index.DocumentRoot, "search.db-wal"))
		if err == nil && info.Size() >= journalTrimSize {
			checkpoint, cancel := context.WithTimeout(ctx, 10*time.Second)
			trimmed, err := index.trimJournal(checkpoint)
			cancel()
			if err != nil && ctx.Err() == nil {
				index.log("Document journal checkpoint: %v", err)
			} else if trimmed {
				index.log("Document journal checkpoint released SQLite WAL space")
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			index.log("Inspect document journal: %v", err)
		}
		waitIndex(ctx, journalCheckInterval)
	}
}

func (index indexer) trimJournal(ctx context.Context) (bool, error) {
	conn, err := index.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	var busy, frames, checkpointed int
	// Flush the pages we can without waiting for readers or taking the writer lock.
	if err := conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &frames, &checkpointed); err != nil {
		return false, err
	}
	if busy != 0 || frames < 0 || frames != checkpointed {
		return false, nil
	}

	var timeout int
	if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&timeout); err != nil {
		return false, err
	}
	// A reader or writer may have arrived after the passive checkpoint. Give up
	// on this pass rather than holding the write lock while waiting for it.
	if _, err := conn.ExecContext(ctx, "PRAGMA busy_timeout=0"); err != nil {
		return false, err
	}
	defer func() {
		if _, err := conn.ExecContext(context.WithoutCancel(ctx), fmt.Sprintf("PRAGMA busy_timeout=%d", timeout)); err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	if err := conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &checkpointed); err != nil {
		return false, err
	}
	return busy == 0 && frames == 0, nil
}
