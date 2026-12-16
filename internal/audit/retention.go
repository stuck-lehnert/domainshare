package audit

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const retentionDays = 90
const retentionBatchSize = 5000
const retentionInterval = time.Hour

func retentionCutoff(now time.Time) int64 {
	return now.UTC().AddDate(0, 0, -retentionDays).Unix()
}

// Reuse the two activity streams' time indexes. The outer order selects one
// bounded batch from both streams without a full scan or an additional index.
const selectExpired = `
INSERT INTO temp.audit_expiring (id)
SELECT id FROM (
    SELECT id, occurred_second FROM audit_events
        WHERE share <> 'FSLogix' COLLATE NOCASE AND occurred_second < ?1
    UNION ALL
    SELECT id, occurred_second FROM audit_events
        WHERE share = 'FSLogix' COLLATE NOCASE AND occurred_second < ?1
    ORDER BY occurred_second, id LIMIT ?2
)`

const expiringEvents = ` FROM temp.audit_expiring x CROSS JOIN audit_events e ON e.id = x.id`
const expiringDay = `(e.occurred_second / 86400 - (e.occurred_second % 86400 < 0))`
const expiringDays = `(SELECT DISTINCT ` + expiringDay + expiringEvents + `)`

// pruneExpired removes rows and their derived data in one short transaction.
// Once backfill is ready, every event has contributed to the daily rollups.
func (s *Store) pruneExpired(ctx context.Context, cutoff int64, limit int) (int, error) {
	var removed int64
	err := s.write(ctx, func(ctx context.Context, conn *sql.Conn) error {
		var ready bool
		if err := conn.QueryRowContext(ctx, `SELECT ready FROM audit_rollup_state WHERE singleton = 1`).Scan(&ready); err != nil || !ready {
			return err
		}
		if _, err := conn.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS audit_expiring (id INTEGER PRIMARY KEY);
			DELETE FROM temp.audit_expiring;`); err != nil {
			return err
		}
		selected, err := conn.ExecContext(ctx, selectExpired, cutoff, limit)
		if err != nil {
			return err
		}
		removed, err = selected.RowsAffected()
		if err != nil || removed == 0 {
			return err
		}

		for _, statement := range []string{
			`WITH expired AS (
				SELECT ` + expiringDay + ` AS day, e.account, count(*) AS amount` + expiringEvents + `
				GROUP BY day, e.account
			)
			UPDATE audit_daily_totals AS d SET event_count = d.event_count - expired.amount
			FROM expired WHERE d.day = expired.day AND d.account = expired.account`,
			`WITH expired AS (
				SELECT ` + expiringDay + ` AS day, e.account, e.user, e.share, e.action, e.result, e.success,
					count(*) AS amount` + expiringEvents + `
				GROUP BY day, e.account, e.user COLLATE NOCASE, e.share COLLATE NOCASE, e.action, e.result COLLATE NOCASE, e.success
			)
			UPDATE audit_daily_counts AS d SET event_count = d.event_count - expired.amount
			FROM expired WHERE d.day = expired.day AND d.account = expired.account AND d.user = expired.user
				AND d.share = expired.share AND d.action = expired.action AND d.result = expired.result AND d.success = expired.success`,
			`DELETE FROM audit_daily_totals WHERE day IN ` + expiringDays + ` AND event_count <= 0`,
			`DELETE FROM audit_daily_counts WHERE day IN ` + expiringDays + ` AND event_count <= 0`,
			`DELETE FROM audit_daily_facets AS f WHERE f.day IN ` + expiringDays + ` AND NOT EXISTS (
				SELECT 1 FROM audit_daily_counts d WHERE d.day = f.day AND d.account = f.account
				AND f.value = CASE f.kind WHEN 'user' THEN d.user WHEN 'share' THEN d.share WHEN 'action' THEN d.action END
			)`,
			`DELETE FROM audit_path_events WHERE (path_id, event_second, event_id) IN (
				SELECT e.path_id, e.occurred_second, e.id` + expiringEvents + `
			)`,
			`DELETE FROM audit_paths AS p WHERE p.id IN (SELECT e.path_id` + expiringEvents + `)
				AND NOT EXISTS (SELECT 1 FROM audit_path_events pe WHERE pe.path_id = p.id)`,
			`DELETE FROM audit_events WHERE id IN (SELECT id FROM temp.audit_expiring)`,
		} {
			if _, err := conn.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		return pruneDedup(ctx, conn, cutoff)
	})
	if err != nil {
		return 0, fmt.Errorf("expire audit history: %w", err)
	}
	return int(removed), nil
}
