package store

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"
)

// SetFeedKey stores the sealed request header of a hash list that is loaded
// from an address; nil removes it.
func (s *Store) SetFeedKey(ctx context.Context, id int64, sealed []byte) error {
	_, err := s.w.ExecContext(ctx, `UPDATE rules SET feed_key = ? WHERE id = ?`, sealed, id)
	return err
}

func (s *Store) FeedKey(ctx context.Context, id int64) ([]byte, error) {
	var sealed []byte
	err := s.r.QueryRowContext(ctx, `SELECT feed_key FROM rules WHERE id = ?`, id).Scan(&sealed)
	return sealed, mapErr(err)
}

// HashFeedsDue lists the enabled hash lists whose address should be asked
// again.
func (s *Store) HashFeedsDue(ctx context.Context, every, retry time.Duration) ([]int64, error) {
	rows, err := s.r.QueryContext(ctx,
		`SELECT id FROM rules WHERE kind = 'hashes' AND feed_url <> '' AND enabled = 1
		   AND checked_at <= CASE WHEN feed_error = '' THEN ? ELSE ? END ORDER BY id`,
		now()-int64(every.Seconds()), now()-int64(retry.Seconds()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// HashFeedFailed records why a hash list could not be loaded. Its hashes
// stay as they are.
func (s *Store) HashFeedFailed(ctx context.Context, id int64, reason string) error {
	_, err := s.w.ExecContext(ctx, `UPDATE rules SET checked_at = ?, feed_error = ? WHERE id = ?`, now(), reason, id)
	return err
}

// ReplaceFeedHashes puts the hashes of a downloaded list in the place of the
// ones a hash list had. A list without a hash, or with a line that is none,
// changes nothing.
func (s *Store) ReplaceFeedHashes(ctx context.Context, id int64, list io.Reader) (int, error) {
	count := 0
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ioc_hashes WHERE rule_id = ?`, id); err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO ioc_hashes (sha256, rule_id, label) VALUES (?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		sc := bufio.NewScanner(list)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for line := 1; sc.Scan(); line++ {
			ioc, ok, err := parseHashLine(sc.Text())
			if err != nil {
				return fmt.Errorf("line %d is not a SHA-256 hash", line)
			}
			if !ok {
				continue
			}
			res, err := stmt.ExecContext(ctx, ioc.SHA256, id, ioc.Label)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			count += int(n)
		}
		if err := sc.Err(); err != nil {
			return err
		}
		if count == 0 {
			return errors.New("the list holds no hash")
		}
		n := now()
		_, err = tx.ExecContext(ctx, `UPDATE rules SET checked_at = ?, feed_error = '', updated_at = ? WHERE id = ?`, n, n, id)
		return err
	})
	return count, err
}
