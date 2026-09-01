// internal/backend/sqlite.go
package backend

import (
	"context"
	"database/sql"
	"errors"
	"time"

	_ "modernc.org/sqlite"
)

type SQLite struct {
	db *sql.DB
	bc *broadcaster // defined in watch.go
}

func OpenSQLite(path string) (*SQLite, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // single writer; simplest correct model for M2a
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS resources(
			kind TEXT NOT NULL, name TEXT NOT NULL, spec BLOB, revision INTEGER NOT NULL,
			PRIMARY KEY(kind,name));
		CREATE TABLE IF NOT EXISTS changes(
			revision INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT NOT NULL, name TEXT NOT NULL, value BLOB, deleted INTEGER NOT NULL DEFAULT 0, committed TEXT NOT NULL);
	`); err != nil {
		db.Close()
		return nil, err
	}
	return &SQLite{db: db, bc: newBroadcaster()}, nil
}

func (s *SQLite) Close() error { return s.db.Close() }

// writeChange inserts a change row and returns its revision. deleted marks a tombstone.
func writeChange(tx *sql.Tx, kind, name string, value []byte, deleted bool) (int64, error) {
	res, err := tx.Exec(`INSERT INTO changes(kind,name,value,deleted,committed) VALUES(?,?,?,?,?)`,
		kind, name, value, deleted, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *SQLite) currentRevision(ctx context.Context, tx *sql.Tx, kind, name string) (int64, bool, error) {
	var rev int64
	err := tx.QueryRowContext(ctx, `SELECT revision FROM resources WHERE kind=? AND name=?`, kind, name).Scan(&rev)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return rev, err == nil, err
}

func (s *SQLite) Apply(ctx context.Context, r Resource, expectedRev int64) (Resource, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Resource{}, err
	}
	defer tx.Rollback()

	cur, exists, err := s.currentRevision(ctx, tx, r.Kind, r.Name)
	if err != nil {
		return Resource{}, err
	}
	if expectedRev != 0 && (!exists || cur != expectedRev) {
		return Resource{}, &ErrConflict{Current: Resource{Kind: r.Kind, Name: r.Name, Revision: cur}}
	}
	rev, err := writeChange(tx, r.Kind, r.Name, r.Spec, false)
	if err != nil {
		return Resource{}, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO resources(kind,name,spec,revision) VALUES(?,?,?,?)
		 ON CONFLICT(kind,name) DO UPDATE SET spec=excluded.spec, revision=excluded.revision`,
		r.Kind, r.Name, r.Spec, rev); err != nil {
		return Resource{}, err
	}
	if err := tx.Commit(); err != nil {
		return Resource{}, err
	}
	s.bc.broadcast(rev)
	r.Revision = rev
	return r, nil
}

func (s *SQLite) Get(ctx context.Context, kind, name string) (Resource, error) {
	r := Resource{Kind: kind, Name: name}
	err := s.db.QueryRowContext(ctx, `SELECT spec,revision FROM resources WHERE kind=? AND name=?`,
		kind, name).Scan(&r.Spec, &r.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return Resource{}, ErrNotFound
	}
	return r, err
}

func (s *SQLite) Delete(ctx context.Context, kind, name string, expectedRev int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cur, exists, err := s.currentRevision(ctx, tx, kind, name)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	if expectedRev != 0 && cur != expectedRev {
		return &ErrConflict{Current: Resource{Kind: kind, Name: name, Revision: cur}}
	}
	rev, err := writeChange(tx, kind, name, nil, true) // tombstone; rev is the new global revision
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM resources WHERE kind=? AND name=?`, kind, name); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.bc.broadcast(rev)
	return nil
}

func (s *SQLite) List(ctx context.Context, kind string) ([]Resource, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,spec,revision FROM resources WHERE kind=? ORDER BY name`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Resource
	for rows.Next() {
		r := Resource{Kind: kind}
		if err := rows.Scan(&r.Name, &r.Spec, &r.Revision); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
