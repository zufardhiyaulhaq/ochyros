// internal/backend/watch.go
package backend

import (
	"context"
	"database/sql"
	"sync"
)

// compile-time check that *SQLite satisfies Backend (Watch, added here, was the last missing method).
var _ Backend = (*SQLite)(nil)

// broadcaster wakes all subscribers whenever a new revision commits. In-process
// only (single control-plane process in M2a); Postgres LISTEN/NOTIFY replaces
// this later behind the same Backend interface.
type broadcaster struct {
	mu   sync.Mutex
	subs map[chan int64]struct{}
}

func newBroadcaster() *broadcaster { return &broadcaster{subs: map[chan int64]struct{}{}} }

func (b *broadcaster) broadcast(rev int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for ch := range b.subs {
		select {
		case ch <- rev:
		default: // subscriber already has a pending wake; coalesce
		}
	}
}

func (b *broadcaster) subscribe() (<-chan int64, func()) {
	ch := make(chan int64, 1)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		delete(b.subs, ch)
		b.mu.Unlock()
	}
}

func inKinds(kinds []string, kind string) bool {
	if len(kinds) == 0 {
		return true
	}
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// changesAfter reads ordered changes with revision > cursor, filtered by kinds.
func (s *SQLite) changesAfter(ctx context.Context, kinds []string, cursor int64) ([]Change, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT revision,kind,name,value,deleted FROM changes WHERE revision>? ORDER BY revision`, cursor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		var c Change
		var val []byte
		var deleted int64
		if err := rows.Scan(&c.Revision, &c.Kind, &c.Name, &val, &deleted); err != nil {
			return nil, err
		}
		if !inKinds(kinds, c.Kind) {
			continue
		}
		c.Value, c.Deleted = val, deleted != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLite) Watch(ctx context.Context, kinds []string, since int64) ([]Resource, <-chan Change, error) {
	wake, unsub := s.bc.subscribe()

	var snap []Resource
	cursor := since
	if since == 0 {
		// snapshot + max revision from ONE consistent read → no gap between them
		tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			unsub()
			return nil, nil, err
		}
		for _, kind := range kindsOrAll(s, ctx, tx, kinds) {
			rs, err := listTx(ctx, tx, kind)
			if err != nil {
				tx.Rollback()
				unsub()
				return nil, nil, err
			}
			snap = append(snap, rs...)
		}
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(revision),0) FROM changes`).Scan(&cursor); err != nil {
			tx.Rollback()
			unsub()
			return nil, nil, err
		}
		tx.Rollback()
	}

	out := make(chan Change)
	go func() {
		defer close(out)
		defer unsub()
		emit := func() bool {
			cs, err := s.changesAfter(ctx, kinds, cursor)
			if err != nil {
				return false
			}
			for _, c := range cs {
				select {
				case out <- c:
					cursor = c.Revision
				case <-ctx.Done():
					return false
				}
			}
			return true
		}
		if !emit() { // drain any backlog immediately (matters for resume)
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				if !emit() {
					return
				}
			}
		}
	}()
	s.bc.broadcast(cursor) // self-wake so a resume with pending backlog drains without waiting for a new Apply
	return snap, out, nil
}

// kindsOrAll returns the given kinds, or every distinct kind if none were specified.
func kindsOrAll(s *SQLite, ctx context.Context, tx *sql.Tx, kinds []string) []string {
	if len(kinds) > 0 {
		return kinds
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT kind FROM resources`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var k string
		if rows.Scan(&k) == nil {
			out = append(out, k)
		}
	}
	return out
}

func listTx(ctx context.Context, tx *sql.Tx, kind string) ([]Resource, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name,spec,revision FROM resources WHERE kind=? ORDER BY name`, kind)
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
