// internal/gen/gen.go
package gen

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/zufardhiyaulhaq/ochyros/internal/backend"
)

const Kind = "identity"

type Record struct {
	Generation int64 `json:"generation"`
}

var (
	ErrReplay     = errors.New("gen: generation replay (older cert)")
	ErrAnomaly    = errors.New("gen: generation ahead of record")
	ErrNoIdentity = errors.New("gen: no generation record")
	ErrConcurrent = errors.New("gen: concurrent renewal")
)

// Reset sets the identity's generation to 0 (blind create-or-update). Called at join.
func Reset(ctx context.Context, b backend.Backend, spiffeID string) error {
	spec, err := json.Marshal(Record{Generation: 0})
	if err != nil {
		return err
	}
	_, err = b.Apply(ctx, backend.Resource{Kind: Kind, Name: spiffeID, Spec: spec}, 0)
	return err
}

// Bump validates presented against the stored generation and, on a match, atomically
// stores presented+1 (revision-CAS) and returns it.
func Bump(ctx context.Context, b backend.Backend, spiffeID string, presented int64) (int64, error) {
	r, err := b.Get(ctx, Kind, spiffeID)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return 0, ErrNoIdentity
		}
		return 0, err
	}
	var rec Record
	if err := json.Unmarshal(r.Spec, &rec); err != nil {
		return 0, err
	}
	switch {
	case presented < rec.Generation:
		return 0, ErrReplay
	case presented > rec.Generation:
		return 0, ErrAnomaly
	}
	next := rec.Generation + 1
	spec, err := json.Marshal(Record{Generation: next})
	if err != nil {
		return 0, err
	}
	if _, err := b.Apply(ctx, backend.Resource{Kind: Kind, Name: spiffeID, Spec: spec}, r.Revision); err != nil {
		var conflict *backend.ErrConflict
		if errors.As(err, &conflict) {
			return 0, ErrConcurrent
		}
		return 0, err
	}
	return next, nil
}
