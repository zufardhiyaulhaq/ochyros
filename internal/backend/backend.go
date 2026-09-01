// internal/backend/backend.go
package backend

import (
	"context"
	"errors"
	"fmt"
)

var ErrNotFound = errors.New("backend: not found")

type Resource struct {
	Kind, Name string
	Spec       []byte
	Revision   int64
}

type Change struct {
	Revision   int64
	Kind, Name string
	Value      []byte
	Deleted    bool
}

type ErrConflict struct{ Current Resource }

func (e *ErrConflict) Error() string {
	return fmt.Sprintf("backend: revision conflict (current=%d)", e.Current.Revision)
}

type Backend interface {
	Apply(ctx context.Context, r Resource, expectedRev int64) (Resource, error)
	Get(ctx context.Context, kind, name string) (Resource, error)
	Delete(ctx context.Context, kind, name string, expectedRev int64) error
	List(ctx context.Context, kind string) ([]Resource, error)
	Watch(ctx context.Context, kinds []string, since int64) ([]Resource, <-chan Change, error)
	Close() error
}
