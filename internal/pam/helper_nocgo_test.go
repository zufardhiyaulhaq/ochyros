//go:build !cgo

package pam

import (
	"strings"
	"testing"
)

func TestHelperMainRequiresCGO(t *testing.T) {
	err := HelperMain()
	if err == nil || !strings.Contains(err.Error(), "cgo") {
		t.Fatalf("nocgo HelperMain must error about cgo, got %v", err)
	}
}
