package main

import (
	"os/user"
	"testing"
)

func TestSplitTarget(t *testing.T) {
	if l, n := splitTarget("alice@node-7"); l != "alice" || n != "node-7" {
		t.Fatalf("got %q %q", l, n)
	}
	cu, _ := user.Current()
	if l, n := splitTarget("node-7"); l != cu.Username || n != "node-7" {
		t.Fatalf("bare node: got login=%q node=%q", l, n)
	}
}
