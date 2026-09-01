package main

import "testing"

func TestRootHasSubcommands(t *testing.T) {
	root := newRootCmd()
	got := map[string]bool{}
	for _, c := range root.Commands() {
		got[c.Name()] = true
	}
	for _, want := range []string{"proxy", "agent"} {
		if !got[want] {
			t.Fatalf("root command missing subcommand %q", want)
		}
	}
}
