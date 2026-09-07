package main

import (
	"testing"

	"github.com/zufardhiyaulhaq/ochyros/internal/hostid"
)

func TestValidateMode(t *testing.T) {
	if m, err := validateMode("require"); err != nil || m != hostid.ModeRequire {
		t.Fatalf("require: %v %v", m, err)
	}
	if m, err := validateMode("directory"); err != nil || m != hostid.ModeDirectory {
		t.Fatalf("directory: %v %v", m, err)
	}
	if _, err := validateMode("bogus"); err == nil {
		t.Fatal("bogus mode must error")
	}
	if _, err := validateMode(""); err == nil {
		t.Fatal("empty mode must error")
	}
}

func TestValidatePAM(t *testing.T) {
	if err := validatePAM(true, true); err != nil {
		t.Fatalf("pam+cgo must be ok: %v", err)
	}
	if err := validatePAM(false, false); err != nil {
		t.Fatalf("no-pam must be ok: %v", err)
	}
	if err := validatePAM(true, false); err == nil {
		t.Fatal("pam on a nocgo build must error")
	}
}

func TestSessionHelperVerbRegistered(t *testing.T) {
	root := newRootCmd()
	for _, c := range root.Commands() {
		if c.Name() == "__session-helper" {
			if !c.Hidden {
				t.Fatal("__session-helper must be Hidden")
			}
			return
		}
	}
	t.Fatal("__session-helper verb not registered on root")
}

func TestDirectoryNeedsCGO(t *testing.T) {
	if !directoryNeedsCGO(hostid.ModeDirectory, false) {
		t.Fatal("directory + no-cgo must warn")
	}
	if directoryNeedsCGO(hostid.ModeDirectory, true) {
		t.Fatal("directory + cgo must NOT warn")
	}
	if directoryNeedsCGO(hostid.ModeRequire, false) {
		t.Fatal("require + no-cgo must never warn")
	}
	if directoryNeedsCGO(hostid.ModeRequire, true) {
		t.Fatal("require + cgo must never warn")
	}
}
