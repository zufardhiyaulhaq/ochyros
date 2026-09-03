package hostid

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// detectSource returns "files" if login has an entry in /etc/passwd, else "sss" (a directory
// source: SSSD/FreeIPA/AD/LDAP resolved via NSS), or "unknown" if /etc/passwd can't be read.
//
// Assumes the conventional NSS order (passwd: files sss ...): presence in /etc/passwd reads as
// "files". Under a files-last order a login in both /etc/passwd and the directory resolves from
// the directory yet is reported "files" here; source is an audit annotation only (never an authz
// boundary), so the mismatch is cosmetic. Revisit if a later slice consumes source for decisions.
func detectSource(login string) string {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return "unknown"
	}
	defer f.Close()
	src, _ := detectSourceReader(f, login)
	return src
}

// detectSourceReader scans passwd-format lines for a `login:` entry. Returns ("files", true)
// when found, else ("sss", false).
func detectSourceReader(r io.Reader, login string) (string, bool) {
	prefix := login + ":"
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), prefix) {
			return "files", true
		}
	}
	return "sss", false
}
