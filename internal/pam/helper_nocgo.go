//go:build !cgo

package pam

import "errors"

// HelperMain errors on a non-cgo build: PAM requires cgo/libpam.
func HelperMain() error {
	return errors.New("pam: this binary was built without cgo; rebuild with CGO_ENABLED=1 to use --pam")
}
