//go:build !cgo

package hostid

// CGOEnabled reports whether this binary was built with cgo (directory/NSS resolution).
const CGOEnabled = false
