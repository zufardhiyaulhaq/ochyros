// internal/pam/params.go
package pam

import (
	"encoding/json"
	"io"
)

// sessionParams is the parent→helper spec (single JSON object on fd 4).
type sessionParams struct {
	Login   string   `json:"login"`
	Uid     uint32   `json:"uid"`
	Gid     uint32   `json:"gid"`
	Groups  []uint32 `json:"groups"`
	Home    string   `json:"home"`
	Shell   string   `json:"shell"`
	Command []string `json:"command"`
	Term    string   `json:"term"`
	Cols    uint16   `json:"cols"`
	Rows    uint16   `json:"rows"`
	Env     []string `json:"env"`
	Service string   `json:"service"`
	Tty     string   `json:"tty"`
	Rhost   string   `json:"rhost"`
}

func writeParams(w io.Writer, p sessionParams) error { return json.NewEncoder(w).Encode(p) }

func readParams(r io.Reader) (sessionParams, error) {
	var p sessionParams
	err := json.NewDecoder(r).Decode(&p)
	return p, err
}
