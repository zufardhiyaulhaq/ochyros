// internal/pam/status.go
package pam

import (
	"bufio"
	"encoding/json"
	"io"
)

const (
	phaseOpened = "opened"
	phaseDenied = "denied"
	phaseExited = "exited"
)

// statusMsg is one helper→parent status line (newline-delimited JSON on fd 5).
type statusMsg struct {
	Phase  string `json:"phase"`
	Stage  string `json:"stage,omitempty"`
	Reason string `json:"reason,omitempty"`
	Code   int    `json:"pam_code,omitempty"`
	Status int    `json:"status,omitempty"`
}

func writeStatus(w io.Writer, m statusMsg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func readStatus(r *bufio.Reader) (statusMsg, error) {
	line, err := r.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return statusMsg{}, err
	}
	var m statusMsg
	if e := json.Unmarshal(line[:len(line)-btrim(line)], &m); e != nil {
		return statusMsg{}, e
	}
	return m, nil
}

// btrim reports how many trailing bytes (\n) to drop.
func btrim(b []byte) int {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		return 1
	}
	return 0
}
