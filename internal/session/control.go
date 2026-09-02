package session

import "encoding/json"

type Control struct {
	Type   string     `json:"type"` // "start" | "resize" | "signal" | "exit"
	Start  *StartMsg  `json:"start,omitempty"`
	Resize *ResizeMsg `json:"resize,omitempty"`
	Signal *SignalMsg `json:"signal,omitempty"`
	Exit   *ExitMsg   `json:"exit,omitempty"`
}

type StartMsg struct {
	Login   string            `json:"login"`
	Command []string          `json:"command,omitempty"`
	PTY     bool              `json:"pty"`
	Term    string            `json:"term"`
	Cols    uint16            `json:"cols"`
	Rows    uint16            `json:"rows"`
	Env     map[string]string `json:"env,omitempty"`
}
type ResizeMsg struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}
type SignalMsg struct {
	Name string `json:"name"`
}
type ExitMsg struct {
	Status int    `json:"status"`
	Signal string `json:"signal,omitempty"`
}

func writeControl(fw *frameWriter, c Control) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return fw.write(TagControl, b)
}

func parseControl(payload []byte) (Control, error) {
	var c Control
	err := json.Unmarshal(payload, &c)
	return c, err
}
