//go:build cgo

package pam

/*
#cgo LDFLAGS: -lpam
#include <stdlib.h>
#include <security/pam_appl.h>

// och_conv: a non-interactive PAM conversation. Ochyros is passwordless, so any password
// prompt fails (PAM_CONV_ERR); info/error messages need no reply. No module may block on input.
static int och_conv(int num_msg, const struct pam_message **msg,
                    struct pam_response **resp, void *appdata_ptr) {
    (void)appdata_ptr;
    if (num_msg <= 0) { *resp = NULL; return PAM_CONV_ERR; }
    struct pam_response *r = calloc((size_t)num_msg, sizeof(struct pam_response));
    if (!r) return PAM_BUF_ERR;
    for (int i = 0; i < num_msg; i++) {
        switch (msg[i]->msg_style) {
        case PAM_PROMPT_ECHO_OFF:
        case PAM_PROMPT_ECHO_ON:
            free(r);
            *resp = NULL;
            return PAM_CONV_ERR;
        default: // PAM_TEXT_INFO / PAM_ERROR_MSG
            break;
        }
    }
    *resp = r;
    return PAM_SUCCESS;
}

static struct pam_conv och_conv_struct = { och_conv, NULL };

static int och_pam_start(const char *service, const char *user, pam_handle_t **pamh) {
    return pam_start(service, user, &och_conv_struct, pamh);
}
*/
import "C"

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

var errBadFds = errors.New("pam helper: missing fds 3/4/5")

// HelperMain runs the isolated PAM session child. fds: 3=slave PTY, 4=params, 5=status.
// Policy denials are reported over the status pipe (deny-wins); it returns an error only for
// internal failures.
func HelperMain() error {
	slave := os.NewFile(3, "pty-slave")
	paramsF := os.NewFile(4, "params")
	statusF := os.NewFile(5, "status")
	if slave == nil || paramsF == nil || statusF == nil {
		return errBadFds
	}
	p, err := readParams(paramsF)
	paramsF.Close()
	if err != nil {
		return err
	}

	cService := C.CString(p.Service)
	cUser := C.CString(p.Login)
	defer C.free(unsafe.Pointer(cService))
	defer C.free(unsafe.Pointer(cUser))

	var pamh *C.pam_handle_t
	if rc := C.och_pam_start(cService, cUser, &pamh); rc != C.PAM_SUCCESS {
		// pam_start failed (e.g. no /etc/pam.d/<service>) — deny-wins; pamh not valid, no pam_end.
		return writeStatus(statusF, statusMsg{Phase: phaseDenied, Stage: "pam_start", Reason: "pam_start failed", Code: int(rc)})
	}

	setItem := func(item C.int, val string) {
		if val == "" {
			return
		}
		cv := C.CString(val)
		C.pam_set_item(pamh, item, unsafe.Pointer(cv))
		C.free(unsafe.Pointer(cv))
	}
	setItem(C.PAM_TTY, p.Tty)
	setItem(C.PAM_RHOST, p.Rhost)

	deny := func(stage string, rc C.int) error {
		reason := C.GoString(C.pam_strerror(pamh, rc))
		C.pam_end(pamh, rc)
		return writeStatus(statusF, statusMsg{Phase: phaseDenied, Stage: stage, Reason: reason, Code: int(rc)})
	}

	if rc := C.pam_acct_mgmt(pamh, 0); rc != C.PAM_SUCCESS {
		return deny("acct_mgmt", rc)
	}
	if rc := C.pam_setcred(pamh, C.PAM_ESTABLISH_CRED); rc != C.PAM_SUCCESS {
		return deny("setcred", rc)
	}
	if rc := C.pam_open_session(pamh, 0); rc != C.PAM_SUCCESS {
		C.pam_setcred(pamh, C.PAM_DELETE_CRED)
		return deny("open_session", rc)
	}

	pamEnv := pamEnvList(pamh) // pam_env / pam_systemd XDG_* etc.

	if err := writeStatus(statusF, statusMsg{Phase: phaseOpened}); err != nil {
		C.pam_close_session(pamh, 0)
		C.pam_setcred(pamh, C.PAM_DELETE_CRED)
		C.pam_end(pamh, C.PAM_SUCCESS)
		return err
	}

	status := runShell(p, slave, pamEnv)

	C.pam_close_session(pamh, 0)
	C.pam_setcred(pamh, C.PAM_DELETE_CRED)
	C.pam_end(pamh, C.PAM_SUCCESS)
	return writeStatus(statusF, statusMsg{Phase: phaseExited, Status: status})
}

// pamEnvList copies pam_getenvlist (a NULL-terminated char**) into a Go slice. The array and
// entries are PAM-heap-allocated; this short-lived process lets exit reclaim them.
func pamEnvList(pamh *C.pam_handle_t) []string {
	list := C.pam_getenvlist(pamh)
	if list == nil {
		return nil
	}
	var out []string
	ptrSize := unsafe.Sizeof(uintptr(0))
	for i := 0; ; i++ {
		p := *(**C.char)(unsafe.Pointer(uintptr(unsafe.Pointer(list)) + uintptr(i)*ptrSize))
		if p == nil {
			break
		}
		out = append(out, C.GoString(p))
	}
	return out
}

// runShell execs the user shell on the slave PTY under the established PAM session, dropping to
// the target uid/gid/groups when root. Returns the shell exit code.
func runShell(p sessionParams, slave *os.File, pamEnv []string) int {
	var cmd *exec.Cmd
	if len(p.Command) == 0 {
		cmd = exec.Command(p.Shell, "-l")
	} else {
		cmd = exec.Command("/bin/sh", "-c", strings.Join(p.Command, " "))
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.Dir = p.Home
	cmd.Env = append(append([]string{}, p.Env...), pamEnv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true} // ctty from fd 0 (the slave)
	if os.Geteuid() == 0 && p.Uid != 0 {
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: p.Uid, Gid: p.Gid, Groups: p.Groups}
	}
	if err := cmd.Start(); err != nil {
		return 127
	}
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}
