//go:build cgo && ((pam && linux) || darwin)

package sessionhelper

/*
#cgo darwin LDFLAGS: -lpam
#cgo linux LDFLAGS: -ldl
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <security/pam_appl.h>
#include <grp.h>
#include <unistd.h>
#ifdef __linux__
#include <dlfcn.h>
#endif

#include <sys/resource.h>

// lp_pam holds every libpam function the binding calls. On Linux
// lp_pam_load fills it from libpam loaded at run time, so one build serves
// hosts with and without libpam; macOS links libpam.
static struct {
	int (*start)(const char *, const char *, const struct pam_conv *, pam_handle_t **);
	int (*set_item)(pam_handle_t *, int, const void *);
	int (*acct_mgmt)(pam_handle_t *, int);
	int (*setcred)(pam_handle_t *, int);
	int (*open_session)(pam_handle_t *, int);
	int (*close_session)(pam_handle_t *, int);
	int (*end)(pam_handle_t *, int);
	char **(*getenvlist)(pam_handle_t *);
	const char *(*strerror)(pam_handle_t *, int);
} lp_pam;

// lp_pam_load fills lp_pam from soname, or writes the reason to err and
// leaves lp_pam as it was. Every function must resolve: a partial table
// would fail a session halfway through its PAM steps.
static int lp_pam_load(const char *soname, char *err, size_t n) {
#ifdef __APPLE__
	(void)soname; (void)err; (void)n;
	lp_pam.start = pam_start;
	lp_pam.set_item = pam_set_item;
	lp_pam.acct_mgmt = pam_acct_mgmt;
	lp_pam.setcred = pam_setcred;
	lp_pam.open_session = pam_open_session;
	lp_pam.close_session = pam_close_session;
	lp_pam.end = pam_end;
	lp_pam.getenvlist = pam_getenvlist;
	lp_pam.strerror = (const char *(*)(pam_handle_t *, int))pam_strerror;
	return 0;
#else
	void *h = dlopen(soname, RTLD_NOW | RTLD_LOCAL);
	if (h == NULL) {
		const char *e = dlerror();
		snprintf(err, n, "%s", e != NULL ? e : "dlopen failed");
		return -1;
	}
	__typeof__(lp_pam) t;
	struct { const char *name; void **slot; } syms[] = {
		{"pam_start", (void **)&t.start},
		{"pam_set_item", (void **)&t.set_item},
		{"pam_acct_mgmt", (void **)&t.acct_mgmt},
		{"pam_setcred", (void **)&t.setcred},
		{"pam_open_session", (void **)&t.open_session},
		{"pam_close_session", (void **)&t.close_session},
		{"pam_end", (void **)&t.end},
		{"pam_getenvlist", (void **)&t.getenvlist},
		{"pam_strerror", (void **)&t.strerror},
	};
	for (size_t i = 0; i < sizeof(syms) / sizeof(syms[0]); i++) {
		// dlsym searches only h and its dependencies (RTLD_LOCAL).
		void *f = dlsym(h, syms[i].name);
		if (f == NULL) {
			snprintf(err, n, "%s has no %s", soname, syms[i].name);
			dlclose(h);
			return -1;
		}
		*syms[i].slot = f;
	}
	// The handle stays open for the process's life: the table points into it.
	lp_pam = t;
	return 0;
#endif
}

static int lp_acct_mgmt(pam_handle_t *h) { return lp_pam.acct_mgmt(h, 0); }
static int lp_setcred(pam_handle_t *h, int flags) { return lp_pam.setcred(h, flags); }
static int lp_open_session(pam_handle_t *h) { return lp_pam.open_session(h, 0); }
static int lp_close_session(pam_handle_t *h) { return lp_pam.close_session(h, 0); }
static int lp_end(pam_handle_t *h, int status) { return lp_pam.end(h, status); }
static char **lp_getenvlist(pam_handle_t *h) { return lp_pam.getenvlist(h); }
static const char *lp_strerror(pam_handle_t *h, int rc) { return lp_pam.strerror(h, rc); }

// lpPamMessage is pam_messages.go's collector of one module message.
extern void lpPamMessage(uintptr_t collector, char *msg);

// lp_start_nofile is RLIMIT_NOFILE as the process started: a constructor
// runs before the Go runtime, whose syscall package raises the soft limit.
static struct rlimit lp_start_nofile;
static int lp_start_nofile_ok;

__attribute__((constructor)) static void lp_record_nofile(void) {
	lp_start_nofile_ok = getrlimit(RLIMIT_NOFILE, &lp_start_nofile) == 0;
}

static int lp_get_start_nofile(unsigned long long *cur, unsigned long long *max) {
	if (!lp_start_nofile_ok) return -1;
	*cur = (unsigned long long)lp_start_nofile.rlim_cur;
	*max = (unsigned long long)lp_start_nofile.rlim_max;
	return 0;
}

// initgroups takes an int on macOS and a gid_t on Linux.
static int lp_initgroups(const char *user, unsigned int gid) { return initgroups(user, gid); }

// lp_conv answers no prompt: the session's identity was authenticated
// upstream, so a module that asks for input fails the step (PAM_CONV_ERR).
// Informational and error messages get empty replies; their text goes to
// the collector the appdata names.
static int lp_conv(int n, const struct pam_message **msg, struct pam_response **resp, void *data) {
	if (n <= 0 || n > PAM_MAX_NUM_MSG) return PAM_CONV_ERR;
	for (int i = 0; i < n; i++) {
		int style = msg[i]->msg_style;
		if (style != PAM_TEXT_INFO && style != PAM_ERROR_MSG) return PAM_CONV_ERR;
	}
	struct pam_response *r = calloc((size_t)n, sizeof(*r));
	if (r == NULL) return PAM_BUF_ERR;
	for (int i = 0; i < n; i++) {
		if (data != NULL && msg[i]->msg != NULL) lpPamMessage((uintptr_t)data, (char *)msg[i]->msg);
	}
	*resp = r;
	return PAM_SUCCESS;
}

// lp_start passes collector as the conversation's appdata. pam_start keeps
// its own copy of the pam_conv struct (Linux-PAM and OpenPAM).
static int lp_start(const char *service, const char *user, uintptr_t collector, pam_handle_t **h) {
	struct pam_conv conv = { lp_conv, (void *)collector };
	return lp_pam.start(service, user, &conv, h);
}

static int lp_set_item(pam_handle_t *h, int item, const char *v) {
	return lp_pam.set_item(h, item, v);
}

static char *lp_env_at(char **env, int i) { return env[i]; }
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime/cgo"
	"sync"
	"syscall"
	"unsafe"
)

// pamSoname is the library loaded on Linux. Loading by soname resolves it as a
// linked -lpam would, through the root-owned loader configuration.
const pamSoname = "libpam.so.0"

// pamLoad loads libpam once; nil means PAM is available. Tests replace it.
var pamLoad = sync.OnceValue(func() error { return loadPAMFrom(pamSoname) })

// loadPAMFrom fills the binding's function table from soname.
func loadPAMFrom(soname string) error {
	cs := C.CString(soname)
	defer C.free(unsafe.Pointer(cs))
	var buf [512]C.char
	if C.lp_pam_load(cs, &buf[0], C.size_t(len(buf))) != 0 {
		return fmt.Errorf("load %s: %s", soname, C.GoString(&buf[0]))
	}
	return nil
}

// pamAvailable reports whether this process opens PAM sessions: libpam
// loaded and every function the binding calls resolved.
func pamAvailable() bool { return pamLoad() == nil }

// PAMLoadError is why this process opens no PAM sessions, nil when it does.
func PAMLoadError() error { return pamLoad() }

// pamSession is one PAM transaction. Its methods run on the helper's locked
// OS thread: pam_loginuid writes /proc/self/loginuid and pam_selinux sets
// the exec context of the calling thread.
type pamSession struct {
	h      *C.pam_handle_t
	cred   bool
	opened bool
	last   C.int
	// collector is msgs as the conversation's appdata, deleted by end.
	collector cgo.Handle
}

// openPAM runs service's account stack, establishes credentials and opens the
// session for login on tty (a device path such as /dev/pts/3) from rhost (the
// client's IP; empty when unknown). It sets the login's supplementary groups
// before pam_setcred, so groups a module adds reach the child, which keeps
// them (NoSetGroups). Module messages go to msgs.
func openPAM(service, login, tty, rhost string, gid uint32, msgs *pamMessages) (*pamSession, error) {
	cService, cUser := C.CString(service), C.CString(login)
	defer C.free(unsafe.Pointer(cService))
	defer C.free(unsafe.Pointer(cUser))
	p := &pamSession{collector: cgo.NewHandle(msgs)}
	if rc := C.lp_start(cService, cUser, C.uintptr_t(p.collector), &p.h); rc != C.PAM_SUCCESS {
		p.collector.Delete()
		return nil, fmt.Errorf("pam_start: %d", int(rc))
	}
	if err := p.setItem(C.PAM_TTY, tty); err != nil {
		p.end()
		return nil, err
	}
	if err := p.setItem(C.PAM_RUSER, login); err != nil {
		p.end()
		return nil, err
	}
	if rhost != "" {
		if err := p.setItem(C.PAM_RHOST, rhost); err != nil {
			p.end()
			return nil, err
		}
	}
	switch rc := C.lp_acct_mgmt(p.h); rc {
	case C.PAM_SUCCESS:
	case C.PAM_NEW_AUTHTOK_REQD, C.PAM_ACCT_EXPIRED, C.PAM_AUTH_ERR, C.PAM_PERM_DENIED, C.PAM_USER_UNKNOWN:
		p.last = rc
		p.end()
		return nil, fmt.Errorf("%w: %s", errPAMAccount, p.strerror(rc))
	default:
		p.last = rc
		p.end()
		return nil, fmt.Errorf("pam_acct_mgmt: %s", p.strerror(rc))
	}
	if rc, errno := C.lp_initgroups(cUser, C.uint(gid)); rc != 0 {
		p.end()
		return nil, fmt.Errorf("initgroups: %w", errno)
	}
	if rc := C.lp_setcred(p.h, C.PAM_ESTABLISH_CRED); rc != C.PAM_SUCCESS {
		p.last = rc
		p.end()
		return nil, fmt.Errorf("pam_setcred: %s", p.strerror(rc))
	}
	p.cred = true
	if rc := C.lp_open_session(p.h); rc != C.PAM_SUCCESS {
		p.last = rc
		p.end()
		return nil, fmt.Errorf("pam_open_session: %s", p.strerror(rc))
	}
	p.opened = true
	return p, nil
}

func (p *pamSession) setItem(item C.int, v string) error {
	cv := C.CString(v)
	defer C.free(unsafe.Pointer(cv))
	if rc := C.lp_set_item(p.h, item, cv); rc != C.PAM_SUCCESS {
		return fmt.Errorf("pam_set_item %d: %s", int(item), p.strerror(rc))
	}
	return nil
}

// env returns the environment the PAM modules set (pam_env, pam_systemd's
// XDG_* and others), as KEY=VALUE.
func (p *pamSession) env() []string {
	list := C.lp_getenvlist(p.h)
	if list == nil {
		return nil
	}
	var out []string
	for i := C.int(0); ; i++ {
		e := C.lp_env_at(list, i)
		if e == nil {
			break
		}
		out = append(out, C.GoString(e))
		C.free(unsafe.Pointer(e))
	}
	C.free(unsafe.Pointer(list))
	return out
}

// close closes the session, deletes the credentials and ends the
// transaction; safe after a partial open.
func (p *pamSession) close() {
	if p == nil || p.h == nil {
		return
	}
	if p.opened {
		p.last = C.lp_close_session(p.h)
		p.opened = false
	}
	p.end()
}

func (p *pamSession) end() {
	if p.h == nil {
		return
	}
	if p.cred {
		_ = C.lp_setcred(p.h, C.PAM_DELETE_CRED)
		p.cred = false
	}
	C.lp_end(p.h, p.last)
	p.h = nil
	p.collector.Delete()
}

func (p *pamSession) strerror(rc C.int) string {
	return C.GoString(C.lp_strerror(p.h, rc))
}

// restoreStartFileLimit sets RLIMIT_NOFILE back to its value at helper start,
// before the Go runtime raised the soft limit; syscall.Setrlimit also stops
// os/exec restoring the runtime's copy in children. Called before openPAM, so
// each child gets the limit pam_limits sets, or the start limit.
func restoreStartFileLimit() error {
	var cur, max C.ulonglong
	if C.lp_get_start_nofile(&cur, &max) != 0 {
		return errors.New("the open file limit at start was not recorded")
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: uint64(cur), Max: uint64(max)}); err != nil {
		return fmt.Errorf("restore the open file limit: %w", err)
	}
	return nil
}
