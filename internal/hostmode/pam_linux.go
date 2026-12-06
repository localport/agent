//go:build linux

package hostmode

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/localport/agent/internal/errcode"
)

// pamServices are the host services tried in order when the operator names
// none: a dedicated service the operator installed on the host, the host's
// remote login policy, its console login policy. Linux-PAM would fall back
// to `other` for a missing service, which many hosts deny on (Yocto) and
// others allow on (Debian), so a missing service is refused instead.
var pamServices = []string{"localport", "sshd", "login"}

// PAMDirs are the directories Linux-PAM reads service files from, in its
// order (libpam/pam_private.h); /etc/pam.conf only when neither exists.
var PAMDirs = []string{"/etc/pam.d", "/usr/lib/pam.d"}

const pamConf = "/etc/pam.conf"

// HostHasPAM reports whether the host at root has a PAM configuration, as
// Linux-PAM decides it: a service directory or /etc/pam.conf. Only a path
// that does not exist counts as absent; any other failure to look (EACCES,
// a symlink loop) is errcode.PAMConfigUnreadable, so no caller runs a
// session without a policy it could not see.
func HostHasPAM(root string) (bool, error) {
	if ok, err := HasPAMDir(root); ok || err != nil {
		return ok, err
	}
	fi, err := statOnHost(root, pamConf)
	if err != nil {
		return false, err
	}
	return fi != nil && fi.Mode().IsRegular(), nil
}

// HasPAMDir is HostHasPAM without the /etc/pam.conf fallback.
func HasPAMDir(root string) (bool, error) {
	for _, d := range PAMDirs {
		fi, err := statOnHost(root, d)
		if err != nil {
			return false, err
		}
		if fi != nil && fi.IsDir() {
			return true, nil
		}
	}
	return false, nil
}

// statOnHost stats name inside root (Resolve): nil without an error when name
// does not exist, errcode.PAMConfigUnreadable for any other failure.
func statOnHost(root, name string) (fs.FileInfo, error) {
	p, err := Resolve(root, name)
	if err == nil {
		var fi fs.FileInfo
		if fi, err = os.Stat(p); err == nil {
			return fi, nil
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return nil, errcode.New(errcode.PAMConfigUnreadable).With(err, "look up "+name)
}

// PAMService returns the PAM service host sessions open on this host: the
// one PAMServiceEnvVar names, else the first of pamServices the host
// defines. It returns "" on a host without PAM. A host with PAM and no such
// service, or an invalid name, is errcode.HostModePAMService.
func PAMService() (string, error) {
	return pamService(HostRoot, os.Getenv(PAMServiceEnvVar))
}

func pamService(root, override string) (string, error) {
	if ok, err := HostHasPAM(root); !ok || err != nil {
		return "", err
	}
	candidates := pamServices
	if override != "" {
		if !ValidPAMService(override) {
			return "", errcode.New(errcode.HostModePAMService).With(nil, fmt.Sprintf("%s %q is not a PAM service name", PAMServiceEnvVar, override))
		}
		candidates = []string{override}
	}
	for _, s := range candidates {
		ok, err := DefinesPAMService(root, s)
		if err != nil {
			return "", err
		}
		if ok {
			return s, nil
		}
	}
	return "", errcode.New(errcode.HostModePAMService).With(nil, "the host defines none of the PAM services "+strings.Join(candidates, ", "))
}

// DefinesPAMService reports whether Linux-PAM on the host at root finds a
// configuration for service: its file in a service directory, or, when no
// service directory exists, its lines in /etc/pam.conf. A path it cannot
// read is errcode.PAMConfigUnreadable, as in HostHasPAM.
func DefinesPAMService(root, service string) (bool, error) {
	dirMode := false
	for _, d := range PAMDirs {
		fi, err := statOnHost(root, d)
		if err != nil {
			return false, err
		}
		if fi == nil || !fi.IsDir() {
			continue
		}
		dirMode = true
		fi, err = statOnHost(root, path.Join(d, service))
		if err != nil {
			return false, err
		}
		if fi != nil && fi.Mode().IsRegular() {
			return true, nil
		}
	}
	if dirMode {
		return false, nil
	}
	p, err := Resolve(root, pamConf)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, errcode.New(errcode.PAMConfigUnreadable).With(err, "look up "+pamConf)
	}
	f, err := os.Open(p)
	if err != nil {
		return false, errcode.New(errcode.PAMConfigUnreadable).With(err, "read "+pamConf)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); len(fields) > 0 && fields[0] == service {
			return true, nil
		}
	}
	if err := sc.Err(); err != nil {
		return false, errcode.New(errcode.PAMConfigUnreadable).With(err, "read "+pamConf)
	}
	return false, nil
}

// maxLinkHops caps the symlinks one Resolve follows (the kernel's ELOOP limit).
const maxLinkHops = 40

// Resolve returns the path of name inside root, following symlinks as the
// host would: an absolute target restarts from root, never from this
// process's root, and ".." never leaves root. It fails when a component does
// not exist. root is HostRoot in the container.
func Resolve(root, name string) (string, error) {
	rest := strings.Split(strings.Trim(path.Clean("/"+name), "/"), "/")
	cur := "/"
	for hops := 0; len(rest) > 0; {
		part := rest[0]
		rest = rest[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, part)
		fi, err := os.Lstat(filepath.Join(root, next))
		if err != nil {
			return "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if hops++; hops > maxLinkHops {
			return "", fmt.Errorf("%s: too many levels of symbolic links", name)
		}
		target, err := os.Readlink(filepath.Join(root, next))
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(target, "/") {
			cur = "/"
		}
		rest = append(strings.Split(strings.Trim(target, "/"), "/"), rest...)
	}
	return filepath.Join(root, cur), nil
}
