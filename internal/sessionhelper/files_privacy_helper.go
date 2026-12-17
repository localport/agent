//go:build linux || darwin

package sessionhelper

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/localport/agent/internal/launcher"
)

// filesPrivacy reports whether a files session runs with the privacy guard:
// a launcher reading of Full Disk Access (macOS only) that is not granted.
func filesPrivacy(fullDiskAccess string) bool {
	return fullDiskAccess != "" && fullDiskAccess != launcher.FullDiskAccessGranted
}

// errProtectedRoot refuses a files session without Full Disk Access whose
// root is inside or equal to a folder macOS gates.
var errProtectedRoot = errors.New("files root is in a folder macOS protects")

// filesSession returns the file server's command line, the environment
// entries filesServerArgs names and the client's view. With the privacy guard
// a root (else home) inside or equal to a protected folder is refused with
// errProtectedRoot before any lookup, and a protected home stays out of the view.
func filesSession(access FilesAccess, root, home, fullDiskAccess string) (args, env []string, view launcher.Started, err error) {
	privacy := filesPrivacy(fullDiskAccess)
	viewHome := home
	if privacy {
		guard, err := systemPrivacyGuard(home)
		if errors.Is(err, fs.ErrPermission) {
			viewHome = ""
		} else if err != nil {
			return nil, nil, launcher.Started{}, err
		}
		checked := root
		if checked == "" {
			checked = home
		}
		if _, err := guard.checkRoot(checked); errors.Is(err, fs.ErrPermission) {
			return nil, nil, launcher.Started{}, fmt.Errorf("%w: %w", errProtectedRoot, err)
		} else if err != nil {
			return nil, nil, launcher.Started{}, err
		}
	}
	if args, env, err = filesServerArgs(access, root, home, fullDiskAccess); err != nil {
		return nil, nil, launcher.Started{}, err
	}
	return args, env, filesView(root, viewHome, privacy), nil
}

// filesServerArgs is the FilesServerMode command line and the environment
// entries (FilesRootEnvVar, FilesHomeEnvVar) the caller sets over the
// login's (withEnv). Without Full Disk Access the session is confined to
// root, else home, with the guard on; otherwise filesHome checks home.
func filesServerArgs(access FilesAccess, root, home, fullDiskAccess string) (args, env []string, err error) {
	privacy := filesPrivacy(fullDiskAccess)
	if privacy {
		if root == "" {
			root = home
		}
	} else if home, err = filesHome(root, home); err != nil {
		return nil, nil, err
	}
	return []string{"localport-session", FilesServerMode, access.Arg(), privacyArg(privacy)},
		[]string{FilesRootEnvVar + "=" + root, FilesHomeEnvVar + "=" + home}, nil
}

// privacyArg is the FilesServerMode privacy argument ParsePrivacyArg reads.
func privacyArg(on bool) string {
	if on {
		return filesPrivacyOn
	}
	return filesPrivacyOff
}
