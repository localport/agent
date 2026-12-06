//go:build linux || darwin

package sessionhelper

import "os"

// FilesRootEnvVar and FilesHomeEnvVar carry a Unix file server's root and
// home from the helper (filesServerArgs). The environment, unlike the
// command line, is readable only by the server's own user and
// administrators; both are set, empty when unused.
const (
	FilesRootEnvVar = "LOCALPORT_FILES_ROOT"
	FilesHomeEnvVar = "LOCALPORT_FILES_HOME"
)

// FilesServerMain runs FilesServerMode with args, the words after the mode:
// <access> <privacy>, with the root and home in FilesRootEnvVar and
// FilesHomeEnvVar. The session is standard input and output and the event
// pipe is descriptor 3. It returns the exit status: 2 for bad arguments or
// a variable not set, 1 when serving failed.
func FilesServerMain(args []string, log func(string, ...any)) int {
	if len(args) != 2 {
		return 2
	}
	access, ok := ParseFilesAccess(args[0])
	if !ok {
		return 2
	}
	privacy, ok := ParsePrivacyArg(args[1])
	if !ok {
		return 2
	}
	root, rootSet := os.LookupEnv(FilesRootEnvVar)
	home, homeSet := os.LookupEnv(FilesHomeEnvVar)
	if !rootSet || !homeSet {
		log("files: started without %s and %s", FilesRootEnvVar, FilesHomeEnvVar)
		return 2
	}
	if err := ServeFiles(stdio{}, root, home, privacy, access, os.NewFile(3, "file-events")); err != nil {
		log("files: %v", err)
		return 1
	}
	return 0
}

type stdio struct{}

func (stdio) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (stdio) Write(p []byte) (int, error) { return os.Stdout.Write(p) }
func (stdio) Close() error                { return os.Stdout.Close() }
