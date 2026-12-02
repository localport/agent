//go:build linux || darwin

package sessionhelper

import "os"

// FilesServerMain runs FilesServerMode with args, the words after the mode:
// <access> <root> <home> <privacy>. The session is standard input and output
// and the event pipe is descriptor 3. It returns the exit status: 2 for bad
// arguments, 1 when serving failed.
func FilesServerMain(args []string, log func(string, ...any)) int {
	if len(args) != 4 {
		return 2
	}
	access, ok := ParseFilesAccess(args[0])
	if !ok {
		return 2
	}
	privacy, ok := ParsePrivacyArg(args[3])
	if !ok {
		return 2
	}
	if err := ServeFiles(stdio{}, args[1], args[2], privacy, access, os.NewFile(3, "file-events")); err != nil {
		log("files: %v", err)
		return 1
	}
	return 0
}

type stdio struct{}

func (stdio) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (stdio) Write(p []byte) (int, error) { return os.Stdout.Write(p) }
func (stdio) Close() error                { return os.Stdout.Close() }
