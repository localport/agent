//go:build cgo

package sessionmain

import "github.com/localport/agent/internal/sessionhelper"

func isLoadCheck(name string) bool { return name == sessionhelper.LoadCheckMode }
