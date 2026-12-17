//go:build darwin

package sessionhelper

import "os/exec"

// AdoptHostProgram has nothing to do: only a Linux host loader runs this
// binary from a descriptor.
func AdoptHostProgram() {}

// bindSelf leaves cmd unchanged: see AdoptHostProgram.
func bindSelf(*exec.Cmd) {}
