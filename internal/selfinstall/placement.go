package selfinstall

// Placement is the binary the device services run after an install step.
type Placement struct {
	Exe     string
	Version string
	Package bool // a system package owns Exe
	// Running is set when this command runs from Exe and there is no install
	// record, so the services may still run an older file.
	Running bool
	// Replaced is set when the step wrote Exe or restarted the services on it.
	Replaced bool
}
