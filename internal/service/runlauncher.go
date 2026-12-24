package service

// RunLauncher is the session launcher of one root foreground run.
type RunLauncher struct {
	Path   string
	remove func() error
}

// Close removes what PrepareRunLauncher wrote. Call it once the launcher ended.
func (l RunLauncher) Close() error {
	if l.remove == nil {
		return nil
	}
	return l.remove()
}
