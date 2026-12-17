package cli

// watchOwnExecutable does nothing on Windows: a running localport.exe cannot
// be replaced, and its installer stops and restarts it.
func watchOwnExecutable(*runStop) (stop func()) { return func() {} }
