package cli

// watchOwnExecutable does nothing on Windows: a running localport.exe cannot
// be replaced; the services are stopped before it is.
func watchOwnExecutable(*runStop) (stop func()) { return func() {} }
