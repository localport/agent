package childproc

// Self is the path a process gives exec to start its own binary again. On
// Linux it is /proc/self/exe, which names the image the process runs even
// after a package upgrade renamed a new file over its path, so a child never
// runs another release than its parent. Paths written for later processes
// (service definitions, ssh config) must name the installed file instead.
func Self() (string, error) { return "/proc/self/exe", nil }
