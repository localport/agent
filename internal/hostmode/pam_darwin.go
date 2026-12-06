package hostmode

// HostHasPAM reports whether the host has a PAM configuration: macOS always
// has one (/etc/pam.d).
func HostHasPAM(string) (bool, error) { return true, nil }
