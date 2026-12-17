package security

import (
	"fmt"
	"os"
	"strings"

	"github.com/localport/agent/internal/errcode"
)

// ResolveToken returns a token from the flag value, the environment variable or
// the file it names, in that order. It is an error for all three to be empty.
func ResolveToken(flagValue, envName string) (string, error) {
	token, err := ResolveOptionalToken(flagValue, envName)
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", fmt.Errorf("token required (set --token, %s or %s_FILE)", envName, envName)
	}
	return token, nil
}

// ResolveOptionalToken is ResolveToken returning "" when no source is set. It
// removes both variables from the environment, as TakeEnvToken does, whichever
// source wins. The <NAME>_FILE form keeps the secret out of /proc/<pid>/environ
// and works with systemd LoadCredential= and Docker secrets.
func ResolveOptionalToken(flagValue, envName string) (string, error) {
	env := TakeEnvToken(envName)
	if v := strings.TrimSpace(flagValue); v != "" {
		return v, nil
	}
	return env.Resolve()
}

// EnvToken is a token the environment offers: Value from the variable Name,
// or the file the variable Name_FILE names.
type EnvToken struct {
	Name, Value, File string
}

// TakeEnvToken reads envName and envName_FILE and removes both from the
// environment, so no child process (a re-executed run, a service manager call,
// a helper) inherits the secret or its path. An empty envName takes nothing.
func TakeEnvToken(envName string) EnvToken {
	if envName == "" {
		return EnvToken{}
	}
	t := EnvToken{
		Name:  envName,
		Value: strings.TrimSpace(os.Getenv(envName)),
		File:  strings.TrimSpace(os.Getenv(envName + "_FILE")),
	}
	_ = os.Unsetenv(envName)
	_ = os.Unsetenv(envName + "_FILE")
	return t
}

// Given reports whether either variable was set.
func (t EnvToken) Given() bool { return t.Value != "" || t.File != "" }

// Source names the variable the token comes from: Name when it holds a
// value, else Name_FILE. Refusals name it instead of echoing the value.
func (t EnvToken) Source() string {
	if t.Value != "" || t.File == "" {
		return t.Name
	}
	return t.Name + "_FILE"
}

// Resolve returns the variable's value, else the content of the file
// Name_FILE names, else "".
func (t EnvToken) Resolve() (string, error) {
	if t.Value != "" {
		return t.Value, nil
	}
	if t.File == "" {
		return "", nil
	}
	data, err := ReadSecretFile(t.File)
	if err != nil {
		return "", errcode.New(errcode.TokenFileUnreadable).With(err, t.Name+"_FILE")
	}
	return strings.TrimSpace(string(data)), nil
}

// RedactString returns text with every occurrence of each secret swapped
// for [REDACTED]. Empty secrets are skipped.
func RedactString(text string, secrets ...string) string {
	out := text
	for _, s := range secrets {
		if s == "" {
			continue
		}
		out = strings.ReplaceAll(out, s, "[REDACTED]")
	}
	return out
}

// RedactError wraps err so its Error() and errcode.Render text show each secret
// as [REDACTED]; errors.Is and errors.As still reach the chain. A caller that
// formats an inner error directly bypasses the wrapper, so code that builds an
// error from text holding a secret redacts it there too.
func RedactError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	return &redactedError{err: err, secrets: secrets}
}

type redactedError struct {
	err     error
	secrets []string
}

func (e *redactedError) Error() string             { return RedactString(e.err.Error(), e.secrets...) }
func (e *redactedError) Unwrap() error             { return e.err }
func (e *redactedError) Redact(text string) string { return RedactString(text, e.secrets...) }

// SanitizeDisplay strips characters that a terminal or log viewer could
// interpret, such as escape sequences for title changes, hidden text or OSC 52
// clipboard writes. Call it where an untrusted value enters the agent.
//
// It removes C0 including ESC, DEL, C1, and the bidi and zero-width formatting
// characters of CVE-2021-42574. The bidi set is explicit because Unicode Cf
// also contains marks used in Arabic.
func SanitizeDisplay(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f:
			return -1
		case r >= 0x200b && r <= 0x200f, // ZWSP, ZWNJ, ZWJ, LRM, RLM
			r >= 0x202a && r <= 0x202e, // LRE, RLE, PDF, LRO, RLO
			r >= 0x2060 && r <= 0x2064, // word joiner, invisible operators
			r >= 0x2066 && r <= 0x2069, // LRI, RLI, FSI, PDI
			r == 0xfeff:                // ZWNBSP
			return -1
		}
		return r
	}, s)
}
