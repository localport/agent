package errcode

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
)

// Remote is a refusal from the control plane or an edge. Render shows its
// message and code as received; the decoder has already sanitized both.
type Remote interface {
	error
	// RemoteMessage is the server's message, or a text naming the HTTP
	// status class when the server sent none.
	RemoteMessage() string
	// RemoteCode is the server's code, empty when it sent none.
	RemoteCode() string
}

// Remedy is an error paired with the step that fixes it.
type Remedy struct {
	Err  error
	Text string
}

// WithRemedy tells the user how to fix err. text is the agent's own wording,
// never remote input.
func WithRemedy(err error, text string) error { return &Remedy{Err: err, Text: text} }

func (r *Remedy) Error() string { return r.Err.Error() }

func (r *Remedy) Unwrap() error { return r.Err }

// Invalid is a rejected argument, flag, config value or file content. Its
// text is shown as is, so it is built from local input only.
type Invalid struct {
	code   Code
	err    error
	prefix string
}

// InvalidArgf returns an InvalidArgument error formatted like fmt.Errorf.
func InvalidArgf(format string, args ...any) error {
	return invalidf(InvalidArgument, format, args...)
}

// InvalidConfigf returns an InvalidConfigValue error formatted like fmt.Errorf.
func InvalidConfigf(format string, args ...any) error {
	return invalidf(InvalidConfigValue, format, args...)
}

// Unsupportedf returns an UnsupportedHere error for a flag or setting this
// operating system lacks.
func Unsupportedf(format string, args ...any) error {
	return invalidf(UnsupportedHere, format, args...)
}

// invalidf is variadic so vet checks the formats of its exported wrappers.
func invalidf(code Code, format string, args ...any) error {
	e := &Invalid{code: code, err: fmt.Errorf(format, args...)}
	// Render shows the text before a trailing ": %w" when it renders the
	// wrapped chain by type.
	if head, ok := strings.CutSuffix(format, ": %w"); ok && len(args) > 0 && !strings.Contains(head, "%w") {
		e.prefix = fmt.Sprintf(head, args[:len(args)-1]...)
	}
	return e
}

func (e *Invalid) Error() string { return e.err.Error() }

func (e *Invalid) Unwrap() error { return e.err }

// Usage is a command-line parse error, shown without a code.
type Usage struct{ err error }

// UsageError returns err as a Usage error, or nil when err is nil.
func UsageError(err error) error {
	if err == nil {
		return nil
	}
	return &Usage{err: err}
}

func (e *Usage) Error() string { return e.err.Error() }

func (e *Usage) Unwrap() error { return e.err }

// Render returns the text to show the user for err. Causes that may carry
// foreign or internal detail are left out; hidden reports that some were.
func Render(err error) (text string, hidden bool) {
	if err == nil {
		return "", false
	}
	var r renderer
	r.walk(err)
	switch {
	case r.typed, len(r.parts) > 0 || len(r.branches) > 0:
		hidden = r.hidden
	case isNetwork(err):
		r.parts, r.codes, hidden = []string{errNetwork.Msg}, []string{string(NetworkFailed)}, true
	default:
		r.parts, hidden = []string{errUnexpected.Error()}, true
	}
	return redact(err, r.text()), hidden
}

// Verbose returns the full text of err with each remedy on its own line, for
// --verbose.
func Verbose(err error) string {
	return strings.Join(append([]string{err.Error()}, Remedies(err)...), "\n  ")
}

// Line returns the full text of err followed by its remedies on one line, for
// logs a user reads. Each line break, with the indentation around it, becomes
// "; ": journald and syslog store each line of a message as its own entry.
func Line(err error) string {
	text := strings.Join(append([]string{err.Error()}, Remedies(err)...), "\n")
	lines := strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' })
	out := lines[:0]
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "; ")
}

// Remedies returns the distinct remedies in err's chain, innermost first.
func Remedies(err error) []string {
	var out []string
	collectRemedies(err, &out)
	return out
}

func collectRemedies(err error, out *[]string) {
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		for _, inner := range u.Unwrap() {
			collectRemedies(inner, out)
		}
	case interface{ Unwrap() error }:
		if inner := u.Unwrap(); inner != nil {
			collectRemedies(inner, out)
		}
	}
	text := ""
	switch e := err.(type) {
	case *Error:
		text = e.Remedy
	case *Remedy:
		text = e.Text
	}
	if text != "" && !slices.Contains(*out, text) {
		*out = append(*out, text)
	}
}

var (
	errUnexpected = New(Unexpected)
	errNetwork    = New(NetworkFailed)
)

// Redactor is an error that masks secrets in any text rendered from its chain.
type Redactor interface {
	Redact(text string) string
}

func redact(err error, text string) string {
	if rd, ok := err.(Redactor); ok {
		text = rd.Redact(text)
	}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		for _, inner := range u.Unwrap() {
			text = redact(inner, text)
		}
	case interface{ Unwrap() error }:
		if inner := u.Unwrap(); inner != nil {
			text = redact(inner, text)
		}
	}
	return text
}

// renderer builds the user text of one chain. Each error of a join is a
// branch shown on its own line.
type renderer struct {
	parts, codes, remedies, branches []string
	typed, hidden                    bool
	// coded is set inside a coded error, whose code replaces an Invalid's.
	coded bool
}

func (r *renderer) text() string {
	text := strings.Join(r.parts, ": ")
	if len(r.codes) > 0 {
		text += " [" + strings.Join(r.codes, "] [") + "]"
	}
	lines := make([]string, 0, 1+len(r.branches)+len(r.remedies))
	indent := ""
	if text != "" {
		lines = append(lines, text)
		indent = "  "
	}
	for _, b := range r.branches {
		lines = append(lines, indent+strings.ReplaceAll(b, "\n", "\n"+indent))
	}
	for _, rem := range r.remedies {
		lines = append(lines, "  "+rem)
	}
	return strings.Join(lines, "\n")
}

func (r *renderer) walk(err error) {
	switch e := err.(type) {
	case *Remedy:
		r.walk(e.Err)
		r.remedies = append(r.remedies, e.Text)
		return
	case *Error:
		r.typed = true
		part := e.Msg
		if e.Detail != "" {
			part += ": " + e.Detail
		}
		r.parts = append(r.parts, part)
		if e.Err != nil {
			outer := r.coded
			r.coded = true
			r.walk(e.Err)
			r.coded = outer
		}
		r.codes = append(r.codes, string(e.Code))
		if e.Remedy != "" && !slices.Contains(r.remedies, e.Remedy) {
			r.remedies = append(r.remedies, e.Remedy)
		}
		return
	case *Usage:
		r.typed = true
		r.parts = append(r.parts, e.Error())
		return
	case *Invalid:
		r.typed = true
		outer := r.coded
		if holdsTyped(e.err) {
			if e.prefix != "" {
				r.parts = append(r.parts, e.prefix)
			}
			r.coded = true
			r.walk(e.err)
			r.coded = outer
		} else {
			r.parts = append(r.parts, e.Error())
		}
		// A coded error around or inside it supplies the code.
		if !outer && !holdsCode(e.err) {
			code := e.code
			if isNetwork(e.err) {
				code = NetworkFailed
			}
			r.codes = append(r.codes, string(code))
		}
		return
	case Remote:
		r.typed = true
		r.parts = append(r.parts, e.RemoteMessage())
		if u, ok := e.(interface{ Unwrap() error }); ok && u.Unwrap() != nil {
			r.walk(u.Unwrap())
		}
		if c := e.RemoteCode(); c != "" {
			r.codes = append(r.codes, c)
		}
		return
	case *fs.PathError:
		r.parts = append(r.parts, e.Op+" "+e.Path+": "+errnoText(e.Err))
		return
	case *os.LinkError:
		r.parts = append(r.parts, e.Op+" "+e.Old+" "+e.New+": "+errnoText(e.Err))
		return
	case *os.SyscallError:
		r.parts = append(r.parts, e.Syscall+": "+errnoText(e.Err))
		return
	case syscall.Errno:
		r.parts = append(r.parts, e.Error())
		return
	case *net.OpError:
		if e.Op == "listen" && addrInUse(e.Err) && e.Addr != nil {
			r.parts = append(r.parts, "listen "+e.Addr.String()+": address already in use")
			return
		}
		// Addresses and OS errors of a network failure stay hidden.
		r.hidden = true
		return
	case *url.Error, net.Error:
		r.hidden = true
		return
	}
	// A plain wrapper adds no text. Only an unshown cause at the end of the
	// chain counts as hidden.
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		for _, inner := range u.Unwrap() {
			b := renderer{coded: r.coded}
			b.walk(inner)
			r.typed = r.typed || b.typed
			r.hidden = r.hidden || b.hidden
			if t := b.text(); t != "" {
				r.branches = append(r.branches, t)
			}
		}
	case interface{ Unwrap() error }:
		if inner := u.Unwrap(); inner != nil {
			r.walk(inner)
		} else {
			r.hidden = true
		}
	default:
		r.hidden = true
	}
}

// errnoText returns the OS error of a local file operation. A cause that is
// not an Errno may carry foreign detail and gets a generic text.
func errnoText(err error) string {
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		return errno.Error()
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "no such file or directory"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, fs.ErrExist):
		return "file exists"
	}
	return "failed"
}

// holdsTyped reports whether err's chain holds an error Render handles by
// type: coded, remote or network.
func holdsTyped(err error) bool { return holdsCode(err) || isNetwork(err) }

// holdsCode reports whether err's chain holds a coded or remote error.
func holdsCode(err error) bool {
	var coded *Error
	var remote Remote
	return errors.As(err, &coded) || errors.As(err, &remote)
}

// isNetwork reports whether err's chain holds a network or URL error.
func isNetwork(err error) bool {
	var netErr net.Error
	var urlErr *url.Error
	return errors.As(err, &netErr) || errors.As(err, &urlErr)
}
