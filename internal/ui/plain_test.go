package ui

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/tunnel"
)

func TestPlainRequestCounts(t *testing.T) {
	p := NewPlain()
	p.out = io.Discard
	defer p.Shutdown()

	p.OnHTTPRequest("t", tunnel.RequestInfo{Status: 200})
	p.OnHTTPRequest("t", tunnel.RequestInfo{Status: 404}) // warn
	p.OnHTTPRequest("t", tunnel.RequestInfo{Status: 503}) // error

	p.mu.Lock()
	s := p.stats["t"]
	p.mu.Unlock()
	if s == nil || s.requests != 3 || s.warns != 1 || s.errors != 1 {
		t.Fatalf("counts = %+v", s)
	}
}

// An error line keeps the edge's code before the remedies, all on one line.
func TestPlainErrorLineCarriesRemedies(t *testing.T) {
	var out bytes.Buffer
	p := NewPlain()
	p.out = &out
	defer p.Shutdown()

	reg := &tunnel.RegistrationError{Message: "device credential lost", Code: "AG001"}
	p.OnError("t", errcode.WithRemedy(reg, "enrol the device again"))
	line := out.String()
	if !strings.HasSuffix(line, " error [t] device credential lost [AG001]; enrol the device again\n") {
		t.Fatalf("line = %q", line)
	}
}

// Request counts stay exact, with no race or deadlock, when many forwarding
// goroutines emit at once. Run under -race.
func TestPlainRequestLogConcurrent(t *testing.T) {
	p := NewPlain()
	p.out = io.Discard
	defer p.Shutdown()

	const goroutines, each = 8, 500
	var wg sync.WaitGroup
	for range goroutines {
		wg.Go(func() {
			for range each {
				p.OnHTTPRequest("t", tunnel.RequestInfo{Status: 200})
			}
		})
	}
	wg.Wait()

	p.mu.Lock()
	got := p.stats["t"].requests
	p.mu.Unlock()
	if want := int64(goroutines * each); got != want {
		t.Fatalf("requests = %d, want %d", got, want)
	}
}
