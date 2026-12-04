//go:build windows

package launcher

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/security"
)

func serviceSID(t *testing.T) *windows.SID {
	t.Helper()
	sid, err := windows.StringToSid(security.ServiceSID(security.WindowsServiceName))
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

// requireElevated skips a test that needs to own a pipe by Administrators,
// as an Administrator's foreground run does.
func requireElevated(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated Administrator")
	}
}

// useTestStatusPipe points the status pipe at a fresh test name.
func useTestStatusPipe(t *testing.T) {
	t.Helper()
	old := statusPipeName
	statusPipeName = testPipeName(t)
	t.Cleanup(func() { statusPipeName = old })
}

// serveTestStatusPipe serves a launcher's status pipe, owned by
// Administrators as a foreground run's is, under a test name. client, when
// set, replaces the pipe client's identity. It returns the number of probes
// taken so far.
func serveTestStatusPipe(t *testing.T, client func(*os.File) (pipeClient, error)) func() int32 {
	t.Helper()
	requireElevated(t)
	useTestStatusPipe(t)
	ln, err := ListenRunStatusPipe(serviceSID(t))
	if err != nil {
		t.Fatal(err)
	}
	var probes atomic.Int32
	s := &Server{
		AgentSID: serviceSID(t),
		Probe: func() Probe {
			probes.Add(1)
			return Probe{FullDiskAccess: FullDiskAccessUnknown, S4U: S4ULocal}
		},
		Log:          t.Logf,
		statusClient: client,
	}
	sctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.ServeStatus(sctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("ServeStatus: %v", err)
		}
	})
	return probes.Load
}

// readFacts reads the reply until the first probe's facts are in it.
func readFacts(t *testing.T) StatusReply {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		r, err := ReadStatus(ctx(t))
		if err != nil {
			t.Fatalf("ReadStatus: %v", err)
		}
		if r.Facts != nil && !r.Facts.CheckedAt.IsZero() {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatalf("no facts taken: %+v", r)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// An elevated Administrator publishes and reads with its real pipe token; the
// reply carries the facts and the document, and reads never probe.
func TestStatusPipeServesAnAdministrator(t *testing.T) {
	probes := serveTestStatusPipe(t, nil)
	pub, err := DefaultClient().OpenStatus(ctx(t))
	if err != nil {
		t.Fatalf("OpenStatus: %v", err)
	}
	defer pub.Close()
	doc := []byte(`{"devices":[]}`)
	if err := WriteStatusFrame(pub, doc); err != nil {
		t.Fatal(err)
	}
	// The launcher stores the frame after the write returns.
	deadline := time.Now().Add(5 * time.Second)
	r := readFacts(t)
	for !bytes.Equal(r.Document, doc) {
		if time.Now().After(deadline) {
			t.Fatalf("document = %q, want %q", r.Document, doc)
		}
		time.Sleep(10 * time.Millisecond)
		r = readFacts(t)
	}
	if r.Facts.Probe.S4U != S4ULocal {
		t.Fatalf("facts = %+v, want S4U %q", r.Facts, S4ULocal)
	}
	before := probes()
	for range 3 {
		readFacts(t)
	}
	if got := probes(); got != before {
		t.Fatalf("probes after three reads = %d, want %d", got, before)
	}
	// A second publisher is refused while the first is open.
	if _, err := DefaultClient().OpenStatus(ctx(t)); CodeOf(err) != CodeBusy {
		t.Fatalf("second OpenStatus = %v, want %s", err, CodeBusy)
	}
}

// Publishing and reading are admitted from SYSTEM, Administrators and the
// device service only, by the pipe client's identity.
func TestStatusPipeAdmitsOnlyThePrivilegedSet(t *testing.T) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.StringToSid("S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		client pipeClient
		ok     bool
	}{
		{"SYSTEM", pipeClient{sid: system}, true},
		{"an Administrator", pipeClient{sid: user, admin: true}, true},
		{"the device service", pipeClient{sid: serviceSID(t)}, true},
		{"another user", pipeClient{sid: user}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			serveTestStatusPipe(t, func(*os.File) (pipeClient, error) { return c.client, nil })
			pub, err := DefaultClient().OpenStatus(ctx(t))
			if c.ok != (err == nil) {
				t.Fatalf("OpenStatus = %v, want accepted %v", err, c.ok)
			}
			if err == nil {
				pub.Close()
			} else if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("refused OpenStatus = %v, want ErrUnavailable (closed without a byte)", err)
			}
			r, err := ReadStatus(ctx(t))
			if err != nil {
				t.Fatalf("ReadStatus: %v", err)
			}
			if c.ok != (r.Facts != nil) {
				t.Fatalf("reply facts %+v, want facts %v", r.Facts, c.ok)
			}
			if !c.ok && r.Document != nil {
				t.Fatalf("refused reader got a document %q", r.Document)
			}
		})
	}
}

// A foreground run's status pipe is refused while another process holds the
// name, as the installed launcher does.
func TestRunStatusPipeRefusesATakenName(t *testing.T) {
	requireElevated(t)
	useTestStatusPipe(t)
	held, err := ListenRunStatusPipe(serviceSID(t))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if l, err := ListenRunStatusPipe(serviceSID(t)); !errors.Is(err, ErrStatusPipeTaken) {
		if l != nil {
			l.Close()
		}
		t.Fatalf("ListenRunStatusPipe with the name held = %v, want ErrStatusPipeTaken", err)
	}
}

// The session pipe refuses KindStatus, which belongs to the status pipe.
func TestSessionPipeRefusesStatus(t *testing.T) {
	me := currentSID(t)
	name := testPipeName(t)
	l := listen(t, name, me)
	s := &Server{AgentSID: me, Log: t.Logf}
	sctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(sctx, l) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	conn, err := dialPipe(ctx(t), name, me)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeMessage(conn, Request{V: Version, Kind: KindStatus}); err != nil {
		t.Fatal(err)
	}
	resp, err := readResponse(conn)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Refused == nil || resp.Refused.Code != CodeUnsupportedKind {
		t.Fatalf("KindStatus on the session pipe = %+v, want refused %s", resp, CodeUnsupportedKind)
	}
}

// The session pipe admits SYSTEM and the device service; the status pipe adds
// Administrators. Only the owner side may create instances (FILE_APPEND_DATA
// or a generic right mapping to it): SYSTEM on the installed pipe, SYSTEM and
// Administrators on a run's, never the device service. checkStatusPipe
// accepts both status pipes.
func TestPipeDescriptors(t *testing.T) {
	service := serviceSID(t)
	if got, want := sessionPipeSDDL(service), "O:SYD:P(A;;GA;;;SY)(A;;0x12008b;;;"+service.String()+")"; got != want {
		t.Fatalf("session pipe SDDL = %s, want %s", got, want)
	}
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	createsInstances := func(mask windows.ACCESS_MASK) bool {
		return mask&(windows.FILE_APPEND_DATA|windows.GENERIC_WRITE|windows.GENERIC_ALL) != 0
	}
	for _, c := range []struct {
		pipe, sddl, owner string
		creators          []*windows.SID
	}{
		{pipe: "installed", sddl: serviceStatusPipeSDDL(service), owner: "SY", creators: []*windows.SID{system}},
		{pipe: "run", sddl: runStatusPipeSDDL(service), owner: "BA", creators: []*windows.SID{system, admins}},
	} {
		sddl := c.sddl
		if !strings.HasPrefix(sddl, "O:"+c.owner+"D:P(") {
			t.Fatalf("%s status pipe SDDL %s, want owner %s and a protected DACL", c.pipe, sddl, c.owner)
		}
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkStatusPipe(sd); err != nil {
			t.Fatalf("checkStatusPipe(%s) = %v", sddl, err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if dacl.AceCount != 3 {
			t.Fatalf("status pipe DACL of %d entries, want 3", dacl.AceCount)
		}
		for i := uint32(0); i < uint32(dacl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				t.Fatal(err)
			}
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			creator := slices.ContainsFunc(c.creators, sid.Equals)
			if creator != createsInstances(ace.Mask) {
				t.Fatalf("%s status pipe grants %s mask %#x; instance creation %v, want %v", c.pipe, sid, ace.Mask, createsInstances(ace.Mask), creator)
			}
		}
	}
}
