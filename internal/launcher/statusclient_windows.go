//go:build windows

package launcher

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/localport/agent/internal/errcode"
	"github.com/localport/agent/internal/netdeadline"
	"github.com/localport/agent/internal/security"
)

// OpenStatus opens a status publication on the status pipe (statusOpPublish),
// which the launcher accepts with Publishing from SYSTEM, an Administrator or
// the device service. The caller writes frames with WriteStatusFrame and
// closes the connection to withdraw its document. A second publisher is
// refused with CodeBusy. It dials the status pipe whatever c's Path is.
func (c Client) OpenStatus(ctx context.Context) (io.ReadWriteCloser, error) {
	ctx, cancel := context.WithTimeout(ctx, StartTimeout)
	defer cancel()
	conn, err := openStatusPipe(ctx, statusOpPublish)
	if err != nil {
		return nil, err
	}
	resp, err := readResponse(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	switch {
	case resp.Publishing:
		if err := netdeadline.Set(conn, conn.SetDeadline, time.Time{}); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return conn, nil
	case resp.Refused != nil:
		conn.Close()
		return nil, clientRefusal(resp.Refused.Code, nil, "")
	}
	conn.Close()
	return nil, errors.New("launcher: unexpected response to a status request")
}

const statusReadTimeout = 3 * time.Second

// ErrStatusUntrusted refuses a status pipe that is not the launcher's: its
// owner is not SYSTEM or Administrators, or its DACL admits anyone but them
// and the device service.
var ErrStatusUntrusted = errcode.New(errcode.StatusUntrusted)

// ErrStatusDenied is the status pipe refusing this token: only SYSTEM, an
// elevated Administrator and the device service may open it.
var ErrStatusDenied = errors.New("the status pipe admits only an elevated Administrator")

// ReadStatus reads the status reply from the status pipe after checking its
// owner and DACL (checkStatusPipe): at most MaxStatusReply bytes within
// statusReadTimeout. A reply without a document means no publisher writes
// one; an empty reply that the launcher refused this token. ErrUnavailable
// means the pipe does not exist or does not answer, ErrStatusDenied that
// this token may not open it, ErrStatusVersion that a launcher of another
// release holds it.
func ReadStatus(ctx context.Context) (StatusReply, error) {
	ctx, cancel := context.WithTimeout(ctx, statusReadTimeout)
	defer cancel()
	conn, err := openStatusPipe(ctx, statusOpRead)
	if err != nil {
		return StatusReply{}, err
	}
	defer conn.Close()
	return readStatusReply(conn)
}

// openStatusPipe opens the status pipe at identification level with
// pipeClientRights, retrying while every instance is busy, checks it
// (checkStatusPipe), and sends op under ctx's deadline, which stays set on
// the returned connection.
func openStatusPipe(ctx context.Context, op byte) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(statusPipeName)
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	for {
		h, err = windows.CreateFile(p, pipeClientRights, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			break
		}
		switch {
		case errors.Is(err, windows.ERROR_ACCESS_DENIED):
			return nil, ErrStatusDenied
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		case !errors.Is(err, windows.ERROR_PIPE_BUSY):
			return nil, &fs.PathError{Op: "open", Path: statusPipeName, Err: err}
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: open %s: %w", ErrUnavailable, statusPipeName, ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err == nil {
		err = checkStatusPipe(sd)
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	conn := os.NewFile(uintptr(h), statusPipeName)
	if deadline, ok := ctx.Deadline(); ok {
		if err := netdeadline.Set(conn, conn.SetDeadline, deadline); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
	}
	if _, err := conn.Write([]byte{op}); err != nil {
		defer conn.Close()
		if op == statusOpPublish {
			return nil, failedSend(conn, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return conn, nil
}

// checkStatusPipe is checkAdminPipe for the status pipe, whose DACL also
// grants the device service.
func checkStatusPipe(sd *windows.SECURITY_DESCRIPTOR) error {
	service, err := windows.StringToSid(security.ServiceSID(security.WindowsServiceName))
	if err != nil {
		return err
	}
	return checkAdminPipe(sd, ErrStatusUntrusted, service)
}

// checkAdminPipe refuses, with untrusted, unless the owner is SYSTEM or
// Administrators and every allow entry of the DACL names SYSTEM,
// Administrators or one of also. The owner alone is not enough: an
// Administrators-owned pipe may still grant others.
func checkAdminPipe(sd *windows.SECURITY_DESCRIPTOR, untrusted error, also ...*windows.SID) error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("read the pipe owner: %w", err)
	}
	if !owner.Equals(system) && !owner.Equals(admins) {
		return fmt.Errorf("%w: owned by %s", untrusted, owner)
	}
	trusted := func(sid *windows.SID) bool {
		if sid.Equals(system) || sid.Equals(admins) {
			return true
		}
		return slices.ContainsFunc(also, sid.Equals)
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return fmt.Errorf("%w: no DACL admits everyone", untrusted)
	}
	if err != nil {
		return fmt.Errorf("read the pipe DACL: %w", err)
	}
	if dacl == nil {
		return fmt.Errorf("%w: no DACL admits everyone", untrusted)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read the pipe DACL: %w", err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
				continue
			}
			return fmt.Errorf("%w: entry type %d", untrusted, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !trusted(sid) {
			return fmt.Errorf("%w: grants %s", untrusted, sid)
		}
	}
	return nil
}
