package identity

import (
	"errors"
	"math/rand/v2"
	"time"
)

// Codes the control plane and the edge refuse a device with. SE018 and SE041
// mean the device no longer exists for them, and the device forgets its
// credential on either; SE040 does not.
const (
	// CodeDeviceUnknown (SE018): the device was removed, or its fleet deleted.
	CodeDeviceUnknown = "SE018"
	// CodeDeviceCertRevoked (SE041): the certificate was revoked because the
	// device was enrolled again or removed.
	CodeDeviceCertRevoked = "SE041"
	// CodeDeviceDisabled (SE040): an admin disconnected the device. Not
	// definitive: an admin's Reconnect lifts it.
	CodeDeviceDisabled = "SE040"
)

// IsRemovalCode reports whether code says the device is gone.
func IsRemovalCode(code string) bool {
	return code == CodeDeviceUnknown || code == CodeDeviceCertRevoked
}

// RemovedError is a control plane refusal (Code SE018 or SE041) of the device
// credential with serial Serial.
type RemovedError struct {
	Code   string
	Serial string
	Err    error
}

func (e *RemovedError) Error() string { return e.Err.Error() }
func (e *RemovedError) Unwrap() error { return e.Err }

// Backoff of a removed device's registration and renewal retries: 5 minutes
// doubling to 1 hour, each delay drawn from its upper quarter.
const (
	removedRetryFirst = 5 * time.Minute
	removedRetryMax   = time.Hour
)

// RemovedRetryDelay returns the delay before a retry that follows attempt
// earlier consecutive removal refusals.
func RemovedRetryDelay(attempt int) time.Duration {
	d := removedRetryMax
	if attempt < 4 {
		d = min(removedRetryFirst<<attempt, removedRetryMax)
	}
	return d - rand.N(d/4)
}

// removedError wraps err in a RemovedError when it is a removal refusal of
// the credential with serial.
func removedError(err error, serial string) error {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !IsRemovalCode(apiErr.Code) {
		return err
	}
	return &RemovedError{Code: apiErr.Code, Serial: serial, Err: err}
}

// RefusedError is a definitive refusal (DefinitiveRefusal) of a renewal
// request that presented the device credential with serial Serial.
type RefusedError struct {
	Err    error
	Serial string
}

func (e *RefusedError) Error() string { return e.Err.Error() }
func (e *RefusedError) Unwrap() error { return e.Err }

// renewalRefusal wraps err, the failure of a renewal request that presented
// the credential with serial, in a RemovedError for a removal refusal and in
// a RefusedError for another definitive refusal.
func renewalRefusal(err error, serial string) error {
	if err = removedError(err, serial); DefinitiveRefusal(err) {
		if _, removed := errors.AsType[*RemovedError](err); !removed {
			return &RefusedError{Err: err, Serial: serial}
		}
	}
	return err
}
