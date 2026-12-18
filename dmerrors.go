package wavvon

import (
	"errors"
	"fmt"
)

// RecipientHasNoDevicesError means a peer has no device a message can be
// sealed to (none published, or every one left out because its key changed).
// Nothing is ever sent in the clear instead.
type RecipientHasNoDevicesError struct{ PublicKey string }

func (e *RecipientHasNoDevicesError) Error() string {
	return fmt.Sprintf("wavvon: %s has no device a message can be sealed to", e.PublicKey)
}

// MasterChangedError means the devices of PublicKey belong to another master
// than the one pinned for it: the whole conversation is blocked until the
// program calls Devices.AcceptMaster.
type MasterChangedError struct {
	PublicKey string
	Pinned    string
	Fetched   string
}

func (e *MasterChangedError) Error() string {
	return fmt.Sprintf("wavvon: the devices of %s belong to %s, not the pinned master %s", e.PublicKey, e.Fetched, e.Pinned)
}

// DeviceDetachedError means this device was unlinked (for going unused, or
// retired by another device). Its DM key is deleted; this program holds the
// phrase, so it publishes a new device on its next use (MustRelink is false).
type DeviceDetachedError struct {
	DeviceID   string
	MustRelink bool
	// IdleDays is the idle setting that detached it, when that was the reason.
	IdleDays *uint32
}

func (e *DeviceDetachedError) Error() string {
	return fmt.Sprintf("wavvon: this device (%s) was unlinked", e.DeviceID)
}

// DMError is why one DM could not be read or sent. It is per message: a
// program keeps going. Match the reason with errors.Is against the ErrDM*
// values below.
type DMError struct {
	// Reason is one of the ErrDM* values.
	Reason error
	// Detail adds what Reason does not say.
	Detail string
}

func (e *DMError) Error() string {
	if e.Detail != "" {
		return e.Reason.Error() + ": " + e.Detail
	}
	return e.Reason.Error()
}

// Unwrap makes errors.Is(err, ErrDM...) work.
func (e *DMError) Unwrap() error { return e.Reason }

// Reasons carried by DMError.
var (
	// ErrDMNotSignedBySender: the envelope is not signed by the member the hub
	// names as its sender, directly or through a cert of that member's master.
	// It is not decrypted.
	ErrDMNotSignedBySender = errors.New("wavvon: envelope is not signed by its sender")
	// ErrDMNotForThisDevice: the message has no slot for this device. It was
	// sent before this device was linked, or it is this device's own and its
	// kept copy is gone.
	ErrDMNotForThisDevice = errors.New("wavvon: the message was not sealed to this device")
	// ErrDMUnknownDevice: the sending device is not one of its sender's devices.
	ErrDMUnknownDevice = errors.New("wavvon: the sending device is not a known device of its sender")
	// ErrDMDeviceBlocked: the sending device's key changed since it was
	// pinned; it is left out until Devices.AcceptDeviceKey.
	ErrDMDeviceBlocked = errors.New("wavvon: the sending device's key changed since it was pinned")
	// ErrDMMasterChanged: the sender's devices belong to another master than
	// the one pinned.
	ErrDMMasterChanged = errors.New("wavvon: the sender's master changed")
	// ErrDMDevicesChanged: the device lists kept changing while sending.
	ErrDMDevicesChanged = errors.New("wavvon: the device lists kept changing while sending")
	// ErrDMMalformed: the envelope or its plaintext is not in the expected shape.
	ErrDMMalformed = errors.New("wavvon: malformed envelope")
	// ErrDMDecryptionFailed: the AEAD did not open.
	ErrDMDecryptionFailed = errors.New("wavvon: decryption failed")
	// ErrDMNoPeer: the conversation has no single other member.
	ErrDMNoPeer = errors.New("wavvon: the conversation has no single other member")
	// ErrDMPeerChanged: the conversation's other member changed since it was
	// first seen.
	ErrDMPeerChanged = errors.New("wavvon: the conversation's other member changed since it was first seen")
	// ErrDMNoSession: there is no ratchet session for the pair of devices.
	ErrDMNoSession = errors.New("wavvon: no ratchet session for this pair of devices")
	// ErrDMTooManySkipped: more than 1000 skipped messages.
	ErrDMTooManySkipped = errors.New("wavvon: more than 1000 skipped messages")
)

func dmErr(reason error, detail string) *DMError { return &DMError{Reason: reason, Detail: detail} }

// perMessage reports whether err belongs to one message or peer rather than to
// the call that met it.
func perMessage(err error) bool {
	var (
		dm      *DMError
		noDev   *RecipientHasNoDevicesError
		changed *MasterChangedError
	)
	return errors.As(err, &dm) || errors.As(err, &noDev) || errors.As(err, &changed)
}
