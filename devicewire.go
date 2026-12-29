package wavvon

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
)

// The signed records of multi-device DMs (multi-device-dms.md section 3,
// identity-control.md section 8), the envelope v3 and the controller-signed
// identity records the device layer publishes. Each is trusted only through
// the identity's control chain. Byte for byte as Wavvon-server
// crates/identity, pinned by the device_dh_key, device_retire, device_idle,
// dm_envelope_v3, home_hub_list and revocation vectors.

const maxDeviceLabelLen = 256

// IsValidDeviceID reports whether s is a device id: 16 random bytes as 32
// lowercase hex characters.
func IsValidDeviceID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// DeviceKeyRecord publishes one device's X25519 DM key. It is signed by the
// device's subkey, and SignerCert links that subkey to the identity.
type DeviceKeyRecord struct {
	IdentityID string `json:"identity_id"`
	DeviceID   string `json:"device_id"`
	// SignerPubkey is the Ed25519 key that signed the record: the device's subkey.
	SignerPubkey string `json:"signer_pubkey"`
	// DHPubkeyHex is the device's X25519 DM public key, 64 hex characters.
	DHPubkeyHex string     `json:"dh_pubkey_hex"`
	Label       string     `json:"label"`
	IssuedAt    uint64     `json:"issued_at"`
	SignerCert  SubkeyCert `json:"signer_cert"`
	Signature   string     `json:"signature"`
}

// DeviceKeyRecordSigningBytes is the signing input of a DeviceKeyRecord
// (wavvon/device-dh-key/v1).
func DeviceKeyRecordSigningBytes(identityID, deviceID, signer, dhPubkeyHex, label string, issuedAt uint64) []byte {
	b := wbuf("wavvon/device-dh-key/v1\x00")
	b.str(identityID)
	b.str(deviceID)
	b.str(signer)
	b.str(dhPubkeyHex)
	b.str(label)
	b.u64(issuedAt)
	return b
}

// SigningBytes is DeviceKeyRecordSigningBytes of the record.
func (r *DeviceKeyRecord) SigningBytes() []byte {
	return DeviceKeyRecordSigningBytes(r.IdentityID, r.DeviceID, r.SignerPubkey, r.DHPubkeyHex, r.Label, r.IssuedAt)
}

// Verify checks the record's shape, its cert against the control chain
// (signature and era) and the record against the cert's subkey. The cert's
// expiry and any revocation of the subkey are the caller's to apply.
func (r *DeviceKeyRecord) Verify(chain *ControlChain) error {
	if !IsValidDeviceID(r.DeviceID) {
		return errors.New("device_id must be 32 lowercase hex characters")
	}
	dh, err := hex.DecodeString(r.DHPubkeyHex)
	if err != nil || len(dh) != 32 || r.DHPubkeyHex != strings.ToLower(r.DHPubkeyHex) {
		return errors.New("dh_pubkey_hex must be 32 bytes of lowercase hex")
	}
	if len(r.Label) > maxDeviceLabelLen {
		return errors.New("label too long")
	}
	if r.SignerCert.IdentityID != r.IdentityID {
		return errors.New("signer_cert is for another identity")
	}
	if r.SignerCert.SubkeyPubkey != r.SignerPubkey {
		return errors.New("signer_cert is for another subkey")
	}
	if chain == nil || chain.IdentityID() != r.IdentityID {
		return errors.New("no control chain for the record's identity")
	}
	if err := chain.VerifyCert(&r.SignerCert); err != nil {
		return err
	}
	return verifySigHex(r.SignerPubkey, r.SigningBytes(), r.Signature)
}

// verifiedAt is Verify plus the cert's expiry at now (0 skips the clock).
func (r *DeviceKeyRecord) verifiedAt(chain *ControlChain, now uint64) bool {
	return r.Verify(chain) == nil && !r.SignerCert.expiredAt(now)
}

// DeviceKeyRetirement ends a device's DM key for good. It is signed by the
// controller key of the head's era, or by the retired device itself.
type DeviceKeyRetirement struct {
	IdentityID string `json:"identity_id"`
	ControlSeq uint64 `json:"control_seq"`
	DeviceID   string `json:"device_id"`
	RetiredAt  uint64 `json:"retired_at"`
	// SignerPubkey is the controller key of era ControlSeq, or the signer of
	// the device's record.
	SignerPubkey string `json:"signer_pubkey"`
	Signature    string `json:"signature"`
}

// DeviceKeyRetirementSigningBytes is the signing input of a
// DeviceKeyRetirement (wavvon/device-retire/v2).
func DeviceKeyRetirementSigningBytes(identityID string, controlSeq uint64, deviceID string, retiredAt uint64) []byte {
	b := wbuf("wavvon/device-retire/v2\x00")
	b.str(identityID)
	b.u64(controlSeq)
	b.str(deviceID)
	b.u64(retiredAt)
	return b
}

// Verify checks the retirement against the chain. record is the retired
// device's record; it is only consulted when the signer is not the head's
// controller.
func (r *DeviceKeyRetirement) Verify(chain *ControlChain, record *DeviceKeyRecord) error {
	if !IsValidDeviceID(r.DeviceID) {
		return errors.New("device_id must be 32 lowercase hex characters")
	}
	if chain == nil || r.IdentityID != chain.IdentityID() {
		return errors.New("retirement is for another identity")
	}
	msg := DeviceKeyRetirementSigningBytes(r.IdentityID, r.ControlSeq, r.DeviceID, r.RetiredAt)
	if c, ok := chain.ControllerAt(r.ControlSeq); ok && r.ControlSeq == chain.Sequence() && c == r.SignerPubkey {
		return verifySigHex(r.SignerPubkey, msg, r.Signature)
	}
	if record == nil {
		return errors.New("no device record to check against")
	}
	if record.IdentityID != r.IdentityID || record.DeviceID != r.DeviceID {
		return errors.New("device record is for another device")
	}
	if record.SignerPubkey != r.SignerPubkey {
		return errors.New("signer is neither the controller nor the device")
	}
	if err := record.Verify(chain); err != nil {
		return err
	}
	return verifySigHex(r.SignerPubkey, msg, r.Signature)
}

// DeviceIdlePolicy is how long one device may go unused before its home hubs
// detach it. It is signed by the controller key only. MaxIdleDays 0 is
// never; the highest Sequence wins.
type DeviceIdlePolicy struct {
	IdentityID  string `json:"identity_id"`
	ControlSeq  uint64 `json:"control_seq"`
	DeviceID    string `json:"device_id"`
	MaxIdleDays uint32 `json:"max_idle_days"`
	Sequence    uint64 `json:"sequence"`
	IssuedAt    uint64 `json:"issued_at"`
	Signature   string `json:"signature"`
}

// DeviceIdlePolicySigningBytes is the signing input of a DeviceIdlePolicy
// (wavvon/device-idle/v2).
func DeviceIdlePolicySigningBytes(identityID string, controlSeq uint64, deviceID string, maxIdleDays uint32, sequence, issuedAt uint64) []byte {
	b := wbuf("wavvon/device-idle/v2\x00")
	b.str(identityID)
	b.u64(controlSeq)
	b.str(deviceID)
	b.u32(maxIdleDays)
	b.u64(sequence)
	b.u64(issuedAt)
	return b
}

// SigningBytes is DeviceIdlePolicySigningBytes of the policy.
func (p *DeviceIdlePolicy) SigningBytes() []byte {
	return DeviceIdlePolicySigningBytes(p.IdentityID, p.ControlSeq, p.DeviceID, p.MaxIdleDays, p.Sequence, p.IssuedAt)
}

// Verify checks the signature by the controller of its era, and that the
// policy is alive at the chain's head (signed in its era, or carried).
func (p *DeviceIdlePolicy) Verify(chain *ControlChain) error {
	if !IsValidDeviceID(p.DeviceID) {
		return errors.New("device_id must be 32 lowercase hex characters")
	}
	if chain == nil || p.IdentityID != chain.IdentityID() {
		return errors.New("idle policy is for another identity")
	}
	return chain.VerifySignedRecord(p.ControlSeq, p.SigningBytes(), p.Signature)
}

// RecordHash is the hash a transfer carries to keep the policy alive.
func (p *DeviceIdlePolicy) RecordHash() (string, error) {
	return SignedRecordHash(p.SigningBytes(), p.Signature)
}

func verifySigHex(pubkeyHex string, msg []byte, sigHex string) error {
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return errors.New("signature is not hex")
	}
	return verifySig(pubkeyHex, msg, sig)
}

// DMSlot is one wrap of the message key K, for one device, in an envelope v3.
type DMSlot struct {
	DeviceID string `json:"device_id"`
	// DHPubkeyHex is the ratchet public key of the pair session the slot was
	// sealed in.
	DHPubkeyHex  string `json:"dh_pubkey_hex"`
	MessageIndex uint32 `json:"message_index"`
	PrevCount    uint32 `json:"prev_count"`
	KeyCtHex     string `json:"key_ct_hex"`
}

// DMEnvelopeV3 is a 1:1 encrypted DM: the body once, K wrapped per device.
type DMEnvelopeV3 struct {
	V      uint32 `json:"v"`
	ConvID string `json:"conv_id"`
	// MessageID is chosen by the sender, a fresh UUID; it becomes the row id.
	MessageID string `json:"message_id"`
	// SenderPubkey is the sender's identity id (its roster pubkey).
	SenderPubkey   string `json:"sender_pubkey"`
	SenderDeviceID string `json:"sender_device_id"`
	// SignerCert chains the signing device subkey to the sender's identity; nil when
	// SenderPubkey signed.
	SignerCert   *SubkeyCert `json:"signer_cert,omitempty"`
	BodyNonceHex string      `json:"body_nonce_hex"`
	BodyCtHex    string      `json:"body_ct_hex"`
	Slots        []DMSlot    `json:"slots"`
	SignatureHex string      `json:"signature_hex"`
}

// SigningBytes is DMV3SigningBytes of the envelope.
func (e *DMEnvelopeV3) SigningBytes() []byte {
	return DMV3SigningBytes(e.ConvID, e.MessageID, e.SenderDeviceID, e.BodyNonceHex, e.BodyCtHex, e.Slots)
}

// DMV3SigningBytes is the signing input of an envelope v3
// (wavvon/dm-ciphertext/v3): the slots are signed sorted by device id,
// whatever order they are listed in.
func DMV3SigningBytes(convID, messageID, senderDeviceID, bodyNonceHex, bodyCtHex string, slots []DMSlot) []byte {
	sorted := append([]DMSlot(nil), slots...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].DeviceID < sorted[j].DeviceID })
	b := wbuf("wavvon/dm-ciphertext/v3\x00")
	b.str(convID)
	b.str(messageID)
	b.str(senderDeviceID)
	b.str(bodyNonceHex)
	b.str(bodyCtHex)
	b.u32(uint32(len(sorted)))
	for _, s := range sorted {
		b.str(s.DeviceID)
		b.str(s.DHPubkeyHex)
		b.u32(s.MessageIndex)
		b.u32(s.PrevCount)
		b.str(s.KeyCtHex)
	}
	return b
}

// HomeHubList is the list of an identity's home hubs, ordered by preference,
// signed by the controller key of era ControlSeq. An identity has none until
// the program (or its user) names them: nothing designates a hub by itself.
type HomeHubList struct {
	IdentityID string   `json:"identity_id"`
	ControlSeq uint64   `json:"control_seq"`
	Hubs       []string `json:"hubs"`
	IssuedAt   uint64   `json:"issued_at"`
	// Sequence is strictly increasing; a hub refuses one not above its own.
	Sequence  uint64 `json:"sequence"`
	Signature string `json:"signature"`
}

// HomeHubListSigningBytes is the signing input of a HomeHubList
// (wavvon/home-hub-list/v2).
func HomeHubListSigningBytes(identityID string, controlSeq uint64, hubs []string, issuedAt, sequence uint64) []byte {
	b := wbuf("wavvon/home-hub-list/v2\x00")
	b.str(identityID)
	b.u64(controlSeq)
	b.strs(hubs)
	b.u64(issuedAt)
	b.u64(sequence)
	return b
}

// SigningBytes is HomeHubListSigningBytes of the list.
func (l *HomeHubList) SigningBytes() []byte {
	return HomeHubListSigningBytes(l.IdentityID, l.ControlSeq, l.Hubs, l.IssuedAt, l.Sequence)
}

// RecordHash is the hash a control record carries to keep the list alive.
func (l *HomeHubList) RecordHash() (string, error) {
	return SignedRecordHash(l.SigningBytes(), l.Signature)
}

// RevocationEntry unlinks one device subkey, signed by the controller key of
// the head's era.
type RevocationEntry struct {
	IdentityID   string `json:"identity_id"`
	ControlSeq   uint64 `json:"control_seq"`
	SubkeyPubkey string `json:"subkey_pubkey"`
	RevokedAt    uint64 `json:"revoked_at"`
	Signature    string `json:"signature"`
}

// RevocationSigningBytes is the signing input of a RevocationEntry
// (wavvon/revocation/v2).
func RevocationSigningBytes(identityID string, controlSeq uint64, subkey string, revokedAt uint64) []byte {
	b := wbuf("wavvon/revocation/v2\x00")
	b.str(identityID)
	b.u64(controlSeq)
	b.str(subkey)
	b.u64(revokedAt)
	return b
}

// SigningBytes is RevocationSigningBytes of the entry.
func (e *RevocationEntry) SigningBytes() []byte {
	return RevocationSigningBytes(e.IdentityID, e.ControlSeq, e.SubkeyPubkey, e.RevokedAt)
}

// signer is a key that signs: the secret stays inside.
type signer struct{ key ed25519.PrivateKey }

func (s signer) public() string            { return hex.EncodeToString(s.key.Public().(ed25519.PublicKey)) }
func (s signer) signHex(msg []byte) string { return hex.EncodeToString(ed25519.Sign(s.key, msg)) }

func buildSubkeyCert(controller signer, identityID string, controlSeq uint64, subkey, label string, issuedAt uint64, fallbackHubs []string) SubkeyCert {
	c := SubkeyCert{IdentityID: identityID, ControlSeq: controlSeq, SubkeyPubkey: subkey, DeviceLabel: label, IssuedAt: issuedAt, FallbackHubs: fallbackHubs}
	c.Signature = controller.signHex(c.SigningBytes())
	return c
}

func buildDeviceKeyRecord(device signer, cert SubkeyCert, deviceID, dhPubkeyHex, label string, issuedAt uint64) DeviceKeyRecord {
	r := DeviceKeyRecord{
		IdentityID: cert.IdentityID, DeviceID: deviceID, SignerPubkey: device.public(),
		DHPubkeyHex: dhPubkeyHex, Label: label, IssuedAt: issuedAt, SignerCert: cert,
	}
	r.Signature = device.signHex(r.SigningBytes())
	return r
}

func buildDeviceRetirement(by signer, identityID string, controlSeq uint64, deviceID string, retiredAt uint64) DeviceKeyRetirement {
	return DeviceKeyRetirement{
		IdentityID: identityID, ControlSeq: controlSeq, DeviceID: deviceID, RetiredAt: retiredAt, SignerPubkey: by.public(),
		Signature: by.signHex(DeviceKeyRetirementSigningBytes(identityID, controlSeq, deviceID, retiredAt)),
	}
}

func buildDeviceIdlePolicy(controller signer, identityID string, controlSeq uint64, deviceID string, days uint32, sequence, issuedAt uint64) DeviceIdlePolicy {
	p := DeviceIdlePolicy{IdentityID: identityID, ControlSeq: controlSeq, DeviceID: deviceID, MaxIdleDays: days, Sequence: sequence, IssuedAt: issuedAt}
	p.Signature = controller.signHex(p.SigningBytes())
	return p
}

func buildHomeHubList(controller signer, identityID string, controlSeq uint64, hubs []string, issuedAt, sequence uint64) HomeHubList {
	l := HomeHubList{IdentityID: identityID, ControlSeq: controlSeq, Hubs: hubs, IssuedAt: issuedAt, Sequence: sequence}
	l.Signature = controller.signHex(l.SigningBytes())
	return l
}

func buildRevocation(controller signer, identityID string, controlSeq uint64, subkey string, revokedAt uint64) RevocationEntry {
	e := RevocationEntry{IdentityID: identityID, ControlSeq: controlSeq, SubkeyPubkey: subkey, RevokedAt: revokedAt}
	e.Signature = controller.signHex(e.SigningBytes())
	return e
}
