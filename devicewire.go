package wavvon

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
)

// The signed records of multi-device DMs (multi-device-dms.md section 3,
// multi-device-dms-plan.md section 2), the envelope v3 and the master-signed
// identity records the device layer publishes. Byte for byte as Wavvon-server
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
// device's subkey, and SignerCert chains that subkey to the master.
type DeviceKeyRecord struct {
	MasterPubkey string `json:"master_pubkey"`
	DeviceID     string `json:"device_id"`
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
func DeviceKeyRecordSigningBytes(master, deviceID, signer, dhPubkeyHex, label string, issuedAt uint64) []byte {
	b := wbuf("wavvon/device-dh-key/v1\x00")
	b.str(master)
	b.str(deviceID)
	b.str(signer)
	b.str(dhPubkeyHex)
	b.str(label)
	b.u64(issuedAt)
	return b
}

// Verify checks the record's shape, the cert against the master and the
// record against the cert's subkey. The cert's expiry and any revocation of
// the subkey are the caller's to apply.
func (r *DeviceKeyRecord) Verify() error {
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
	if r.SignerCert.MasterPubkey != r.MasterPubkey {
		return errors.New("signer_cert is for another master")
	}
	if r.SignerCert.SubkeyPubkey != r.SignerPubkey {
		return errors.New("signer_cert is for another subkey")
	}
	if err := r.SignerCert.Verify(); err != nil {
		return err
	}
	return verifySigHex(r.SignerPubkey, DeviceKeyRecordSigningBytes(r.MasterPubkey, r.DeviceID, r.SignerPubkey, r.DHPubkeyHex, r.Label, r.IssuedAt), r.Signature)
}

// verifiedAt is Verify plus the cert's expiry at now (0 skips the clock).
func (r *DeviceKeyRecord) verifiedAt(now uint64) bool {
	if r.Verify() != nil {
		return false
	}
	na := r.SignerCert.NotAfter
	return na == nil || now == 0 || *na > now
}

// DeviceKeyRetirement ends a device's DM key for good. It is signed by the
// master or by the retired device itself.
type DeviceKeyRetirement struct {
	MasterPubkey string `json:"master_pubkey"`
	DeviceID     string `json:"device_id"`
	RetiredAt    uint64 `json:"retired_at"`
	// SignerPubkey is the master, or the signer of the device's record.
	SignerPubkey string `json:"signer_pubkey"`
	Signature    string `json:"signature"`
}

// DeviceKeyRetirementSigningBytes is the signing input of a
// DeviceKeyRetirement (wavvon/device-retire/v1).
func DeviceKeyRetirementSigningBytes(master, deviceID string, retiredAt uint64) []byte {
	b := wbuf("wavvon/device-retire/v1\x00")
	b.str(master)
	b.str(deviceID)
	b.u64(retiredAt)
	return b
}

// Verify checks the signature. record is the retired device's record; it is
// only consulted when the signer is not the master.
func (r *DeviceKeyRetirement) Verify(record *DeviceKeyRecord) error {
	return verifyMasterOrDevice(r.MasterPubkey, r.DeviceID, r.SignerPubkey, record, DeviceKeyRetirementSigningBytes(r.MasterPubkey, r.DeviceID, r.RetiredAt), r.Signature)
}

// DeviceIdlePolicy is how long one device may go unused before its home hubs
// detach it. MaxIdleDays 0 is never; the highest Sequence wins.
type DeviceIdlePolicy struct {
	MasterPubkey string `json:"master_pubkey"`
	DeviceID     string `json:"device_id"`
	MaxIdleDays  uint32 `json:"max_idle_days"`
	Sequence     uint64 `json:"sequence"`
	IssuedAt     uint64 `json:"issued_at"`
	SignerPubkey string `json:"signer_pubkey"`
	Signature    string `json:"signature"`
}

// DeviceIdlePolicySigningBytes is the signing input of a DeviceIdlePolicy
// (wavvon/device-idle/v1).
func DeviceIdlePolicySigningBytes(master, deviceID string, maxIdleDays uint32, sequence, issuedAt uint64) []byte {
	b := wbuf("wavvon/device-idle/v1\x00")
	b.str(master)
	b.str(deviceID)
	b.u32(maxIdleDays)
	b.u64(sequence)
	b.u64(issuedAt)
	return b
}

// Verify checks the signature; see DeviceKeyRetirement.Verify.
func (p *DeviceIdlePolicy) Verify(record *DeviceKeyRecord) error {
	return verifyMasterOrDevice(p.MasterPubkey, p.DeviceID, p.SignerPubkey, record, DeviceIdlePolicySigningBytes(p.MasterPubkey, p.DeviceID, p.MaxIdleDays, p.Sequence, p.IssuedAt), p.Signature)
}

func verifyMasterOrDevice(master, deviceID, signer string, record *DeviceKeyRecord, msg []byte, sig string) error {
	if signer != master {
		if record == nil {
			return errors.New("no device record to check against")
		}
		if record.MasterPubkey != master || record.DeviceID != deviceID {
			return errors.New("device record is for another device")
		}
		if record.SignerPubkey != signer {
			return errors.New("signer is neither the master nor the device")
		}
		if err := record.Verify(); err != nil {
			return err
		}
	}
	return verifySigHex(signer, msg, sig)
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
	// SenderPubkey is the sender's canonical (roster) pubkey.
	SenderPubkey   string `json:"sender_pubkey"`
	SenderDeviceID string `json:"sender_device_id"`
	// SignerCert chains the signing key to the sender's master; nil when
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

// HomeHubList is the master-signed list of an identity's home hubs.
type HomeHubList struct {
	MasterPubkey string   `json:"master_pubkey"`
	Hubs         []string `json:"hubs"`
	IssuedAt     uint64   `json:"issued_at"`
	Sequence     uint64   `json:"sequence"`
	Signature    string   `json:"signature"`
}

// HomeHubListSigningBytes is the signing input of a HomeHubList
// (wavvon/home-hub-list/v1).
func HomeHubListSigningBytes(master string, hubs []string, issuedAt, sequence uint64) []byte {
	b := wbuf("wavvon/home-hub-list/v1\x00")
	b.str(master)
	b.strs(hubs)
	b.u64(issuedAt)
	b.u64(sequence)
	return b
}

// Verify checks the master's signature.
func (l *HomeHubList) Verify() error {
	return verifySigHex(l.MasterPubkey, HomeHubListSigningBytes(l.MasterPubkey, l.Hubs, l.IssuedAt, l.Sequence), l.Signature)
}

// RevocationEntry is a master's revocation of a device subkey.
type RevocationEntry struct {
	MasterPubkey string `json:"master_pubkey"`
	SubkeyPubkey string `json:"subkey_pubkey"`
	RevokedAt    uint64 `json:"revoked_at"`
	Signature    string `json:"signature"`
}

// RevocationSigningBytes is the signing input of a RevocationEntry
// (wavvon/revocation/v1).
func RevocationSigningBytes(master, subkey string, revokedAt uint64) []byte {
	b := wbuf("wavvon/revocation/v1\x00")
	b.str(master)
	b.str(subkey)
	b.u64(revokedAt)
	return b
}

func signHex(key ed25519.PrivateKey, msg []byte) string {
	return hex.EncodeToString(ed25519.Sign(key, msg))
}

func pubHex(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

func buildSubkeyCert(master ed25519.PrivateKey, subkey, label string, issuedAt uint64, fallbackHubs []string) SubkeyCert {
	c := SubkeyCert{MasterPubkey: pubHex(master), SubkeyPubkey: subkey, DeviceLabel: label, IssuedAt: issuedAt, FallbackHubs: fallbackHubs}
	c.Signature = signHex(master, SubkeyCertSigningBytes(c.MasterPubkey, subkey, label, issuedAt, nil, fallbackHubs))
	return c
}

func buildDeviceKeyRecord(signer ed25519.PrivateKey, cert SubkeyCert, deviceID, dhPubkeyHex, label string, issuedAt uint64) DeviceKeyRecord {
	r := DeviceKeyRecord{
		MasterPubkey: cert.MasterPubkey, DeviceID: deviceID, SignerPubkey: pubHex(signer),
		DHPubkeyHex: dhPubkeyHex, Label: label, IssuedAt: issuedAt, SignerCert: cert,
	}
	r.Signature = signHex(signer, DeviceKeyRecordSigningBytes(r.MasterPubkey, deviceID, r.SignerPubkey, dhPubkeyHex, label, issuedAt))
	return r
}

func buildDeviceRetirement(signer ed25519.PrivateKey, master, deviceID string, retiredAt uint64) DeviceKeyRetirement {
	return DeviceKeyRetirement{
		MasterPubkey: master, DeviceID: deviceID, RetiredAt: retiredAt, SignerPubkey: pubHex(signer),
		Signature: signHex(signer, DeviceKeyRetirementSigningBytes(master, deviceID, retiredAt)),
	}
}

func buildDeviceIdlePolicy(signer ed25519.PrivateKey, master, deviceID string, days uint32, sequence, issuedAt uint64) DeviceIdlePolicy {
	return DeviceIdlePolicy{
		MasterPubkey: master, DeviceID: deviceID, MaxIdleDays: days, Sequence: sequence, IssuedAt: issuedAt,
		SignerPubkey: pubHex(signer),
		Signature:    signHex(signer, DeviceIdlePolicySigningBytes(master, deviceID, days, sequence, issuedAt)),
	}
}

func buildHomeHubList(master ed25519.PrivateKey, hubs []string, issuedAt, sequence uint64) HomeHubList {
	l := HomeHubList{MasterPubkey: pubHex(master), Hubs: hubs, IssuedAt: issuedAt, Sequence: sequence}
	l.Signature = signHex(master, HomeHubListSigningBytes(l.MasterPubkey, hubs, issuedAt, sequence))
	return l
}

func buildRevocation(master ed25519.PrivateKey, subkey string, revokedAt uint64) RevocationEntry {
	e := RevocationEntry{MasterPubkey: pubHex(master), SubkeyPubkey: subkey, RevokedAt: revokedAt}
	e.Signature = signHex(master, RevocationSigningBytes(e.MasterPubkey, subkey, revokedAt))
	return e
}
