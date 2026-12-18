package wavvon

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sort"
)

// The signing bytes of the DM envelopes and the identity records
// (wire-format.md). Each is pinned by a vector in Wavvon-server's
// wire-vectors.json.

type wbuf []byte

func (b *wbuf) u32(v uint32) { *b = binary.LittleEndian.AppendUint32(*b, v) }
func (b *wbuf) u64(v uint64) { *b = binary.LittleEndian.AppendUint64(*b, v) }
func (b *wbuf) str(s string) { b.u32(uint32(len(s))); *b = append(*b, s...) }
func (b *wbuf) strs(v []string) {
	b.u32(uint32(len(v)))
	for _, s := range v {
		b.str(s)
	}
}

// FederatedPlaintextDMSigningBytes is the v1 signing input of a plaintext DM.
func FederatedPlaintextDMSigningBytes(convID, convType, content string) []byte {
	b := wbuf("wavvon/federated-dm/v1\x00")
	b.str(convID)
	b.str(convType)
	b.str(content)
	return b
}

// FederatedPlaintextDMV2SigningBytes is the v2 signing input of a plaintext
// DM: it also covers the message id, the timestamp and the member set (sorted,
// de-duplicated).
func FederatedPlaintextDMV2SigningBytes(convID, convType, content, messageID string, createdAt uint64, members []string) []byte {
	sorted := append([]string(nil), members...)
	sort.Strings(sorted)
	uniq := sorted[:0]
	for i, m := range sorted {
		if i == 0 || m != sorted[i-1] {
			uniq = append(uniq, m)
		}
	}
	b := wbuf("wavvon/federated-dm/v2\x00")
	b.str(convID)
	b.str(convType)
	b.str(content)
	b.str(messageID)
	b.u64(createdAt)
	b.strs(uniq)
	return b
}

// SubkeyCert is a master key's certificate for a device subkey.
type SubkeyCert struct {
	MasterPubkey string  `json:"master_pubkey"`
	SubkeyPubkey string  `json:"subkey_pubkey"`
	DeviceLabel  string  `json:"device_label"`
	IssuedAt     uint64  `json:"issued_at"`
	NotAfter     *uint64 `json:"not_after"`
	// FallbackHubs is omitted when empty: the hub reads a missing list as
	// empty but refuses null.
	FallbackHubs []string `json:"fallback_hubs,omitempty"`
	Signature    string   `json:"signature"`
}

// SubkeyCertSigningBytes is the signing input of a SubkeyCert.
func SubkeyCertSigningBytes(master, subkey, label string, issuedAt uint64, notAfter *uint64, fallbackHubs []string) []byte {
	b := wbuf("wavvon/subkey-cert/v1\x00")
	b.str(master)
	b.str(subkey)
	b.str(label)
	b.u64(issuedAt)
	if notAfter != nil {
		b = append(b, 1)
		b.u64(*notAfter)
	} else {
		b = append(b, 0)
	}
	b.strs(fallbackHubs)
	return b
}

// Verify checks that the master key signed the certificate.
func (c *SubkeyCert) Verify() error {
	msg := SubkeyCertSigningBytes(c.MasterPubkey, c.SubkeyPubkey, c.DeviceLabel, c.IssuedAt, c.NotAfter, c.FallbackHubs)
	sig, err := hex.DecodeString(c.Signature)
	if err != nil {
		return errors.New("signature is not hex")
	}
	return verifySig(c.MasterPubkey, msg, sig)
}

func verifySig(pubkeyHex string, msg, sig []byte) error {
	pub, err := hex.DecodeString(pubkeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("public key is not 32 bytes of hex")
	}
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("signature verification failed")
	}
	return nil
}
