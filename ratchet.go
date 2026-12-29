package wavvon

import (
	"encoding/hex"
	"strconv"
)

// The double ratchet of one pair of devices in one conversation
// (multi-device-dms.md section 4): the receive algorithm of e2e-encryption.md
// with its skip cache. The state is persisted as JSON in the desktop
// client's shape.

type drSession struct {
	RK        string            `json:"rk"`
	CKS       *string           `json:"cks"`
	CKR       *string           `json:"ckr"`
	NS        uint32            `json:"ns"`
	NR        uint32            `json:"nr"`
	PN        uint32            `json:"pn"`
	DHSPriv   string            `json:"dhs_priv"`
	DHSPub    string            `json:"dhs_pub"`
	DHR       *string           `json:"dhr"`
	MKSkipped map[string]string `json:"mkskipped"`
}

func hexp(k key32) *string { s := hex.EncodeToString(k[:]); return &s }

func h32(s string) (key32, error) {
	k, ok := hex32(s)
	if !ok {
		return key32{}, dmErr(ErrDMMalformed, "expected 32 bytes of hex")
	}
	return k, nil
}

func cryptoErr(err error) error { return dmErr(ErrDMMalformed, err.Error()) }

func newDRInitiator(myStatic, theirStatic key32, conv string, eph key32) (*drSession, error) {
	in, err := drInitiatorInit(myStatic, theirStatic, conv, eph)
	if err != nil {
		return nil, cryptoErr(err)
	}
	return &drSession{
		RK: hex.EncodeToString(in.rk[:]), CKS: hexp(in.cks),
		DHSPriv: hex.EncodeToString(eph[:]), DHSPub: hex.EncodeToString(in.ephPub[:]),
		MKSkipped: map[string]string{},
	}, nil
}

func newDRResponder(myStatic, theirStatic key32, conv, incomingDHR string, eph key32) (*drSession, error) {
	inc, err := h32(incomingDHR)
	if err != nil {
		return nil, err
	}
	in, err := drResponderInit(myStatic, theirStatic, conv, inc, eph)
	if err != nil {
		return nil, cryptoErr(err)
	}
	dhr := incomingDHR
	return &drSession{
		RK: hex.EncodeToString(in.rk[:]), CKS: hexp(in.cks), CKR: hexp(in.ckr),
		DHSPriv: hex.EncodeToString(eph[:]), DHSPub: hex.EncodeToString(in.ephPub[:]),
		DHR: &dhr, MKSkipped: map[string]string{},
	}, nil
}

// seal seals plaintext, advancing the sending chain; it returns the
// ciphertext, message_index and prev_count.
func (s *drSession) seal(plaintext []byte) ([]byte, uint32, uint32, error) {
	if s.CKS == nil {
		return nil, 0, 0, dmErr(ErrDMNoSession, "")
	}
	cks, err := h32(*s.CKS)
	if err != nil {
		return nil, 0, 0, err
	}
	mk, next := drKDFCK(cks)
	ct := drMessageSeal(mk, plaintext)
	index, prev := s.NS, s.PN
	s.CKS = hexp(next)
	s.NS++
	return ct, index, prev, nil
}

// open is the receive algorithm of e2e-encryption.md "1:1 DM Encryption - v2":
// skipped-key cache, DH-ratchet step on a new remote key, chain advance. The
// caller works on a copy and keeps it only on success.
func (s *drSession) open(dhPub string, index, prev uint32, ct []byte) ([]byte, error) {
	opened := func(mk key32) ([]byte, error) {
		out, err := drMessageOpen(mk, ct)
		if err != nil {
			return nil, dmErr(ErrDMDecryptionFailed, "")
		}
		return out, nil
	}
	if mkHex, ok := s.MKSkipped[dhPub+":"+strconv.FormatUint(uint64(index), 10)]; ok {
		delete(s.MKSkipped, dhPub+":"+strconv.FormatUint(uint64(index), 10))
		mk, err := h32(mkHex)
		if err != nil {
			return nil, err
		}
		return opened(mk)
	}
	if s.DHR == nil || *s.DHR != dhPub {
		if s.CKR != nil {
			old := ""
			if s.DHR != nil {
				old = *s.DHR
			}
			ckr, err := h32(*s.CKR)
			if err != nil {
				return nil, err
			}
			if _, err := s.skip(old, ckr, s.NR, prev); err != nil {
				return nil, err
			}
		}
		their, err := h32(dhPub)
		if err != nil {
			return nil, err
		}
		rk, err := h32(s.RK)
		if err != nil {
			return nil, err
		}
		mySecret, err := h32(s.DHSPriv)
		if err != nil {
			return nil, err
		}
		d1, err := x25519(mySecret, their)
		if err != nil {
			return nil, cryptoErr(err)
		}
		rk, ckr := drKDFRK(rk, d1)
		newPriv := randomKey()
		d2, err := x25519(newPriv, their)
		if err != nil {
			return nil, cryptoErr(err)
		}
		rk, cks := drKDFRK(rk, d2)
		pub := x25519Pub(newPriv)
		s.RK = hex.EncodeToString(rk[:])
		s.CKS = hexp(cks)
		s.PN = s.NS
		s.NS = 0
		s.NR = 0
		d := dhPub
		s.DHR = &d
		s.CKR = hexp(ckr)
		s.DHSPriv = hex.EncodeToString(newPriv[:])
		s.DHSPub = hex.EncodeToString(pub[:])
	}
	if s.CKR == nil {
		return nil, dmErr(ErrDMNoSession, "")
	}
	ckr, err := h32(*s.CKR)
	if err != nil {
		return nil, err
	}
	ckr, err = s.skip(dhPub, ckr, s.NR, index)
	if err != nil {
		return nil, err
	}
	mk, next := drKDFCK(ckr)
	plain, err := opened(mk)
	if err != nil {
		return nil, err
	}
	s.CKR = hexp(next)
	s.NR = index + 1
	return plain, nil
}

// skip caches the message keys of chain dh from `from` up to (not including)
// `to` and returns the chain key at `to`.
func (s *drSession) skip(dh string, ck key32, from, to uint32) (key32, error) {
	var gap int
	if to > from {
		gap = int(to - from)
	}
	if len(s.MKSkipped)+gap > maxSkip {
		return key32{}, dmErr(ErrDMTooManySkipped, "")
	}
	if s.MKSkipped == nil {
		s.MKSkipped = map[string]string{}
	}
	for n := from; n < to; n++ {
		mk, next := drKDFCK(ck)
		s.MKSkipped[dh+":"+strconv.FormatUint(uint64(n), 10)] = hex.EncodeToString(mk[:])
		ck = next
	}
	return ck, nil
}

func hex32(s string) (key32, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return key32{}, false
	}
	return key32(b), true
}

// clone is a deep copy: an attempt to open works on a copy that is kept only
// on success.
func (s *drSession) clone() *drSession {
	c := *s
	c.MKSkipped = make(map[string]string, len(s.MKSkipped))
	for k, v := range s.MKSkipped {
		c.MKSkipped[k] = v
	}
	return &c
}
