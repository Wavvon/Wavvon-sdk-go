package wavvon

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func ratchetPair(t *testing.T) (alice, bob *drSession) {
	t.Helper()
	a, b := key32{0x11}, key32{0x22}
	alice, err := newDRInitiator(a, x25519Pub(b), "c", randomKey())
	if err != nil {
		t.Fatal(err)
	}
	bob, err = newDRResponder(b, x25519Pub(a), "c", alice.DHSPub, randomKey())
	if err != nil {
		t.Fatal(err)
	}
	return alice, bob
}

type sentMsg struct {
	dh        string
	idx, prev uint32
	ct        []byte
}

func sealN(t *testing.T, s *drSession, text string) sentMsg {
	t.Helper()
	dh := s.DHSPub
	ct, idx, prev, err := s.seal([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return sentMsg{dh, idx, prev, ct}
}

func TestRatchetRoundTripsOutOfOrderAndAcrossAReply(t *testing.T) {
	alice, bob := ratchetPair(t)
	sent := []sentMsg{sealN(t, alice, "m0"), sealN(t, alice, "m1"), sealN(t, alice, "m2")}
	for _, i := range []int{2, 0, 1} {
		m := sent[i]
		got, err := bob.open(m.dh, m.idx, m.prev, m.ct)
		if err != nil || string(got) != "m"+string(rune('0'+i)) {
			t.Fatalf("message %d: %q, %v", i, got, err)
		}
	}
	reply := sealN(t, bob, "reply")
	if got, err := alice.open(reply.dh, reply.idx, reply.prev, reply.ct); err != nil || string(got) != "reply" {
		t.Fatalf("reply: %q, %v", got, err)
	}
	again := sealN(t, alice, "again")
	if again.dh == sent[0].dh {
		t.Fatal("alice kept her ratchet key after a reply")
	}
	if got, err := bob.open(again.dh, again.idx, again.prev, again.ct); err != nil || string(got) != "again" {
		t.Fatalf("after the step: %q, %v", got, err)
	}
}

func TestRatchetRefusesReplayAndTamperAndHugeGaps(t *testing.T) {
	alice, bob := ratchetPair(t)
	m := sealN(t, alice, "once")
	before := bob.clone()
	if _, err := bob.open(m.dh, m.idx, m.prev, m.ct); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.clone().open(m.dh, m.idx, m.prev, m.ct); !errors.Is(err, ErrDMDecryptionFailed) {
		t.Fatalf("replay: %v", err)
	}
	bad := bytes.Clone(m.ct)
	bad[0] ^= 1
	if _, err := before.open(m.dh, m.idx, m.prev, bad); !errors.Is(err, ErrDMDecryptionFailed) {
		t.Fatalf("tamper: %v", err)
	}
	_, fresh := ratchetPair(t)
	if _, err := fresh.open(alice.DHSPub, 5000, 0, make([]byte, 32)); !errors.Is(err, ErrDMTooManySkipped) {
		t.Fatalf("gap: %v", err)
	}
}

func TestEnvelopeNotSignedByItsNamedSenderIsRefused(t *testing.T) {
	bare, err := IdentityFromSeed(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	env := DMEnvelopeV3{
		V: 3, ConvID: "c", MessageID: "m", SenderPubkey: bare.PublicKey, SenderDeviceID: strings.Repeat("0", 32),
		BodyNonceHex: "aa", BodyCtHex: "bb", Slots: []DMSlot{{DeviceID: strings.Repeat("1", 32), DHPubkeyHex: "cc", KeyCtHex: "dd"}},
	}
	env.SignatureHex = hex.EncodeToString(bare.Sign(env.SigningBytes()))
	if signer, err := verifyEnvelope("c", &env, bare.PublicKey, nil); err != nil || signer != bare.PublicKey {
		t.Fatalf("signed by the sender: %s %v", signer, err)
	}

	id, err := CreateProgramIdentity(ProgramIdentityOptions{DeviceLabel: "bot"})
	if err != nil {
		t.Fatal(err)
	}
	env.SenderPubkey = id.IdentityID()
	env.SignerCert = id.Cert()
	env.SignatureHex = hex.EncodeToString(id.Sign(env.SigningBytes()))
	if signer, err := verifyEnvelope("c", &env, id.IdentityID(), id.Chain()); err != nil || signer != id.PublicKey {
		t.Fatalf("through the cert: %s %v", signer, err)
	}
	if _, err := verifyEnvelope("c", &env, id.IdentityID(), nil); !errors.Is(err, ErrDMNotSignedBySender) {
		t.Fatalf("a cert with no chain to check it against: %v", err)
	}
	stranger, _ := CreateProgramIdentity(ProgramIdentityOptions{})
	if _, err := verifyEnvelope("c", &env, id.IdentityID(), stranger.Chain()); !errors.Is(err, ErrDMNotSignedBySender) {
		t.Fatalf("a cert under another identity's chain: %v", err)
	}
	if _, err := verifyEnvelope("other-conv", &env, id.IdentityID(), id.Chain()); !errors.Is(err, ErrDMNotSignedBySender) {
		t.Fatalf("other conversation: %v", err)
	}
	if _, err := verifyEnvelope("c", &env, "someone-else", id.Chain()); !errors.Is(err, ErrDMNotSignedBySender) {
		t.Fatalf("other sender: %v", err)
	}
	env.Slots[0].MessageIndex = 1
	if _, err := verifyEnvelope("c", &env, id.IdentityID(), id.Chain()); !errors.Is(err, ErrDMNotSignedBySender) {
		t.Fatalf("changed slot: %v", err)
	}
}

func TestMemoryStoreCopiesAndForgets(t *testing.T) {
	s := &MemoryStore{}
	if v, err := s.Get("k"); v != nil || err != nil {
		t.Fatalf("absent key: %v, %v", v, err)
	}
	in := []byte("v")
	_ = s.Put("k", in)
	in[0] = 'x'
	if v, _ := s.Get("k"); string(v) != "v" {
		t.Fatalf("store kept the caller's slice: %q", v)
	}
	_ = s.Delete("k")
	if v, _ := s.Get("k"); v != nil {
		t.Fatal("deleted key still there")
	}
}
