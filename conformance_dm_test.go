package wavvon

// Asserts every DM and voice vector of Wavvon-server's wire-vectors.json
// (sdk-dm.md section 5, sdk-voice.md section 2) and the identity records the
// device layer signs (identity-control.md section 8): the signing bytes and
// signatures, and the encryption itself. The control chain and recovery
// vectors are in conformance_control_test.go.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func (v vector) strs(path ...string) []string {
	var cur any = map[string]any(v)
	for _, p := range path {
		cur = cur.(map[string]any)[p]
	}
	out := []string{}
	for _, x := range cur.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func (v vector) u(path ...string) uint64 {
	n, err := strconv.ParseUint(v.s(path...), 10, 64)
	if err != nil {
		panic(err)
	}
	return n
}

func mustHex32(t *testing.T, s string) key32 {
	t.Helper()
	k, ok := hex32(s)
	if !ok {
		t.Fatalf("not 32 bytes of hex: %q", s)
	}
	return k
}

func (v vector) k(t *testing.T, path ...string) key32 { return mustHex32(t, v.s(path...)) }

func same(t *testing.T, what string, got []byte, want string) {
	t.Helper()
	if hex.EncodeToString(got) != want {
		t.Fatalf("%s:\n got  %x\n want %s", what, got, want)
	}
}

func signs(t *testing.T, v vector, signing []byte) {
	t.Helper()
	same(t, "signing bytes", signing, v.s("signing_bytes"))
	id, err := IdentityFromHexSeed(v.s("inputs", "signer_seed"))
	if err != nil {
		t.Fatal(err)
	}
	same(t, "signature", id.Sign(signing), v.s("signature"))
}

func (v vector) cert(t *testing.T) SubkeyCert {
	t.Helper()
	in := v["inputs"].(map[string]any)
	if in["not_after"] != nil {
		t.Fatal("vector has an expiry; this test covers none")
	}
	return SubkeyCert{
		IdentityID: v.s("inputs", "identity_id"), ControlSeq: v.u("inputs", "control_seq"),
		SubkeyPubkey: v.s("inputs", "subkey_pubkey"), DeviceLabel: v.s("inputs", "device_label"),
		IssuedAt: v.u("inputs", "issued_at"), FallbackHubs: v.strs("inputs", "fallback_hubs"), Signature: v.s("signature"),
	}
}

func keyOf(t *testing.T, seedHex string) signer {
	t.Helper()
	return signer{ed25519.NewKeyFromSeed(unhex(t, seedHex))}
}

func TestConformanceDMAndVoice(t *testing.T) {
	vec := loadVectors(t)
	chains := vectorChains(t, vec)
	genesisOnly, afterTransfer := chains[0], chains[1]

	t.Run("federated_plaintext_dm", func(t *testing.T) {
		v := vec("federated_plaintext_dm")
		signs(t, v, FederatedPlaintextDMSigningBytes(v.s("inputs", "conversation_id"), v.s("inputs", "kind"), v.s("inputs", "content")))
	})

	t.Run("federated_plaintext_dm_v2", func(t *testing.T) {
		v := vec("federated_plaintext_dm_v2")
		signs(t, v, FederatedPlaintextDMV2SigningBytes(v.s("inputs", "conversation_id"), v.s("inputs", "kind"), v.s("inputs", "content"), v.s("inputs", "message_id"), v.u("inputs", "created_at"), v.strs("inputs", "members")))
	})

	t.Run("subkey_cert", func(t *testing.T) {
		v := vec("subkey_cert")
		cert := v.cert(t)
		signs(t, v, SubkeyCertSigningBytes(cert.IdentityID, cert.ControlSeq, cert.SubkeyPubkey, cert.DeviceLabel, cert.IssuedAt, nil, cert.FallbackHubs))
		built := buildSubkeyCert(keyOf(t, v.s("inputs", "signer_seed")), cert.IdentityID, cert.ControlSeq, cert.SubkeyPubkey, cert.DeviceLabel, cert.IssuedAt, nil)
		if built.Signature != cert.Signature {
			t.Fatalf("built %+v", built)
		}
		if err := genesisOnly.VerifyCert(&cert); err != nil {
			t.Fatal(err)
		}
		// The transfer carries the subkey, so the era-0 cert stays live.
		if err := afterTransfer.VerifyCert(&cert); err != nil {
			t.Fatalf("a carried cert: %v", err)
		}
		changed := cert
		changed.DeviceLabel = "other"
		if genesisOnly.VerifyCert(&changed) == nil {
			t.Fatal("a changed cert verified")
		}
		other := cert
		other.ControlSeq = 1
		if afterTransfer.VerifyCert(&other) == nil {
			t.Fatal("a cert verified under another era's controller")
		}
	})

	t.Run("home_hub_list", func(t *testing.T) {
		v := vec("home_hub_list")
		id, seq := v.s("inputs", "identity_id"), v.u("inputs", "control_seq")
		hubs := v.strs("inputs", "hubs")
		signs(t, v, HomeHubListSigningBytes(id, seq, hubs, v.u("inputs", "issued_at"), v.u("inputs", "sequence")))
		l := buildHomeHubList(keyOf(t, v.s("inputs", "signer_seed")), id, seq, hubs, v.u("inputs", "issued_at"), v.u("inputs", "sequence"))
		if l.Signature != v.s("signature") || afterTransfer.VerifyHomeHubList(&l) != nil {
			t.Fatalf("built %+v", l)
		}
		if genesisOnly.VerifyHomeHubList(&l) == nil {
			t.Fatal("a list from an era the chain does not have verified")
		}
	})

	t.Run("revocation", func(t *testing.T) {
		v := vec("revocation")
		id, seq := v.s("inputs", "identity_id"), v.u("inputs", "control_seq")
		signs(t, v, RevocationSigningBytes(id, seq, v.s("inputs", "subkey_pubkey"), v.u("inputs", "revoked_at")))
		e := buildRevocation(keyOf(t, v.s("inputs", "signer_seed")), id, seq, v.s("inputs", "subkey_pubkey"), v.u("inputs", "revoked_at"))
		if e.Signature != v.s("signature") || afterTransfer.VerifyRevocation(&e) != nil {
			t.Fatalf("built %+v", e)
		}
		if chains[2].VerifyRevocation(&e) == nil {
			t.Fatal("a revocation from an older era verified")
		}
	})

	var record DeviceKeyRecord
	t.Run("device_dh_key", func(t *testing.T) {
		v := vec("device_dh_key")
		if v.s("inputs", "signer_cert") != "subkey_cert" {
			t.Fatal("the record's cert is no longer the subkey_cert vector")
		}
		cert := vec("subkey_cert").cert(t)
		signs(t, v, DeviceKeyRecordSigningBytes(v.s("inputs", "identity_id"), v.s("inputs", "device_id"), v.s("inputs", "signer_pubkey"), v.s("inputs", "dh_pubkey"), v.s("inputs", "label"), v.u("inputs", "issued_at")))
		record = buildDeviceKeyRecord(keyOf(t, v.s("inputs", "signer_seed")), cert, v.s("inputs", "device_id"), v.s("inputs", "dh_pubkey"), v.s("inputs", "label"), v.u("inputs", "issued_at"))
		if record.Signature != v.s("signature") || record.SignerPubkey != v.s("inputs", "signer_pubkey") {
			t.Fatalf("built %+v", record)
		}
		if err := record.Verify(genesisOnly); err != nil {
			t.Fatal(err)
		}
		if err := record.Verify(chains[2]); err == nil {
			t.Fatal("a record of a device a recovery unlinked verified")
		}
		bad := record
		bad.DHPubkeyHex = strings.Repeat("ab", 32)
		if bad.Verify(genesisOnly) == nil {
			t.Fatal("a record with another key verified")
		}
		bad = record
		bad.SignerCert.SubkeyPubkey = v.s("inputs", "identity_id")
		if bad.Verify(genesisOnly) == nil {
			t.Fatal("a record whose cert names another subkey verified")
		}
	})

	t.Run("device_retire", func(t *testing.T) {
		v := vec("device_retire")
		id, seq, dev, at := v.s("inputs", "identity_id"), v.u("inputs", "control_seq"), v.s("inputs", "device_id"), v.u("inputs", "retired_at")
		signs(t, v, DeviceKeyRetirementSigningBytes(id, seq, dev, at))
		byMaster := buildDeviceRetirement(keyOf(t, v.s("inputs", "signer_seed")), id, seq, dev, at)
		byDevice := buildDeviceRetirement(keyOf(t, v.s("inputs", "device_signer_seed")), id, seq, dev, at)
		if byMaster.Signature != v.s("signature") || byDevice.Signature != v.s("signature_by_device") {
			t.Fatal("signatures differ")
		}
		if byMaster.Verify(afterTransfer, nil) != nil || byDevice.Verify(afterTransfer, &record) != nil {
			t.Fatal("a valid retirement did not verify")
		}
		if byDevice.Verify(afterTransfer, nil) == nil {
			t.Fatal("a device retirement verified without the device's record")
		}
		if byMaster.Verify(genesisOnly, nil) == nil {
			t.Fatal("a retirement verified under a chain without its era")
		}
	})

	t.Run("device_idle", func(t *testing.T) {
		v := vec("device_idle")
		id, seq, dev := v.s("inputs", "identity_id"), v.u("inputs", "control_seq"), v.s("inputs", "device_id")
		days, n, at := uint32(v.u("inputs", "max_idle_days")), v.u("inputs", "sequence"), v.u("inputs", "issued_at")
		signs(t, v, DeviceIdlePolicySigningBytes(id, seq, dev, days, n, at))
		p := buildDeviceIdlePolicy(keyOf(t, v.s("inputs", "signer_seed")), id, seq, dev, days, n, at)
		if p.Signature != v.s("signature") {
			t.Fatal("signature differs")
		}
		if p.Verify(genesisOnly) != nil {
			t.Fatal("the policy does not verify in its era")
		}
		// The transfer carries it by hash, so it stays live.
		if err := p.Verify(afterTransfer); err != nil {
			t.Fatalf("a carried policy: %v", err)
		}
		if p.Verify(chains[2]) == nil {
			t.Fatal("a policy a recovery did not carry verified")
		}
		p.MaxIdleDays = 0
		if p.Verify(genesisOnly) == nil {
			t.Fatal("a changed policy verified")
		}
	})

	t.Run("dr_session_v3", func(t *testing.T) {
		v := vec("dr_session_v3")
		aSec, bSec := v.k(t, "inputs", "alice_device_scalar"), v.k(t, "inputs", "bob_device_scalar")
		aEph, bEph := v.k(t, "inputs", "alice_eph_secret"), v.k(t, "inputs", "bob_eph_secret")
		conv := v.s("inputs", "conversation_id")
		rk0, _ := drRootKey(aSec, x25519Pub(bSec), conv)
		same(t, "rk0", rk0[:], v.s("rk0"))
		alice, err := drInitiatorInit(aSec, x25519Pub(bSec), conv, aEph)
		if err != nil {
			t.Fatal(err)
		}
		same(t, "alice_eph_pub", alice.ephPub[:], v.s("alice_eph_pub"))
		same(t, "alice_rk", alice.rk[:], v.s("alice_rk"))
		same(t, "alice_cks", alice.cks[:], v.s("alice_cks"))
		mk, next := drKDFCK(alice.cks)
		same(t, "message_key", mk[:], v.s("message_key"))
		n := drNonce(mk)
		same(t, "nonce", n[:], v.s("nonce"))
		same(t, "next_cks", next[:], v.s("next_cks"))
		ct := drMessageSeal(mk, []byte(v.s("inputs", "plaintext")))
		same(t, "ciphertext", ct, v.s("ciphertext"))

		bob, err := drResponderInit(bSec, x25519Pub(aSec), conv, alice.ephPub, bEph)
		if err != nil {
			t.Fatal(err)
		}
		same(t, "bob_rk", bob.rk[:], v.s("bob_rk"))
		same(t, "bob_ckr", bob.ckr[:], v.s("bob_ckr"))
		same(t, "bob_cks", bob.cks[:], v.s("bob_cks"))
		same(t, "bob_eph_pub", bob.ephPub[:], v.s("bob_eph_pub"))
		bmk, _ := drKDFCK(bob.ckr)
		if out, err := drMessageOpen(bmk, ct); err != nil || string(out) != v.s("inputs", "plaintext") {
			t.Fatalf("bob opens message 0: %q, %v", out, err)
		}

		rmk, _ := drKDFCK(bob.cks)
		same(t, "reply_message_key", rmk[:], v.s("reply_message_key"))
		reply := drMessageSeal(rmk, []byte(v.s("inputs", "reply_plaintext")))
		same(t, "reply_ciphertext", reply, v.s("reply_ciphertext"))
		d, _ := x25519(aEph, bob.ephPub)
		stepRK, stepCKR := drKDFRK(alice.rk, d)
		same(t, "reply_step_rk", stepRK[:], v.s("reply_step_rk"))
		same(t, "reply_step_ckr", stepCKR[:], v.s("reply_step_ckr"))
		amk, _ := drKDFCK(stepCKR)
		if out, err := drMessageOpen(amk, reply); err != nil || string(out) != v.s("inputs", "reply_plaintext") {
			t.Fatalf("alice opens the reply: %q, %v", out, err)
		}
	})

	t.Run("dm_envelope_v3", func(t *testing.T) {
		v := vec("dm_envelope_v3")
		conv, msgID := v.s("inputs", "conversation_id"), v.s("inputs", "message_id")
		k := v.k(t, "inputs", "message_key")
		nonce := [12]byte(unhex(t, v.s("inputs", "body_nonce")))
		body := dmV3BodySeal(k, nonce, conv, msgID, []byte(v.s("inputs", "plaintext")))
		same(t, "body_ciphertext", body, v.s("body_ciphertext"))
		if out, err := dmV3BodyOpen(k, nonce[:], conv, msgID, body); err != nil || string(out) != v.s("inputs", "plaintext") {
			t.Fatalf("open: %q, %v", out, err)
		}
		if _, err := dmV3BodyOpen(k, nonce[:], conv, "another-id", body); err == nil {
			t.Fatal("a body opened under another message id")
		}
		wantCts := v["slot_key_ciphertexts"].([]any)
		var slots []DMSlot
		for i, raw := range v["inputs"].(map[string]any)["slots"].([]any) {
			s := vector(raw.(map[string]any))
			mk := mustHex32(t, s.s("message_key"))
			keyCt := drMessageSeal(mk, k[:])
			same(t, "slot key_ct", keyCt, wantCts[i].(string))
			if out, err := drMessageOpen(mk, keyCt); err != nil || !bytes.Equal(out, k[:]) {
				t.Fatalf("slot open: %v", err)
			}
			slots = append(slots, DMSlot{
				DeviceID: s.s("device_id"), DHPubkeyHex: s.s("dh_pubkey"),
				MessageIndex: uint32(s.u("message_index")), PrevCount: uint32(s.u("prev_count")), KeyCtHex: hex.EncodeToString(keyCt),
			})
		}
		env := DMEnvelopeV3{
			V: 3, ConvID: conv, MessageID: msgID, SenderDeviceID: v.s("inputs", "sender_device_id"),
			BodyNonceHex: hex.EncodeToString(nonce[:]), BodyCtHex: hex.EncodeToString(body), Slots: slots,
		}
		signs(t, v, env.SigningBytes())
		slices.Reverse(env.Slots)
		same(t, "signing bytes, slots in another order", env.SigningBytes(), v.s("signing_bytes"))
	})

	t.Run("voice_key_wrap_v2", func(t *testing.T) {
		v := vec("voice_key_wrap_v2")
		sender, recipient := v.k(t, "inputs", "sender_device_scalar"), v.k(t, "inputs", "recipient_device_scalar")
		key, salt := v.k(t, "inputs", "sender_key"), [4]byte(unhex(t, v.s("inputs", "nonce_salt")))
		nonce, keyID := [12]byte(unhex(t, v.s("inputs", "wrap_nonce"))), uint32(v.u("inputs", "key_id"))
		channel := v.s("inputs", "channel_id")
		ct, err := voiceKeyWrapWithNonce(sender, x25519Pub(recipient), channel, key, salt, keyID, nonce)
		if err != nil {
			t.Fatal(err)
		}
		same(t, "ciphertext", ct, v.s("ciphertext"))
		gotKey, gotSalt, gotID, err := voiceKeyUnwrap(recipient, x25519Pub(sender), channel, ct, nonce[:])
		if err != nil || gotKey != key || gotSalt != salt || gotID != keyID {
			t.Fatalf("unwrap: %x %x %d, %v", gotKey, gotSalt, gotID, err)
		}
		if _, _, _, err := voiceKeyUnwrap(recipient, x25519Pub(sender), "another-channel", ct, nonce[:]); err == nil {
			t.Fatal("a wrap opened on the wrong channel")
		}
	})

	for _, name := range []string{"voice_packet_ctr0", "voice_packet_ctr7"} {
		t.Run(name, func(t *testing.T) {
			v := vec(name)
			key, salt := v.k(t, "inputs", "sender_key"), [4]byte(unhex(t, v.s("inputs", "nonce_salt")))
			opus := unhex(t, v.s("inputs", "opus"))
			keyID, ctr, ts := uint32(v.u("inputs", "key_id")), v.u("inputs", "counter"), uint32(v.u("inputs", "timestamp"))
			packet := VoicePacketSeal(key, salt, keyID, ctr, ts, opus)
			same(t, "packet", packet, v.s("packet"))
			gk, gc, gt, gopus, err := VoicePacketOpen(key, salt, packet)
			if err != nil || gk != keyID || gc != ctr || gt != ts || !bytes.Equal(gopus, opus) {
				t.Fatalf("open: %d %d %d %x, %v", gk, gc, gt, gopus, err)
			}
			packet[3] ^= 1
			if _, _, _, _, err := VoicePacketOpen(key, salt, packet); err == nil {
				t.Fatal("a packet with a tampered header opened")
			}
			if _, _, _, _, err := VoicePacketOpen(key, salt, packet[:20]); err == nil {
				t.Fatal("a short packet opened")
			}
		})
	}
}
