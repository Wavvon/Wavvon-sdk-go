package wavvon

// Asserts the control chain, recovery and WebAuthn vectors of Wavvon-server's
// wire-vectors.json (identity-control.md, identity-recovery-flow.md,
// identity-recovery-guardians.md): signing bytes, signatures and record
// hashes, a whole genesis -> transfer -> recovery chain verified with its
// evidence, and the chain rules (era, rollback, fork).

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func (v vector) sub(path ...string) vector {
	var cur any = map[string]any(v)
	for _, p := range path {
		cur = cur.(map[string]any)[p]
	}
	return vector(cur.(map[string]any))
}

func (v vector) list(path ...string) []vector {
	var cur any = map[string]any(v)
	for _, p := range path {
		cur = cur.(map[string]any)[p]
	}
	var out []vector
	for _, x := range cur.([]any) {
		out = append(out, vector(x.(map[string]any)))
	}
	return out
}

func vectorPolicy(t *testing.T, vec func(string) vector) RecoveryPolicy {
	t.Helper()
	v := vec("recovery_policy")
	in := v.sub("inputs")
	p := RecoveryPolicy{
		IdentityID: in.s("identity_id"), ControlSeq: in.u("control_seq"), Sequence: in.u("sequence"),
		Threshold: uint32(in.u("threshold")), WaitSeconds: in.u("wait_seconds"), IssuedAt: in.u("issued_at"),
		Signature: v.s("signature"),
	}
	for _, h := range in.list("home_hubs") {
		p.HomeHubs = append(p.HomeHubs, PolicyHub{URL: h.s("url"), HubPubkey: h.s("hub_pubkey")})
	}
	for _, f := range in.list("factors") {
		factor := Factor{FactorID: f.s("factor_id"), Kind: FactorKind(f.s("kind")), PublicData: []string{}}
		if _, ok := f["public_data"]; ok {
			factor.PublicData = f.strs("public_data")
		}
		if _, ok := f["passkeys"]; ok {
			for _, pk := range f.list("passkeys") {
				alg := int(pk["alg"].(float64))
				factor.PublicData = append(factor.PublicData, PasskeyCredential{
					HubPubkey: pk.s("hub_pubkey"), RPID: pk.s("rp_id"), CredentialIDHex: pk.s("credential_id"),
					Alg: alg, PublicKeyHex: pk.s("public_key"),
				}.Datum())
			}
		}
		p.Factors = append(p.Factors, factor)
	}
	return p
}

func vectorHomeHubs(vec func(string) vector) HomeHubList {
	v := vec("home_hub_list")
	return HomeHubList{
		IdentityID: v.s("inputs", "identity_id"), ControlSeq: v.u("inputs", "control_seq"), Hubs: v.strs("inputs", "hubs"),
		IssuedAt: v.u("inputs", "issued_at"), Sequence: v.u("inputs", "sequence"), Signature: v.s("signature"),
	}
}

func vectorIdle(vec func(string) vector) DeviceIdlePolicy {
	v := vec("device_idle")
	return DeviceIdlePolicy{
		IdentityID: v.s("inputs", "identity_id"), ControlSeq: v.u("inputs", "control_seq"), DeviceID: v.s("inputs", "device_id"),
		MaxIdleDays: uint32(v.u("inputs", "max_idle_days")), Sequence: v.u("inputs", "sequence"), IssuedAt: v.u("inputs", "issued_at"),
		Signature: v.s("signature"),
	}
}

func vectorRequest(t *testing.T, vec func(string) vector) RecoveryRequest {
	t.Helper()
	v := vec("recovery_request")
	in := v.sub("inputs")
	policy := vectorPolicy(t, vec)
	hubs := vectorHomeHubs(vec)
	ph, _ := policy.RecordHash()
	hh, _ := hubs.RecordHash()
	return RecoveryRequest{
		IdentityID: in.s("identity_id"), RequestID: in.s("request_id"), RunningHub: in.s("running_hub"),
		BasedOnSeq: in.u("based_on_seq"), PolicyHash: ph, HomeHubsHash: hh, NewController: in.s("new_controller"),
		NewSubkey: in.s("new_subkey"), DeviceLabel: in.s("device_label"), OpenedAt: in.u("opened_at"), Signature: v.s("signature"),
	}
}

func vectorAttestation(vec func(string) vector, requestHash string) FactorAttestation {
	v := vec("factor_attestation")
	return FactorAttestation{
		IdentityID: v.s("inputs", "identity_id"), RequestHash: requestHash, FactorID: v.s("inputs", "factor_id"),
		Kind: FactorKind(v.s("inputs", "kind")), HubPubkey: v.s("inputs", "hub_pubkey"), AttestedAt: v.u("inputs", "attested_at"),
		Signature: v.s("signature"),
	}
}

func vectorVouch(vec func(string) vector, requestHash string) RecoveryVouch {
	v := vec("recovery_vouch")
	return RecoveryVouch{
		HubPubkey: v.s("inputs", "hub_pubkey"), RequestHash: requestHash, FactorIDs: v.strs("inputs", "factor_ids"),
		OpenedAt: v.u("inputs", "opened_at"), VouchedAt: v.u("inputs", "vouched_at"), Signature: v.s("signature"),
	}
}

func vectorEvidence(t *testing.T, vec func(string) vector) *RecoveryEvidence {
	t.Helper()
	req := vectorRequest(t, vec)
	rh, err := req.RequestHash()
	if err != nil {
		t.Fatal(err)
	}
	att := vectorAttestation(vec, rh)
	phrase := vec("recovery_phrase")
	return &RecoveryEvidence{
		Request: req,
		Policy:  vectorPolicy(t, vec),
		Proofs: []FactorProof{
			{Kind: FactorPhrase, FactorID: phrase.s("inputs", "factor_id"), Signature: phrase.s("proof_signature")},
			{Kind: FactorTOTP, Attestation: &att},
		},
		Vouch: vectorVouch(vec, rh),
	}
}

func vectorRecord(t *testing.T, vec func(string) vector, name string) ControlRecord {
	t.Helper()
	v := vec(name)
	in := v.sub("inputs")
	r := ControlRecord{
		IdentityID: in.s("identity_id"), Sequence: in.u("sequence"), Kind: ControlKind(in.s("kind")),
		ControllerPubkey: in.s("controller_pubkey"), ControllerSubkey: in.s("controller_subkey"),
		CarriedSubkeys: in.strs("carried_subkeys"), CarriedRecords: []string{}, IssuedAt: in.u("issued_at"),
		Signature: v.s("signature"),
	}
	if prev := in.s("prev"); prev != "" {
		r.PrevHash = vec(prev).s("record_hash")
	}
	for _, name := range in.strs("carried_record_vectors") {
		var h string
		var err error
		switch name {
		case "device_idle":
			p := vectorIdle(vec)
			h, err = p.RecordHash()
		case "home_hub_list":
			l := vectorHomeHubs(vec)
			h, err = l.RecordHash()
		case "recovery_policy":
			p := vectorPolicy(t, vec)
			h, err = p.RecordHash()
		default:
			t.Fatalf("carried record vector %s is not modelled here", name)
		}
		if err != nil {
			t.Fatal(err)
		}
		r.CarriedRecords = append(r.CarriedRecords, h)
	}
	if r.Kind == ControlRecovery {
		r.Evidence = vectorEvidence(t, vec)
		r.EvidenceHash = v.s("evidence_hash")
	}
	return r
}

// vectorChains are the vector chain at each length: genesis; + transfer;
// + recovery.
func vectorChains(t *testing.T, vec func(string) vector) []*ControlChain {
	t.Helper()
	records := []ControlRecord{
		vectorRecord(t, vec, "control_genesis"),
		vectorRecord(t, vec, "control_transfer"),
		vectorRecord(t, vec, "control_recovery"),
	}
	var out []*ControlChain
	for n := 1; n <= len(records); n++ {
		c, err := VerifyControlChain(records[0].IdentityID, records[:n])
		if err != nil {
			t.Fatalf("vector chain of %d records: %v", n, err)
		}
		out = append(out, c)
	}
	return out
}

func TestConformanceControl(t *testing.T) {
	vec := loadVectors(t)

	for _, name := range []string{"control_genesis", "control_transfer", "control_transfer_fork", "control_recovery"} {
		t.Run(name, func(t *testing.T) {
			v := vec(name)
			r := vectorRecord(t, vec, name)
			signs(t, v, ControlRecordSigningBytes(&r))
			h, err := r.Hash()
			if err != nil || h != v.s("record_hash") {
				t.Fatalf("record hash %s, %v", h, err)
			}
			if r.Kind == ControlRecovery {
				eh, err := r.Evidence.Hash()
				if err != nil || eh != v.s("evidence_hash") {
					t.Fatalf("evidence hash %s, %v", eh, err)
				}
			}
		})
	}

	t.Run("pubkeys", func(t *testing.T) {
		for _, name := range []string{"controller_pubkey", "genesis_pubkey"} {
			v := vec(name)
			id, err := IdentityFromHexSeed(v.s("inputs", "seed"))
			if err != nil || id.PublicKey != v.s("public_key") {
				t.Fatalf("%s: %s, %v", name, id.PublicKey, err)
			}
		}
	})

	t.Run("recovery_policy", func(t *testing.T) {
		v := vec("recovery_policy")
		p := vectorPolicy(t, vec)
		signs(t, v, p.SigningBytes())
		if h, _ := p.RecordHash(); h != v.s("record_hash") {
			t.Fatalf("record hash %s", h)
		}
		if err := p.Validate(); err != nil {
			t.Fatal(err)
		}
		reordered := p
		reordered.Factors = []Factor{p.Factors[2], p.Factors[0], p.Factors[1]}
		same(t, "signing bytes, factors in another order", reordered.SigningBytes(), v.s("signing_bytes"))
	})

	t.Run("recovery_policy_rules", func(t *testing.T) {
		cases := vec("recovery_policy_rules").list("cases")
		if len(cases) == 0 {
			t.Fatal("no cases")
		}
		for _, c := range cases {
			p := vectorPolicy(t, vec)
			p.Threshold = uint32(c.u("threshold"))
			p.Factors = nil
			for _, f := range c.list("factors") {
				factor := Factor{FactorID: f.s("factor_id"), Kind: FactorKind(f.s("kind")), PublicData: f.strs("public_data")}
				if _, ok := f["admin_hub"]; ok {
					hub := f.s("admin_hub")
					factor.AdminHub = &hub
				}
				p.Factors = append(p.Factors, factor)
			}
			if err := p.Validate(); (err == nil) != c["valid"].(bool) {
				t.Errorf("%s: %v", c.s("name"), err)
			}
		}
	})

	t.Run("recovery_request", func(t *testing.T) {
		v := vec("recovery_request")
		r := vectorRequest(t, vec)
		signs(t, v, r.SigningBytes())
		if h, _ := r.RequestHash(); h != v.s("request_hash") {
			t.Fatalf("request hash %s", h)
		}
		c := r.WebAuthnChallenge()
		same(t, "webauthn challenge", c[:], v.s("webauthn_challenge"))
	})

	rh := vec("recovery_request").s("request_hash")

	t.Run("factor_attestation", func(t *testing.T) {
		v := vec("factor_attestation")
		a := vectorAttestation(vec, rh)
		signs(t, v, a.SigningBytes())
	})

	t.Run("recovery_phrase", func(t *testing.T) {
		v := vec("recovery_phrase")
		same(t, "proof signing bytes", PhraseProofSigningBytes(rh, v.s("inputs", "factor_id")), v.s("proof_signing_bytes"))
		if verifySigHex(v.s("ed_public_key"), PhraseProofSigningBytes(rh, v.s("inputs", "factor_id")), v.s("proof_signature")) != nil {
			t.Fatal("the phrase proof does not verify")
		}
	})

	t.Run("recovery_vouch", func(t *testing.T) {
		v := vec("recovery_vouch")
		vouch := vectorVouch(vec, rh)
		signs(t, v, vouch.SigningBytes())
	})

	t.Run("guardian_approval", func(t *testing.T) {
		v := vec("guardian_approval")
		in := v.sub("inputs")
		a := GuardianApproval{
			IdentityID: in.s("identity_id"), RequestHash: rh, FactorID: in.s("factor_id"), Salt: in.s("salt"),
			ApprovedAt: in.u("approved_at"),
		}
		signs(t, v, a.SigningBytes())
		c, err := FriendCommitment(in.s("salt"), in.s("friend_id"))
		if err != nil || c != v.s("commitment") {
			t.Fatalf("commitment %s, %v", c, err)
		}
	})

	for _, name := range []string{"webauthn_es256", "webauthn_rs256", "webauthn_eddsa"} {
		t.Run(name, func(t *testing.T) {
			in := vec(name).sub("inputs")
			cred := PasskeyCredential{RPID: in.s("rp_id"), CredentialIDHex: in.s("credential_id"), Alg: int(in["alg"].(float64)), PublicKeyHex: in.s("public_key")}
			challenge := [32]byte(unhex(t, in.s("challenge")))
			a := &WebAuthnAssertion{
				CredentialIDHex: in.s("credential_id"), AuthenticatorDataHex: in.s("authenticator_data"),
				ClientDataJSON: in.s("client_data_json"), SignatureHex: in.s("signature"),
			}
			if err := VerifyWebAuthnAssertion(cred, challenge, a); err != nil {
				t.Fatal(err)
			}
			other := challenge
			other[0] ^= 1
			if VerifyWebAuthnAssertion(cred, other, a) == nil {
				t.Fatal("an assertion verified for another challenge")
			}
			wrongRP := cred
			wrongRP.RPID = "hub-b.example"
			if VerifyWebAuthnAssertion(wrongRP, challenge, a) == nil {
				t.Fatal("an assertion verified for another relying party")
			}
			bad := *a
			sig := unhex(t, bad.SignatureHex)
			sig[len(sig)-1] ^= 1
			bad.SignatureHex = hex.EncodeToString(sig)
			if VerifyWebAuthnAssertion(cred, challenge, &bad) == nil {
				t.Fatal("a tampered signature verified")
			}
		})
	}

	t.Run("chain", func(t *testing.T) {
		chains := vectorChains(t, vec)
		full := chains[2]
		if full.Sequence() != 2 || full.HeadHash() != vec("control_recovery").s("record_hash") {
			t.Fatalf("head %d %s", full.Sequence(), full.HeadHash())
		}
		if full.LastRecovery() != 2 || full.MasterSubkey() != vec("control_recovery").s("inputs", "controller_subkey") {
			t.Fatal("recovery head")
		}

		cmp, err := CompareChains(chains[0], full, "")
		if err != nil || cmp.Verdict != ChainAdvances {
			t.Fatalf("advance: %+v %v", cmp, err)
		}
		_, err = CompareChains(full, chains[1], "https://behind.example")
		var rollback *ControlRollbackError
		if !errors.As(err, &rollback) || rollback.PinnedSequence != 2 || rollback.ServedSequence != 1 {
			t.Fatalf("rollback: %v", err)
		}
		pin := PinOf(full)
		if _, err := pin.Check(chains[1], ""); !errors.As(err, &rollback) {
			t.Fatalf("pin rollback: %v", err)
		}
		if verdict, err := PinOf(chains[0]).Check(full, ""); err != nil || verdict != PinAdvances {
			t.Fatalf("pin advance: %v %v", verdict, err)
		}

		// Tampered evidence: the record still names the vector's hash.
		records := full.Records()
		ev := *records[2].Evidence
		ev.Vouch.VouchedAt--
		records[2].Evidence = &ev
		if _, err := VerifyControlChain(full.IdentityID(), records); err == nil {
			t.Fatal("a recovery with changed evidence verified")
		}

		// Round trip through JSON, as the hubs serve it.
		raw, err := json.Marshal(full.Records())
		if err != nil {
			t.Fatal(err)
		}
		var back []ControlRecord
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyControlChain(full.IdentityID(), back); err != nil {
			t.Fatalf("chain after JSON: %v", err)
		}
	})

	t.Run("fork", func(t *testing.T) {
		chains := vectorChains(t, vec)
		base := chains[1]
		genesis := base.Records()[0]
		// A second transfer off genesis, by the genesis controller: a conflict.
		controller := keyOf(t, vec("controller_pubkey").s("inputs", "seed"))
		subkey3 := vec("control_recovery").s("inputs", "controller_subkey")
		other := ControlRecord{
			IdentityID: genesis.IdentityID, Sequence: 1, PrevHash: mustHash(&genesis), Kind: ControlTransfer,
			ControllerPubkey: vec("new_key_pubkey").s("public_key"), ControllerSubkey: subkey3,
			CarriedSubkeys: []string{subkey3, genesis.ControllerSubkey}, CarriedRecords: []string{}, IssuedAt: 1700001001,
		}
		other.Signature = controller.signHex(ControlRecordSigningBytes(&other))
		forked, err := VerifyControlChain(genesis.IdentityID, []ControlRecord{genesis, other})
		if err != nil {
			t.Fatal(err)
		}
		_, err = CompareChains(base, forked, "")
		var conflict *IdentityConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("two transfers: %v", err)
		}
		if out, _ := ForkWinner(&base.Records()[1], &other); out != ForkConflict {
			t.Fatalf("fork winner %v", out)
		}
	})

	t.Run("a recovery wins over a transfer with a lower hash", func(t *testing.T) {
		chains := vectorChains(t, vec)
		full := chains[2]
		recovery := full.Head()
		fork := vectorRecord(t, vec, "control_transfer_fork")
		if mustHash(&fork) >= full.HeadHash() || vec("control_transfer_fork").s("winner") != "control_recovery" {
			t.Fatal("the vector no longer shows the rule")
		}
		first, _ := ForkWinner(&recovery, &fork)
		second, _ := ForkWinner(&fork, &recovery)
		if first != ForkKeepFirst || second != ForkKeepSecond {
			t.Fatalf("fork winner %v, %v", first, second)
		}
		records := append(append([]ControlRecord(nil), chains[1].Records()...), fork)
		transferred, err := VerifyControlChain(full.IdentityID(), records)
		if err != nil {
			t.Fatal(err)
		}
		for _, order := range [][]*ControlChain{{transferred, full}, {full, transferred}} {
			if got := PreferredChain(order); got != full {
				t.Fatalf("preferred %s", got.HeadHash())
			}
		}
		longer := ControlPin{IdentityID: full.IdentityID(), Sequence: 3, HeadHash: mustHash(&fork)}
		if v, err := longer.Check(full, ""); err != nil || v != PinFork {
			t.Fatalf("pin %v, %v", v, err)
		}
	})

	t.Run("a recovery under a policy the chain does not carry", func(t *testing.T) {
		records := vectorChains(t, vec)[2].Records()
		bare := records[1]
		bare.CarriedRecords = []string{}
		bare.Signature = keyOf(t, vec("controller_pubkey").s("inputs", "seed")).signHex(ControlRecordSigningBytes(&bare))
		recovery := records[2]
		recovery.PrevHash = mustHash(&bare)
		recovery.Signature = keyOf(t, vec("new_key_pubkey").s("inputs", "seed")).signHex(ControlRecordSigningBytes(&recovery))
		_, err := VerifyControlChain(bare.IdentityID, []ControlRecord{records[0], bare, recovery})
		if err == nil || !strings.Contains(err.Error(), "does not carry that policy") {
			t.Fatalf("unanchored policy: %v", err)
		}
	})
}
