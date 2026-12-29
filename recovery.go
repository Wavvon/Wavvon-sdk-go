package wavvon

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
)

// The evidence a recovery control record carries, so that any peer can
// re-check it (identity-recovery-flow.md section 1, identity-control.md
// section 6): the policy, the request, the guardian proofs and the hub's
// vouch. A port of Wavvon-server crates/identity/src/recovery.rs, verifying
// only: a program never sets up or runs a recovery. Pinned by the
// recovery_policy, recovery_request, factor_attestation, recovery_phrase,
// recovery_vouch, guardian_approval and control_recovery vectors.

// MinRecoveryWaitSeconds is the shortest waiting period a policy may carry.
const MinRecoveryWaitSeconds = 86400

// FactorKind is the kind of a recovery guardian.
type FactorKind string

// The guardian kinds.
const (
	FactorPhrase  FactorKind = "phrase"
	FactorTOTP    FactorKind = "totp"
	FactorPasskey FactorKind = "passkey"
	FactorFriend  FactorKind = "friend"
	FactorAdmin   FactorKind = "admin"
)

// PolicyHub is a home hub named in a recovery policy.
type PolicyHub struct {
	URL       string `json:"url"`
	HubPubkey string `json:"hub_pubkey"`
}

// Factor is one guardian of a recovery policy. PublicData by kind: phrase,
// its Ed25519 and X25519 public keys; totp, nothing; passkey, one
// PasskeyCredential datum per hub; friend, SHA-256(salt || friend id); admin,
// nothing (AdminHub names the hub).
type Factor struct {
	FactorID   string     `json:"factor_id"`
	Kind       FactorKind `json:"kind"`
	AdminHub   *string    `json:"admin_hub"`
	PublicData []string   `json:"public_data"`
}

// RecoveryPolicy is signed by the controller key of era ControlSeq.
type RecoveryPolicy struct {
	IdentityID  string      `json:"identity_id"`
	ControlSeq  uint64      `json:"control_seq"`
	Sequence    uint64      `json:"sequence"`
	Threshold   uint32      `json:"threshold"`
	WaitSeconds uint64      `json:"wait_seconds"`
	HomeHubs    []PolicyHub `json:"home_hubs"`
	Factors     []Factor    `json:"factors"`
	IssuedAt    uint64      `json:"issued_at"`
	Signature   string      `json:"signature"`
}

// SigningBytes is the policy's signing input (wavvon/recovery-policy/v1).
func (p *RecoveryPolicy) SigningBytes() []byte {
	b := wbuf("wavvon/recovery-policy/v1\x00")
	b.str(p.IdentityID)
	b.u64(p.ControlSeq)
	b.u64(p.Sequence)
	b.u32(p.Threshold)
	b.u64(p.WaitSeconds)
	hubs := append([]PolicyHub(nil), p.HomeHubs...)
	sort.SliceStable(hubs, func(i, j int) bool { return hubs[i].HubPubkey < hubs[j].HubPubkey })
	b.u32(uint32(len(hubs)))
	for _, h := range hubs {
		b.str(h.URL)
		b.str(h.HubPubkey)
	}
	factors := append([]Factor(nil), p.Factors...)
	sort.SliceStable(factors, func(i, j int) bool { return factors[i].FactorID < factors[j].FactorID })
	b.u32(uint32(len(factors)))
	for _, f := range factors {
		b.str(f.FactorID)
		b.str(string(f.Kind))
		if f.AdminHub != nil {
			b = append(b, 1)
			b.str(*f.AdminHub)
		} else {
			b = append(b, 0)
		}
		b.sortedStrs(f.PublicData)
	}
	b.u64(p.IssuedAt)
	return b
}

// RecordHash is the hash a control record carries to keep the policy alive.
func (p *RecoveryPolicy) RecordHash() (string, error) {
	return SignedRecordHash(p.SigningBytes(), p.Signature)
}

func (p *RecoveryPolicy) factor(id string) *Factor {
	for i := range p.Factors {
		if p.Factors[i].FactorID == id {
			return &p.Factors[i]
		}
	}
	return nil
}

func (p *RecoveryPolicy) hasHub(pub string) bool {
	for _, h := range p.HomeHubs {
		if h.HubPubkey == pub {
			return true
		}
	}
	return false
}

// Validate applies the rules every hub applies: at least 2 guardians, a
// threshold in 2..guardians, a wait of at least a day, well-formed guardian
// data, and no single home hub able to reach the threshold alone.
func (p *RecoveryPolicy) Validate() error {
	if len(p.Factors) < 2 {
		return chainErr("a policy needs at least 2 guardians")
	}
	if p.Threshold < 2 || int(p.Threshold) > len(p.Factors) {
		return chainErr("the threshold must be between 2 and the number of guardians")
	}
	if p.WaitSeconds < MinRecoveryWaitSeconds {
		return chainErr("the waiting period is at least one day")
	}
	if len(p.HomeHubs) == 0 {
		return chainErr("a policy names at least one home hub")
	}
	hubs := map[string]bool{}
	for _, h := range p.HomeHubs {
		if !isPubkeyHex(h.HubPubkey) || hubs[h.HubPubkey] {
			return chainErr("home hub keys must be distinct 64 hex strings")
		}
		hubs[h.HubPubkey] = true
	}
	ids := map[string]bool{}
	totp := 0
	for i := range p.Factors {
		f := &p.Factors[i]
		if f.FactorID == "" || ids[f.FactorID] {
			return chainErr("factor ids must be distinct and non-empty")
		}
		ids[f.FactorID] = true
		if err := p.validateFactor(f); err != nil {
			return err
		}
		if f.Kind == FactorTOTP {
			totp++
		}
	}
	for _, h := range p.HomeHubs {
		own := 0
		for _, f := range p.Factors {
			if f.Kind == FactorAdmin && f.AdminHub != nil && *f.AdminHub == h.HubPubkey {
				own++
			}
		}
		if totp+own >= int(p.Threshold) {
			return chainErr("home hub %s could reach the threshold alone", h.URL)
		}
	}
	return nil
}

func (p *RecoveryPolicy) validateFactor(f *Factor) error {
	if f.Kind != FactorAdmin && f.AdminHub != nil {
		return chainErr("only an admin guardian names a hub")
	}
	switch f.Kind {
	case FactorPhrase:
		if len(f.PublicData) != 2 || !isPubkeyHex(f.PublicData[0]) || !isPubkeyHex(f.PublicData[1]) {
			return chainErr("a phrase guardian carries its two public keys")
		}
	case FactorTOTP:
		if len(f.PublicData) != 0 {
			return chainErr("a TOTP guardian carries no public data")
		}
	case FactorPasskey:
		if len(f.PublicData) == 0 {
			return chainErr("a passkey guardian carries at least one credential")
		}
		at := map[string]bool{}
		for _, d := range f.PublicData {
			c, err := ParsePasskeyDatum(d)
			if err != nil {
				return err
			}
			if !p.hasHub(c.HubPubkey) || at[c.HubPubkey] {
				return chainErr("a passkey has one credential per home hub")
			}
			at[c.HubPubkey] = true
		}
	case FactorFriend:
		if len(f.PublicData) != 1 || !isPubkeyHex(f.PublicData[0]) {
			return chainErr("a friend guardian carries one commitment")
		}
	case FactorAdmin:
		if f.AdminHub == nil {
			return chainErr("an admin guardian names a home hub")
		}
		if !p.hasHub(*f.AdminHub) || len(f.PublicData) != 0 {
			return chainErr("an admin guardian is the admin of one of the home hubs")
		}
	default:
		return chainErr("unknown guardian kind %q", f.Kind)
	}
	return nil
}

// RecoveryRequest opens a recovery, signed by the new controller key.
type RecoveryRequest struct {
	IdentityID    string `json:"identity_id"`
	RequestID     string `json:"request_id"`
	RunningHub    string `json:"running_hub"`
	BasedOnSeq    uint64 `json:"based_on_seq"`
	PolicyHash    string `json:"policy_hash"`
	HomeHubsHash  string `json:"home_hubs_hash"`
	NewController string `json:"new_controller"`
	NewSubkey     string `json:"new_subkey"`
	DeviceLabel   string `json:"device_label"`
	OpenedAt      uint64 `json:"opened_at"`
	Signature     string `json:"signature"`
}

// SigningBytes is the request's signing input (wavvon/recovery-request/v2).
func (r *RecoveryRequest) SigningBytes() []byte {
	b := wbuf("wavvon/recovery-request/v2\x00")
	b.str(r.IdentityID)
	b.str(r.RequestID)
	b.str(r.RunningHub)
	b.u64(r.BasedOnSeq)
	b.str(r.PolicyHash)
	b.str(r.HomeHubsHash)
	b.str(r.NewController)
	b.str(r.NewSubkey)
	b.str(r.DeviceLabel)
	b.u64(r.OpenedAt)
	return b
}

// RequestHash is what every proof and vouch refers to.
func (r *RecoveryRequest) RequestHash() (string, error) {
	return SignedRecordHash(r.SigningBytes(), r.Signature)
}

// WebAuthnChallenge is the challenge a passkey guardian signs: SHA-256 of
// the request's signing bytes.
func (r *RecoveryRequest) WebAuthnChallenge() [32]byte { return sha256.Sum256(r.SigningBytes()) }

// FactorAttestation is a hub's signed word that a TOTP code or an admin
// decision was good.
type FactorAttestation struct {
	IdentityID  string     `json:"identity_id"`
	RequestHash string     `json:"request_hash"`
	FactorID    string     `json:"factor_id"`
	Kind        FactorKind `json:"kind"`
	HubPubkey   string     `json:"hub_pubkey"`
	AttestedAt  uint64     `json:"attested_at"`
	Signature   string     `json:"signature"`
}

// SigningBytes is the attestation's signing input
// (wavvon/factor-attestation/v1).
func (a *FactorAttestation) SigningBytes() []byte {
	b := wbuf("wavvon/factor-attestation/v1\x00")
	b.str(a.IdentityID)
	b.str(a.RequestHash)
	b.str(a.FactorID)
	b.str(string(a.Kind))
	b.str(a.HubPubkey)
	b.u64(a.AttestedAt)
	return b
}

// GuardianApproval is a friend's approval of one request, signed by one of
// the friend's device subkeys; the cert's identity is the friend.
type GuardianApproval struct {
	IdentityID   string          `json:"identity_id"`
	RequestHash  string          `json:"request_hash"`
	FactorID     string          `json:"factor_id"`
	Salt         string          `json:"salt"`
	ApprovedAt   uint64          `json:"approved_at"`
	SignerPubkey string          `json:"signer_pubkey"`
	SignerCert   SubkeyCert      `json:"signer_cert"`
	SignerChain  []ControlRecord `json:"signer_chain"`
	Signature    string          `json:"signature"`
}

// SigningBytes is the approval's signing input (wavvon/guardian-approval/v1).
func (a *GuardianApproval) SigningBytes() []byte {
	b := wbuf("wavvon/guardian-approval/v1\x00")
	b.str(a.IdentityID)
	b.str(a.RequestHash)
	b.str(a.FactorID)
	b.str(a.Salt)
	b.u64(a.ApprovedAt)
	return b
}

// FriendCommitment is SHA-256(salt || friend id) as lowercase hex, both
// decoded from hex.
func FriendCommitment(saltHex, friendIDHex string) (string, error) {
	salt, err1 := hex.DecodeString(saltHex)
	id, err2 := hex.DecodeString(friendIDHex)
	if err1 != nil || err2 != nil {
		return "", chainErr("salt or friend id is not hex")
	}
	h := sha256.New()
	h.Write(salt)
	h.Write(id)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (a *GuardianApproval) verify(commitment string) error {
	friend := a.SignerCert.IdentityID
	c, err := FriendCommitment(a.Salt, friend)
	if err != nil {
		return err
	}
	if c != commitment {
		return chainErr("the approval does not match the guardian commitment")
	}
	if a.SignerCert.SubkeyPubkey != a.SignerPubkey {
		return chainErr("the cert is not the signer's")
	}
	chain, err := VerifyControlChain(friend, a.SignerChain)
	if err != nil {
		return err
	}
	if err := chain.VerifyCert(&a.SignerCert); err != nil {
		return err
	}
	return verifySigHex(a.SignerPubkey, a.SigningBytes(), a.Signature)
}

// RecoveryVouch is a home hub's vouch: the threshold proven, the wait over.
type RecoveryVouch struct {
	HubPubkey   string   `json:"hub_pubkey"`
	RequestHash string   `json:"request_hash"`
	FactorIDs   []string `json:"factor_ids"`
	OpenedAt    uint64   `json:"opened_at"`
	VouchedAt   uint64   `json:"vouched_at"`
	Signature   string   `json:"signature"`
}

// SigningBytes is the vouch's signing input (wavvon/recovery-vouch/v1).
func (v *RecoveryVouch) SigningBytes() []byte {
	b := wbuf("wavvon/recovery-vouch/v1\x00")
	b.str(v.HubPubkey)
	b.str(v.RequestHash)
	b.sortedStrs(v.FactorIDs)
	b.u64(v.OpenedAt)
	b.u64(v.VouchedAt)
	return b
}

// PhraseProofSigningBytes is what a recovery phrase key signs for a request
// (wavvon/recovery-phrase-proof/v1).
func PhraseProofSigningBytes(requestHash, factorID string) []byte {
	b := wbuf("wavvon/recovery-phrase-proof/v1\x00")
	b.str(requestHash)
	b.str(factorID)
	return b
}

// FactorProof is the proof of one guardian. Kind selects the fields used:
// phrase (FactorID, Signature), totp and admin (Attestation), passkey
// (FactorID, HubPubkey, Assertion), friend (FactorID, Approval).
type FactorProof struct {
	Kind        FactorKind         `json:"kind"`
	FactorID    string             `json:"factor_id,omitempty"`
	Signature   string             `json:"signature,omitempty"`
	Attestation *FactorAttestation `json:"attestation,omitempty"`
	HubPubkey   string             `json:"hub_pubkey,omitempty"`
	Assertion   *WebAuthnAssertion `json:"assertion,omitempty"`
	Approval    *GuardianApproval  `json:"approval,omitempty"`
}

func (p *FactorProof) factorID() string {
	if (p.Kind == FactorTOTP || p.Kind == FactorAdmin) && p.Attestation != nil {
		return p.Attestation.FactorID
	}
	return p.FactorID
}

// Digest is the stable digest the evidence hash binds, lowercase hex.
func (p *FactorProof) Digest() (string, error) {
	var b wbuf
	switch p.Kind {
	case FactorPhrase:
		b = append(b, 1)
		b.str(p.FactorID)
		b.str(p.Signature)
	case FactorTOTP, FactorAdmin:
		if p.Attestation == nil {
			return "", chainErr("a %s proof needs its attestation", p.Kind)
		}
		h, err := SignedRecordHash(p.Attestation.SigningBytes(), p.Attestation.Signature)
		if err != nil {
			return "", err
		}
		if p.Kind == FactorTOTP {
			b = append(b, 2)
		} else {
			b = append(b, 3)
		}
		b.str(h)
	case FactorPasskey:
		if p.Assertion == nil {
			return "", chainErr("a passkey proof needs its assertion")
		}
		b = append(b, 4)
		b.str(p.FactorID)
		b.str(p.HubPubkey)
		b.str(p.Assertion.CredentialIDHex)
		b.str(p.Assertion.AuthenticatorDataHex)
		b.str(p.Assertion.ClientDataJSON)
		b.str(p.Assertion.SignatureHex)
	case FactorFriend:
		if p.Approval == nil {
			return "", chainErr("a friend proof needs its approval")
		}
		h, err := SignedRecordHash(p.Approval.SigningBytes(), p.Approval.Signature)
		if err != nil {
			return "", err
		}
		b = append(b, 5)
		b.str(p.FactorID)
		b.str(h)
	default:
		return "", chainErr("unknown proof kind %q", p.Kind)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (p *FactorProof) verify(req *RecoveryRequest, requestHash string, policy *RecoveryPolicy, vouchingHub string) error {
	f := policy.factor(p.factorID())
	if f == nil {
		return chainErr("proof for a factor not in the policy")
	}
	if f.Kind != p.Kind {
		return chainErr("proof kind does not match the factor")
	}
	switch p.Kind {
	case FactorPhrase:
		return verifySigHex(f.PublicData[0], PhraseProofSigningBytes(requestHash, p.FactorID), p.Signature)
	case FactorTOTP, FactorAdmin:
		a := p.Attestation
		hub := vouchingHub
		if p.Kind == FactorAdmin {
			hub = ""
			if f.AdminHub != nil {
				hub = *f.AdminHub
			}
		}
		if a.Kind != p.Kind || a.RequestHash != requestHash || a.IdentityID != req.IdentityID || a.HubPubkey != hub {
			return chainErr("attestation is for another request or another hub")
		}
		return verifySigHex(a.HubPubkey, a.SigningBytes(), a.Signature)
	case FactorPasskey:
		for _, d := range f.PublicData {
			c, err := ParsePasskeyDatum(d)
			if err != nil || c.HubPubkey != p.HubPubkey {
				continue
			}
			return VerifyWebAuthnAssertion(c, req.WebAuthnChallenge(), p.Assertion)
		}
		return chainErr("no credential registered at that hub")
	case FactorFriend:
		a := p.Approval
		if a.IdentityID != req.IdentityID || a.RequestHash != requestHash || a.FactorID != f.FactorID {
			return chainErr("approval is for another request")
		}
		return a.verify(f.PublicData[0])
	}
	return chainErr("unknown proof kind %q", p.Kind)
}

// RecoveryEvidence is everything a peer needs to re-check a recovery.
type RecoveryEvidence struct {
	Request RecoveryRequest `json:"request"`
	// Policy is the one the request was made against, alive in the
	// previous era.
	Policy RecoveryPolicy `json:"policy"`
	Proofs []FactorProof  `json:"proofs"`
	Vouch  RecoveryVouch  `json:"vouch"`
}

// Hash is SHA-256 over the tag wavvon/recovery-evidence/v1, the hashes of the
// request, the policy and the vouch, and the sorted proof digests.
func (e *RecoveryEvidence) Hash() (string, error) {
	rh, err := e.Request.RequestHash()
	if err != nil {
		return "", err
	}
	ph, err := e.Policy.RecordHash()
	if err != nil {
		return "", err
	}
	vh, err := SignedRecordHash(e.Vouch.SigningBytes(), e.Vouch.Signature)
	if err != nil {
		return "", err
	}
	digests := make([]string, 0, len(e.Proofs))
	for i := range e.Proofs {
		d, err := e.Proofs[i].Digest()
		if err != nil {
			return "", err
		}
		digests = append(digests, d)
	}
	b := wbuf("wavvon/recovery-evidence/v1\x00")
	b.str(rh)
	b.str(ph)
	b.str(vh)
	b.sortedStrs(digests)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// verify checks a recovery record against the chain it extends.
func (e *RecoveryEvidence) verify(record *ControlRecord, prev *ControlChain) error {
	h, err := e.Hash()
	if err != nil {
		return err
	}
	if h != record.EvidenceHash {
		return chainErr("evidence does not match the record's evidence_hash")
	}
	req := &e.Request
	if verifySigHex(req.NewController, req.SigningBytes(), req.Signature) != nil {
		return chainErr("the request is not signed by its new controller")
	}
	if req.IdentityID != record.IdentityID || req.NewController != record.ControllerPubkey ||
		req.NewSubkey != record.ControllerSubkey || req.BasedOnSeq != prev.Sequence() {
		return chainErr("request does not match the record")
	}
	policy := &e.Policy
	policyHash, err := policy.RecordHash()
	if err != nil {
		return err
	}
	if policy.IdentityID != record.IdentityID || req.PolicyHash != policyHash {
		return chainErr("policy is not the one the request was made against")
	}
	carried := append([]string(nil), record.CarriedRecords...)
	sort.Strings(carried)
	expected := []string{req.HomeHubsHash, policyHash}
	sort.Strings(expected)
	if len(carried) != 2 || carried[0] != expected[0] || carried[1] != expected[1] {
		return chainErr("a recovery carries exactly the home hub list and the policy it used")
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	if !prev.AnchorsPolicy(policyHash) {
		return chainErr("the record it extends does not carry that policy")
	}
	if err := prev.VerifySignedRecord(policy.ControlSeq, policy.SigningBytes(), policy.Signature); err != nil {
		return fmt.Errorf("wavvon: the recovery policy is not live in the previous era: %w", err)
	}
	requestHash, err := req.RequestHash()
	if err != nil {
		return err
	}
	v := &e.Vouch
	if !policy.hasHub(v.HubPubkey) || v.HubPubkey != req.RunningHub {
		return chainErr("the vouch is not from the hub the request ran at")
	}
	if verifySigHex(v.HubPubkey, v.SigningBytes(), v.Signature) != nil {
		return chainErr("the vouch is not signed by its hub")
	}
	if v.RequestHash != requestHash || v.OpenedAt != req.OpenedAt {
		return chainErr("vouch is for another request")
	}
	waitEnds := v.OpenedAt + policy.WaitSeconds
	if waitEnds < v.OpenedAt {
		waitEnds = ^uint64(0)
	}
	if v.VouchedAt < waitEnds || record.IssuedAt < v.VouchedAt {
		return chainErr("the waiting period had not elapsed")
	}
	vouched := map[string]bool{}
	for _, id := range v.FactorIDs {
		vouched[id] = true
	}
	if len(vouched) != len(v.FactorIDs) || len(vouched) < int(policy.Threshold) {
		return chainErr("the vouch names fewer than K distinct factors")
	}
	proven := map[string]bool{}
	for i := range e.Proofs {
		p := &e.Proofs[i]
		id := p.factorID()
		if proven[id] {
			return chainErr("two proofs for one factor")
		}
		proven[id] = true
		if err := p.verify(req, requestHash, policy, v.HubPubkey); err != nil {
			return err
		}
	}
	for id := range vouched {
		if !proven[id] {
			return chainErr("a vouched factor has no proof")
		}
	}
	return nil
}
