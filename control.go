package wavvon

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// The control chain (identity-control.md sections 4-6): signed,
// sequence-numbered, hash-linked records that say which controller key acts
// for an identity id. The id is the public half of a one-time genesis key
// that signs record 0 and is then destroyed. A port of Wavvon-server
// crates/identity/src/control.rs, pinned by the control_genesis,
// control_transfer and control_recovery vectors.

// ControlKind is the kind of a control record.
type ControlKind string

// The three kinds of control record.
const (
	ControlGenesis  ControlKind = "genesis"
	ControlTransfer ControlKind = "transfer"
	ControlRecovery ControlKind = "recovery"
)

// ControlRecord is one record of an identity's control chain. Evidence rides
// beside a recovery record and is not signed: EvidenceHash binds it.
type ControlRecord struct {
	IdentityID string `json:"identity_id"`
	Sequence   uint64 `json:"sequence"`
	// PrevHash is the hash of the record before; empty for genesis.
	PrevHash         string      `json:"prev_hash"`
	Kind             ControlKind `json:"kind"`
	ControllerPubkey string      `json:"controller_pubkey"`
	// ControllerSubkey is the master device's own subkey.
	ControllerSubkey string `json:"controller_subkey"`
	// CarriedSubkeys are the subkeys carried into this era: a transfer
	// carries every live one, a recovery none.
	CarriedSubkeys []string `json:"carried_subkeys"`
	// CarriedRecords are the hashes of the signed records carried into this
	// era (home hub list, recovery policy, idle policies).
	CarriedRecords []string `json:"carried_records"`
	IssuedAt       uint64   `json:"issued_at"`
	// EvidenceHash is empty unless Kind is recovery.
	EvidenceHash string            `json:"evidence_hash"`
	Signature    string            `json:"signature"`
	Evidence     *RecoveryEvidence `json:"evidence,omitempty"`
}

// MarshalJSON writes empty lists as [] (the hub refuses null).
func (r ControlRecord) MarshalJSON() ([]byte, error) {
	type plain ControlRecord
	p := plain(r)
	if p.CarriedSubkeys == nil {
		p.CarriedSubkeys = []string{}
	}
	if p.CarriedRecords == nil {
		p.CarriedRecords = []string{}
	}
	return json.Marshal(p)
}

// ControlRecordSigningBytes is the signing input of a control record
// (wavvon/identity-control/v1).
func ControlRecordSigningBytes(r *ControlRecord) []byte {
	b := wbuf("wavvon/identity-control/v1\x00")
	b.str(r.IdentityID)
	b.u64(r.Sequence)
	b.str(r.PrevHash)
	b.str(string(r.Kind))
	b.str(r.ControllerPubkey)
	b.str(r.ControllerSubkey)
	b.sortedStrs(r.CarriedSubkeys)
	b.sortedStrs(r.CarriedRecords)
	b.u64(r.IssuedAt)
	b.str(r.EvidenceHash)
	return b
}

// Hash is SHA-256(signing bytes || signature), lowercase hex: the next
// record's PrevHash.
func (r *ControlRecord) Hash() (string, error) {
	return SignedRecordHash(ControlRecordSigningBytes(r), r.Signature)
}

// SignedRecordHash is how chained and carried records are named: lowercase
// hex SHA-256 of the signing bytes followed by the 64 signature bytes.
func SignedRecordHash(signingBytes []byte, signatureHex string) (string, error) {
	sig, err := hex.DecodeString(signatureHex)
	if err != nil {
		return "", errors.New("wavvon: signature is not hex")
	}
	h := sha256.New()
	h.Write(signingBytes)
	h.Write(sig)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func mustHash(r *ControlRecord) string {
	h, err := r.Hash()
	if err != nil {
		return ""
	}
	return h
}

func isPubkeyHex(s string) bool {
	if len(s) != 64 {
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

// ControlChainError is a chain that does not verify, or a record that does
// not extend it.
type ControlChainError struct{ Msg string }

func (e *ControlChainError) Error() string { return "wavvon: control chain: " + e.Msg }

func chainErr(format string, a ...any) error {
	return &ControlChainError{Msg: fmt.Sprintf(format, a...)}
}

// ControlRollbackError: a hub served a chain whose head is below the one this
// program has seen. The hub is behind, or hiding newer records; the chain is
// refused.
type ControlRollbackError struct {
	IdentityID     string
	PinnedSequence uint64
	ServedSequence uint64
	// HubURL is the hub that served it, when known.
	HubURL string
}

func (e *ControlRollbackError) Error() string {
	hub := e.HubURL
	if hub == "" {
		hub = "a hub"
	}
	return fmt.Sprintf("wavvon: %s served control sequence %d for %s, below the %d already seen", hub, e.ServedSequence, e.IdentityID, e.PinnedSequence)
}

// IdentityConflictError: two transfers extend the same head of an identity,
// possible only with a stolen controller key. The conversation with it is
// blocked until the program calls Devices.AcceptIdentityHead.
type IdentityConflictError struct {
	IdentityID  string
	PinnedHead  string
	FetchedHead string
}

func (e *IdentityConflictError) Error() string {
	return fmt.Sprintf("wavvon: two control records extend the same head of %s: an identity conflict", e.IdentityID)
}

// ForkOutcome is what ForkWinner decides for two records extending the same
// head.
type ForkOutcome int

// The outcomes of the fork rule.
const (
	// ForkSame: the same record.
	ForkSame ForkOutcome = iota
	// ForkKeepFirst: keep the first, drop the second.
	ForkKeepFirst
	// ForkKeepSecond: keep the second, drop the first.
	ForkKeepSecond
	// ForkConflict: two transfers, an identity conflict.
	ForkConflict
)

// ForkWinner is the fork rule (identity-control.md section 6): a recovery
// wins over a transfer, the lower record hash decides between two recoveries,
// and two transfers are an identity conflict. Both must extend the same head.
func ForkWinner(a, b *ControlRecord) (ForkOutcome, error) {
	if a.IdentityID != b.IdentityID || a.Sequence != b.Sequence || a.PrevHash != b.PrevHash {
		return 0, chainErr("records do not extend the same head")
	}
	ha, err := a.Hash()
	if err != nil {
		return 0, err
	}
	hb, err := b.Hash()
	if err != nil {
		return 0, err
	}
	switch {
	case ha == hb:
		return ForkSame, nil
	case a.Kind != ControlRecovery && b.Kind != ControlRecovery:
		return ForkConflict, nil
	case a.Kind != b.Kind:
		if a.Kind == ControlRecovery {
			return ForkKeepFirst, nil
		}
		return ForkKeepSecond, nil
	case ha < hb:
		return ForkKeepFirst, nil
	}
	return ForkKeepSecond, nil
}

// ControlChain is a verified chain: Records()[i].Sequence == i. Build one
// with VerifyControlChain. A ControlChain is never changed after it is
// returned: Push works on chains under construction only.
type ControlChain struct {
	identityID string
	records    []ControlRecord
}

// VerifyControlChain verifies a whole chain: genesis against the id, each
// PrevHash, each transfer against the previous controller, each recovery
// against its evidence.
func VerifyControlChain(identityID string, records []ControlRecord) (*ControlChain, error) {
	if len(records) == 0 {
		return nil, chainErr("an empty chain")
	}
	chain, err := chainFromGenesis(records[0])
	if err != nil {
		return nil, err
	}
	if chain.identityID != identityID {
		return nil, chainErr("chain is for another identity")
	}
	for _, r := range records[1:] {
		if err := chain.push(r); err != nil {
			return nil, err
		}
	}
	return chain, nil
}

func chainFromGenesis(g ControlRecord) (*ControlChain, error) {
	if g.Kind != ControlGenesis || g.Sequence != 0 || g.PrevHash != "" || len(g.CarriedSubkeys) > 0 ||
		len(g.CarriedRecords) > 0 || g.EvidenceHash != "" || g.Evidence != nil {
		return nil, chainErr("malformed genesis record")
	}
	if !isPubkeyHex(g.IdentityID) || !isPubkeyHex(g.ControllerPubkey) || !isPubkeyHex(g.ControllerSubkey) {
		return nil, chainErr("genesis keys must be 64 lowercase hex characters")
	}
	if g.ControllerPubkey == g.IdentityID {
		return nil, chainErr("the controller key must not be the genesis key")
	}
	if verifySigHex(g.IdentityID, ControlRecordSigningBytes(&g), g.Signature) != nil {
		return nil, chainErr("genesis is not signed by the identity id")
	}
	return &ControlChain{identityID: g.IdentityID, records: []ControlRecord{g}}, nil
}

func (c *ControlChain) push(r ControlRecord) error {
	head := c.Head()
	if r.IdentityID != c.identityID {
		return chainErr("record is for another identity")
	}
	if r.Sequence != head.Sequence+1 {
		return chainErr("record %d does not follow %d", r.Sequence, head.Sequence)
	}
	if r.PrevHash != mustHash(&head) {
		return chainErr("prev_hash does not match the head")
	}
	if !isPubkeyHex(r.ControllerPubkey) || !isPubkeyHex(r.ControllerSubkey) {
		return chainErr("keys must be 64 lowercase hex characters")
	}
	for _, x := range c.records {
		if x.ControllerPubkey == r.ControllerPubkey {
			return chainErr("a controller key is never reused")
		}
	}
	sb := ControlRecordSigningBytes(&r)
	switch r.Kind {
	case ControlGenesis:
		return chainErr("genesis is only record 0")
	case ControlTransfer:
		if r.EvidenceHash != "" || r.Evidence != nil {
			return chainErr("a transfer carries no evidence")
		}
		if verifySigHex(head.ControllerPubkey, sb, r.Signature) != nil {
			return chainErr("transfer is not signed by the outgoing controller")
		}
		if !contains(r.CarriedSubkeys, r.ControllerSubkey) || !contains(r.CarriedSubkeys, head.ControllerSubkey) {
			return chainErr("a transfer keeps the new and the old master device linked")
		}
	case ControlRecovery:
		if len(r.CarriedSubkeys) > 0 {
			return chainErr("a recovery carries no subkeys")
		}
		if verifySigHex(r.ControllerPubkey, sb, r.Signature) != nil {
			return chainErr("recovery is not signed by the incoming controller")
		}
		if r.Evidence == nil {
			return chainErr("a recovery needs its evidence")
		}
		if err := r.Evidence.verify(&r, c); err != nil {
			return err
		}
	default:
		return chainErr("unknown record kind %q", r.Kind)
	}
	c.records = append(c.records, r)
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// IdentityID is the identity the chain is for.
func (c *ControlChain) IdentityID() string { return c.identityID }

// Records is a copy of the chain, genesis first.
func (c *ControlChain) Records() []ControlRecord { return append([]ControlRecord(nil), c.records...) }

// Head is the last record.
func (c *ControlChain) Head() ControlRecord { return c.records[len(c.records)-1] }

// Sequence is the identity's control sequence: the head's.
func (c *ControlChain) Sequence() uint64 { return c.Head().Sequence }

// HeadHash is the head's record hash.
func (c *ControlChain) HeadHash() string {
	h := c.Head()
	return mustHash(&h)
}

// ControllerAt is the controller key of the era that began at record seq.
func (c *ControlChain) ControllerAt(seq uint64) (string, bool) {
	if seq >= uint64(len(c.records)) {
		return "", false
	}
	return c.records[seq].ControllerPubkey, true
}

// HeadController is the controller key of the head's era.
func (c *ControlChain) HeadController() string { return c.Head().ControllerPubkey }

// MasterSubkey is the master device's subkey at the head.
func (c *ControlChain) MasterSubkey() string { return c.Head().ControllerSubkey }

// VerifyControllerSignature checks a signature by the controller of era
// controlSeq, with no liveness check.
func (c *ControlChain) VerifyControllerSignature(controlSeq uint64, signingBytes []byte, signatureHex string) error {
	controller, ok := c.ControllerAt(controlSeq)
	if !ok {
		return chainErr("no such era %d", controlSeq)
	}
	return verifySigHex(controller, signingBytes, signatureHex)
}

// IsLiveRecord is the era rule for a signed record that is not a subkey:
// signed in the head's era, or carried by the head.
func (c *ControlChain) IsLiveRecord(controlSeq uint64, recordHash string) bool {
	return controlSeq == c.Sequence() || contains(c.Head().CarriedRecords, recordHash)
}

// IsLiveSubkey is the era rule for a device subkey.
func (c *ControlChain) IsLiveSubkey(controlSeq uint64, subkey string) bool {
	return controlSeq == c.Sequence() || contains(c.Head().CarriedSubkeys, subkey)
}

// VerifySignedRecord checks a record signed by the controller of controlSeq
// that is live at the head.
func (c *ControlChain) VerifySignedRecord(controlSeq uint64, signingBytes []byte, signatureHex string) error {
	if err := c.VerifyControllerSignature(controlSeq, signingBytes, signatureHex); err != nil {
		return err
	}
	h, err := SignedRecordHash(signingBytes, signatureHex)
	if err != nil {
		return err
	}
	if !c.IsLiveRecord(controlSeq, h) {
		return chainErr("record is from an older era and the head does not carry it")
	}
	return nil
}

// VerifyCert checks a device cert: for this identity, signed by the
// controller of its era, and live at the head. NotAfter is the caller's: it
// needs the clock.
func (c *ControlChain) VerifyCert(cert *SubkeyCert) error {
	if cert == nil || cert.IdentityID != c.identityID {
		return chainErr("cert is for another identity")
	}
	if c.VerifyControllerSignature(cert.ControlSeq, cert.SigningBytes(), cert.Signature) != nil {
		return chainErr("cert is not signed by its era's controller")
	}
	if !c.IsLiveSubkey(cert.ControlSeq, cert.SubkeyPubkey) {
		return chainErr("cert is from an older era and the head does not carry it")
	}
	return nil
}

// VerifyHomeHubList checks a home hub list against the chain.
func (c *ControlChain) VerifyHomeHubList(l *HomeHubList) error {
	if l.IdentityID != c.identityID {
		return chainErr("home hub list is for another identity")
	}
	return c.VerifySignedRecord(l.ControlSeq, l.SigningBytes(), l.Signature)
}

// VerifyRevocation checks an unlink, which is only good in the era it was
// signed in.
func (c *ControlChain) VerifyRevocation(e *RevocationEntry) error {
	if e.IdentityID != c.identityID {
		return chainErr("revocation is for another identity")
	}
	if e.ControlSeq != c.Sequence() {
		return chainErr("revocation is from an older era")
	}
	return c.VerifyControllerSignature(e.ControlSeq, e.SigningBytes(), e.Signature)
}

// LastRecovery is the sequence of the last recovery record, 0 when none.
func (c *ControlChain) LastRecovery() uint64 {
	var n uint64
	for _, r := range c.records {
		if r.Kind == ControlRecovery {
			n = r.Sequence
		}
	}
	return n
}

// ControlPin is what a peer remembers of an identity: the highest control
// sequence seen and the head hash there.
type ControlPin struct {
	IdentityID string `json:"identity_id"`
	Sequence   uint64 `json:"sequence"`
	HeadHash   string `json:"head_hash"`
}

// PinOf is the pin of a verified chain.
func PinOf(c *ControlChain) ControlPin {
	return ControlPin{IdentityID: c.identityID, Sequence: c.Sequence(), HeadHash: c.HeadHash()}
}

// PinVerdict is how a chain relates to a pin.
type PinVerdict int

// Pin verdicts.
const (
	PinSame PinVerdict = iota
	PinAdvances
	// PinFork: the chain does not hold the pinned head at the pinned
	// sequence; settle it with CompareChains against the pinned chain.
	PinFork
)

// Check compares a verified chain with the pin. A chain below the pin is a
// *ControlRollbackError, unless it holds a recovery: that one may have
// replaced a longer branch, so it is a PinFork to settle with CompareChains
// against the pinned chain.
func (p ControlPin) Check(c *ControlChain, hubURL string) (PinVerdict, error) {
	if c.identityID != p.IdentityID {
		return 0, chainErr("chain is for another identity")
	}
	if c.Sequence() < p.Sequence {
		for i := range c.records {
			if c.records[i].Kind == ControlRecovery {
				return PinFork, nil
			}
		}
		return 0, &ControlRollbackError{IdentityID: p.IdentityID, PinnedSequence: p.Sequence, ServedSequence: c.Sequence(), HubURL: hubURL}
	}
	if mustHash(&c.records[p.Sequence]) != p.HeadHash {
		return PinFork, nil
	}
	if c.Sequence() > p.Sequence {
		return PinAdvances, nil
	}
	return PinSame, nil
}

// ChainVerdict is how a fetched chain relates to one already known.
type ChainVerdict string

// Chain verdicts.
const (
	// ChainSame: the same head.
	ChainSame ChainVerdict = "same"
	// ChainAdvances: the fetched chain extends the known one.
	ChainAdvances ChainVerdict = "advances"
	// ChainReplaced: the fetched chain forks off and wins the fork (it
	// is a recovery), whatever its length.
	ChainReplaced ChainVerdict = "replaced"
	// ChainLoses: the fetched chain forks off and loses; the known one stays.
	ChainLoses ChainVerdict = "loses"
)

// ChainComparison is the result of CompareChains. At is the sequence where
// the two chains fork, for ChainReplaced and ChainLoses.
type ChainComparison struct {
	Verdict ChainVerdict
	At      uint64
}

// CompareChains compares two verified chains of one identity
// (identity-control.md section 6). A fetched chain that is a strict prefix of
// the known one is a *ControlRollbackError; two transfers extending the same
// record are an *IdentityConflictError.
func CompareChains(known, fetched *ControlChain, hubURL string) (ChainComparison, error) {
	if known.identityID != fetched.identityID {
		return ChainComparison{}, chainErr("chain is for another identity")
	}
	n := min(known.Sequence(), fetched.Sequence())
	for i := uint64(0); i <= n; i++ {
		a, b := &known.records[i], &fetched.records[i]
		ha, hb := mustHash(a), mustHash(b)
		if ha == hb {
			continue
		}
		out, err := ForkWinner(a, b)
		if err != nil {
			return ChainComparison{}, err
		}
		switch out {
		case ForkConflict:
			return ChainComparison{}, &IdentityConflictError{IdentityID: known.identityID, PinnedHead: ha, FetchedHead: hb}
		case ForkKeepSecond:
			return ChainComparison{Verdict: ChainReplaced, At: i}, nil
		}
		return ChainComparison{Verdict: ChainLoses, At: i}, nil
	}
	switch {
	case fetched.Sequence() < known.Sequence():
		return ChainComparison{}, &ControlRollbackError{IdentityID: known.identityID, PinnedSequence: known.Sequence(), ServedSequence: fetched.Sequence(), HubURL: hubURL}
	case fetched.Sequence() > known.Sequence():
		return ChainComparison{Verdict: ChainAdvances}, nil
	}
	return ChainComparison{Verdict: ChainSame}, nil
}

// PreferredChain is which of several verified chains of one identity to act
// under: the longest where none forks, else what ForkWinner says where two
// part, whatever their length. On a conflict the first stays. Nil when chains
// is empty.
func PreferredChain(chains []*ControlChain) *ControlChain {
	var best *ControlChain
	for _, c := range chains {
		if best == nil {
			best = c
			continue
		}
		cmp, err := CompareChains(best, c, "")
		if err == nil && (cmp.Verdict == ChainAdvances || cmp.Verdict == ChainReplaced) {
			best = c
		}
	}
	return best
}

// AnchorsPolicy reports whether the head carries this recovery policy: only
// then can a recovery that extends it use the policy.
func (c *ControlChain) AnchorsPolicy(policyHash string) bool {
	head := c.Head()
	return contains(head.CarriedRecords, policyHash)
}

func (b *wbuf) sortedStrs(v []string) {
	sorted := append([]string(nil), v...)
	sort.Strings(sorted)
	b.strs(sorted)
}

func buildGenesisRecord(genesis signer, controllerPubkey, controllerSubkey string, issuedAt uint64) ControlRecord {
	r := ControlRecord{
		IdentityID: genesis.public(), Kind: ControlGenesis, ControllerPubkey: controllerPubkey,
		ControllerSubkey: controllerSubkey, CarriedSubkeys: []string{}, CarriedRecords: []string{}, IssuedAt: issuedAt,
	}
	r.Signature = genesis.signHex(ControlRecordSigningBytes(&r))
	return r
}
