package wavvon

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// IdentityKeysFormat names the key file format (the same file the TypeScript
// SDK reads and writes).
const IdentityKeysFormat = "wavvon.identity-keys"

// Identity is what a program signs in with. Its private keys never leave it:
// only signatures do.
//
// A bare key (IdentityFromSeed) signs in as itself, with no identity behind
// it: no devices, no E2E DMs, no voice keys, no home hub. A controlled
// identity (CreateProgramIdentity, LoadIdentity) is a stable identity id
// under a control chain (identity-control.md): this device's subkey signs,
// and its cert and the chain ride along at every login. A program is a
// one-device identity: it holds the controller key itself (it is the
// master), never links another device and never sets up recovery.
type Identity struct {
	// PublicKey is the key that signs in, lowercase hex: this device's subkey
	// for a controlled identity, the key itself for a bare one.
	PublicKey string
	key       ed25519.PrivateKey

	mu         sync.Mutex
	identityID string
	label      string
	program    bool
	cert       *SubkeyCert
	chain      *ControlChain
	controller ed25519.PrivateKey
	candidate  ed25519.PrivateKey
	// blobKeyHex is kept for a key file made by a client: a program has no
	// synced preferences, but must not drop what it loaded.
	blobKeyHex string
}

// IdentityFromSeed builds a bare key from a 32-byte Ed25519 seed that the
// operator keeps in a file or environment variable. It signs in as itself:
// no devices, no E2E DMs, no voice keys. A program that needs those holds a
// controlled identity (CreateProgramIdentity) instead.
func IdentityFromSeed(seed []byte) (*Identity, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("wavvon: an Ed25519 seed is 32 bytes, got %d", len(seed))
	}
	key := ed25519.NewKeyFromSeed(seed)
	return &Identity{PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), key: key}, nil
}

// IdentityFromHexSeed is IdentityFromSeed for a seed written as 64 hex characters.
func IdentityFromHexSeed(seed string) (*Identity, error) {
	b, err := hex.DecodeString(strings.TrimSpace(seed))
	if err != nil {
		return nil, fmt.Errorf("wavvon: seed is not hex: %w", err)
	}
	return IdentityFromSeed(b)
}

// ProgramIdentityOptions configure CreateProgramIdentity.
type ProgramIdentityOptions struct {
	// DeviceLabel is this device's name in the identity's device list.
	DeviceLabel string
	// IssuedAt is the genesis time in unix seconds; 0 is now.
	IssuedAt uint64
}

func randomSigner() (ed25519.PrivateKey, error) {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	return k, err
}

// CreateProgramIdentity makes a new program identity (identity-control.md
// section 2, identity-control-rollout.md section 2): a genesis key that signs
// record 0 and is then dropped, a controller key and this device's subkey,
// both random, and the subkey's cert in era 0. No home hub and no recovery:
// the program names its home hub with Devices.PublishHomeHubs. Persist
// KeyFile: losing it loses the identity for good.
func CreateProgramIdentity(opts ProgramIdentityOptions) (*Identity, error) {
	issuedAt := opts.IssuedAt
	if issuedAt == 0 {
		issuedAt = unixNow()
	}
	genesis, err := randomSigner()
	if err != nil {
		return nil, err
	}
	controller, err := randomSigner()
	if err != nil {
		return nil, err
	}
	subkey, err := randomSigner()
	if err != nil {
		return nil, err
	}
	sub := signer{subkey}
	g := buildGenesisRecord(signer{genesis}, signer{controller}.public(), sub.public(), issuedAt)
	clear(genesis)
	chain, err := VerifyControlChain(g.IdentityID, []ControlRecord{g})
	if err != nil {
		return nil, err
	}
	cert := buildSubkeyCert(signer{controller}, g.IdentityID, 0, sub.public(), opts.DeviceLabel, issuedAt, nil)
	return &Identity{
		PublicKey: sub.public(), key: subkey, identityID: g.IdentityID, label: opts.DeviceLabel,
		program: true, cert: &cert, chain: chain, controller: controller,
	}, nil
}

type keyFile struct {
	Format            string          `json:"format"`
	V                 int             `json:"v"`
	IdentityID        string          `json:"identity_id"`
	DeviceLabel       string          `json:"device_label"`
	SubkeySeedHex     string          `json:"subkey_seed_hex"`
	Cert              SubkeyCert      `json:"cert"`
	Control           []ControlRecord `json:"control"`
	ControllerSeedHex string          `json:"controller_seed_hex,omitempty"`
	CandidateSeedHex  string          `json:"candidate_seed_hex,omitempty"`
	BlobKeyHex        string          `json:"blob_key_hex,omitempty"`
	Program           bool            `json:"program,omitempty"`
}

func seedKey(hexSeed, what string) (ed25519.PrivateKey, error) {
	b, err := hex.DecodeString(hexSeed)
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, fmt.Errorf("wavvon: the key file's %s is not 32 bytes of hex", what)
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// LoadIdentity reads a key file (KeyFile's output, or one the TypeScript SDK
// wrote). The chain is verified, the cert must name the subkey and be live at
// the head, and a controller key that is not the head's is dropped.
func LoadIdentity(data []byte) (*Identity, error) {
	var f keyFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("wavvon: not a key file: %w", err)
	}
	if f.Format != IdentityKeysFormat || f.V != 1 {
		return nil, errors.New("wavvon: not a Wavvon identity key file")
	}
	chain, err := VerifyControlChain(f.IdentityID, f.Control)
	if err != nil {
		return nil, err
	}
	subkey, err := seedKey(f.SubkeySeedHex, "subkey seed")
	if err != nil {
		return nil, err
	}
	id := &Identity{
		PublicKey: signer{subkey}.public(), key: subkey, identityID: f.IdentityID, label: f.DeviceLabel,
		program: f.Program, chain: chain, blobKeyHex: f.BlobKeyHex,
	}
	cert := f.Cert
	if cert.SubkeyPubkey != id.PublicKey || chain.VerifyCert(&cert) != nil {
		return nil, chainErr("the cert does not link this device's subkey under the chain's head")
	}
	id.cert = &cert
	if f.ControllerSeedHex != "" {
		if id.controller, err = seedKey(f.ControllerSeedHex, "controller seed"); err != nil {
			return nil, err
		}
		if (signer{id.controller}).public() != chain.HeadController() {
			id.controller = nil
		}
	}
	if f.CandidateSeedHex != "" {
		if id.candidate, err = seedKey(f.CandidateSeedHex, "candidate seed"); err != nil {
			return nil, err
		}
	}
	return id, nil
}

// KeyFile is the key file to persist. It holds secrets: keep it as private
// as any private key, and never send it anywhere. A bare key has none.
func (id *Identity) KeyFile() ([]byte, error) {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.chain == nil {
		return nil, ErrNoIdentityControl
	}
	f := keyFile{
		Format: IdentityKeysFormat, V: 1, IdentityID: id.identityID, DeviceLabel: id.label,
		SubkeySeedHex: hex.EncodeToString(id.key.Seed()), Cert: *id.cert, Control: id.chain.Records(),
		BlobKeyHex: id.blobKeyHex, Program: id.program,
	}
	if id.controller != nil {
		f.ControllerSeedHex = hex.EncodeToString(id.controller.Seed())
	}
	if id.candidate != nil {
		f.CandidateSeedHex = hex.EncodeToString(id.candidate.Seed())
	}
	return json.MarshalIndent(f, "", "  ")
}

// ErrNoIdentityControl: the call needs a controlled identity
// (CreateProgramIdentity, LoadIdentity), and the client signs in with a bare
// key.
var ErrNoIdentityControl = errors.New("wavvon: this needs a controlled identity (CreateProgramIdentity or LoadIdentity), not a bare key")

// NotMasterError: only the master device signs certs, unlinks, idle limits,
// the home hub list and transfers, and this device is not the master.
type NotMasterError struct{ What string }

func (e *NotMasterError) Error() string { return "wavvon: only the master device can " + e.What }

// Sign signs message with the key that signs in.
func (id *Identity) Sign(message []byte) []byte { return ed25519.Sign(id.key, message) }

// IdentityID is the stable identity id: what contacts pin and hubs seat. ""
// for a bare key.
func (id *Identity) IdentityID() string {
	id.mu.Lock()
	defer id.mu.Unlock()
	return id.identityID
}

// Cert is this device's cert, nil for a bare key.
func (id *Identity) Cert() *SubkeyCert {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.cert == nil {
		return nil
	}
	c := *id.cert
	return &c
}

// Chain is the control chain as this device last saw it: its own pin. Nil
// for a bare key.
func (id *Identity) Chain() *ControlChain {
	id.mu.Lock()
	defer id.mu.Unlock()
	return id.chain
}

// ControlChain is Chain's records, genesis first; nil for a bare key.
func (id *Identity) ControlChain() []ControlRecord {
	if c := id.Chain(); c != nil {
		return c.Records()
	}
	return nil
}

// DeviceLabel is this device's name in the identity's device list.
func (id *Identity) DeviceLabel() string {
	id.mu.Lock()
	defer id.mu.Unlock()
	return id.label
}

// IsProgram reports a program identity: one device, never linked, never
// recovered.
func (id *Identity) IsProgram() bool {
	id.mu.Lock()
	defer id.mu.Unlock()
	return id.program
}

// IsMaster reports whether this device holds the head's controller key.
func (id *Identity) IsMaster() bool {
	id.mu.Lock()
	defer id.mu.Unlock()
	return id.controller != nil
}

// loginProof is what /auth/verify needs beside the signature: nil for a bare
// key.
func (id *Identity) loginProof() (*SubkeyCert, []ControlRecord) {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.cert == nil || id.chain == nil {
		return nil, nil
	}
	c := *id.cert
	return &c, id.chain.Records()
}

// master is the controller key and the head it signs in, or *NotMasterError.
func (id *Identity) master(what string) (signer, *ControlChain, error) {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.chain == nil {
		return signer{}, nil, ErrNoIdentityControl
	}
	if id.controller == nil {
		return signer{}, nil, &NotMasterError{What: what}
	}
	return signer{id.controller}, id.chain, nil
}

// device is the subkey as a signer.
func (id *Identity) device() signer { return signer{id.key} }

// ChainChange is what changed when a newer chain was adopted.
type ChainChange struct {
	Verdict ChainVerdict
	// Transfer: the master device changed.
	Transfer bool
	// Recovery: the identity was recovered; every device of the old era is
	// unlinked.
	Recovery bool
	// BecameMaster: this device's controller candidate was taken.
	BecameMaster bool
	// LostMaster: this device handed the master role over or lost it to a
	// recovery; its controller key is dropped.
	LostMaster bool
	// Unlinked: this device's cert is dead at the new head.
	Unlinked bool
}

// AdoptChain takes a chain read from the home hubs (or announced by
// identity_control_changed). It is verified here; one below what this device
// holds is a *ControlRollbackError, two transfers an *IdentityConflictError,
// and a losing fork changes nothing. A controller key that is no longer the
// head's is dropped. Persist KeyFile afterwards.
func (id *Identity) AdoptChain(records []ControlRecord, hubURL string) (ChainChange, error) {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.chain == nil {
		return ChainChange{}, ErrNoIdentityControl
	}
	fetched, err := VerifyControlChain(id.identityID, records)
	if err != nil {
		return ChainChange{}, err
	}
	cmp, err := CompareChains(id.chain, fetched, hubURL)
	if err != nil {
		return ChainChange{}, err
	}
	if cmp.Verdict == ChainSame || cmp.Verdict == ChainLoses {
		return ChainChange{Verdict: ChainSame}, nil
	}
	from := id.chain.Sequence() + 1
	if cmp.Verdict == ChainReplaced {
		from = cmp.At
	}
	change := ChainChange{Verdict: cmp.Verdict}
	for _, r := range fetched.records[from:] {
		change.Transfer = change.Transfer || r.Kind == ControlTransfer
		change.Recovery = change.Recovery || r.Kind == ControlRecovery
	}
	id.chain = fetched
	head := fetched.HeadController()
	switch {
	case id.candidate != nil && (signer{id.candidate}).public() == head:
		id.controller, id.candidate = id.candidate, nil
		change.BecameMaster = true
	default:
		if id.controller != nil && (signer{id.controller}).public() != head {
			id.controller = nil
			change.LostMaster = true
		}
		id.candidate = nil
	}
	if fetched.VerifyCert(id.cert) != nil {
		change.Unlinked = true
	}
	return change, nil
}

func unixNow() uint64 { return uint64(time.Now().Unix()) }
