package wavvon

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestProgramIdentityRoundTripsThroughItsKeyFile(t *testing.T) {
	id, err := CreateProgramIdentity(ProgramIdentityOptions{DeviceLabel: "echo bot", IssuedAt: 1700000000})
	if err != nil {
		t.Fatal(err)
	}
	if !id.IsMaster() || !id.IsProgram() || id.IdentityID() == id.PublicKey || id.Chain().Sequence() != 0 {
		t.Fatalf("a fresh program identity: master %v program %v", id.IsMaster(), id.IsProgram())
	}
	if err := id.Chain().VerifyCert(id.Cert()); err != nil {
		t.Fatal(err)
	}
	if id.Chain().MasterSubkey() != id.PublicKey {
		t.Fatal("the genesis does not name this device as the master")
	}
	raw, err := id.KeyFile()
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	_ = json.Unmarshal(raw, &f)
	if f["format"] != IdentityKeysFormat || f["program"] != true || f["controller_seed_hex"] == nil {
		t.Fatalf("key file %s", raw)
	}
	back, err := LoadIdentity(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.PublicKey != id.PublicKey || back.IdentityID() != id.IdentityID() || !back.IsMaster() || back.DeviceLabel() != "echo bot" {
		t.Fatalf("loaded %+v", back)
	}

	bad := strings.Replace(string(raw), `"v": 1`, `"v": 2`, 1)
	if _, err := LoadIdentity([]byte(bad)); err == nil {
		t.Fatal("a key file of another version loaded")
	}
	other, _ := CreateProgramIdentity(ProgramIdentityOptions{})
	otherRaw, _ := other.KeyFile()
	var mixed, o map[string]any
	_ = json.Unmarshal(raw, &mixed)
	_ = json.Unmarshal(otherRaw, &o)
	mixed["cert"] = o["cert"]
	m, _ := json.Marshal(mixed)
	if _, err := LoadIdentity(m); err == nil {
		t.Fatal("a key file whose cert is another identity's loaded")
	}

	bare, _ := IdentityFromSeed(make([]byte, 32))
	if _, err := bare.KeyFile(); !errors.Is(err, ErrNoIdentityControl) {
		t.Fatalf("bare key file: %v", err)
	}
	if bare.IdentityID() != "" || bare.Cert() != nil || bare.ControlChain() != nil {
		t.Fatal("a bare key has an identity")
	}
}

func TestAdoptChainFollowsTransfersAndRefusesRollback(t *testing.T) {
	id, _ := CreateProgramIdentity(ProgramIdentityOptions{DeviceLabel: "bot"})
	before := id.ControlChain()
	ctrl, chain, _ := id.master("test")

	// A transfer to another device keeps this one linked but takes the master role.
	t1 := transferOf(t, ctrl, chain, 1700000100, id.PublicKey)
	change, err := id.AdoptChain(append(before, t1), "")
	if err != nil {
		t.Fatal(err)
	}
	if change.Verdict != ChainAdvances || !change.Transfer || !change.LostMaster || change.Unlinked || id.IsMaster() {
		t.Fatalf("after a transfer: %+v", change)
	}
	if id.Chain().Sequence() != 1 {
		t.Fatal("the chain did not advance")
	}
	var nm *NotMasterError
	if _, _, err := id.master("x"); !errors.As(err, &nm) {
		t.Fatalf("still master: %v", err)
	}

	var rollback *ControlRollbackError
	if _, err := id.AdoptChain(before, "https://behind.example"); !errors.As(err, &rollback) || rollback.HubURL != "https://behind.example" {
		t.Fatalf("rollback: %v", err)
	}
	if change, err := id.AdoptChain(append(before, t1), ""); err != nil || change.Verdict != ChainSame {
		t.Fatalf("same: %+v %v", change, err)
	}
	if _, err := id.AdoptChain(append(before, t1)[1:], ""); err == nil {
		t.Fatal("a chain without genesis was adopted")
	}

	// A key file written after the transfer loads without a controller.
	raw, _ := id.KeyFile()
	back, err := LoadIdentity(raw)
	if err != nil || back.IsMaster() || back.Chain().Sequence() != 1 {
		t.Fatalf("reload: %v", err)
	}
}
