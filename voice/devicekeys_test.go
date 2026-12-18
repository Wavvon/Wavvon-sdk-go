package voice

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	wavvon "github.com/Wavvon/Wavvon-sdk-go"
)

// certHub answers login and accepts device certs: enough for a device record.
func certHub(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/info":
			_, _ = w.Write([]byte(`{"public_key":"aa","capabilities":[]}`))
		case "/auth/challenge":
			_, _ = w.Write([]byte(`{"challenge":"` + strings.Repeat("00", 32) + `","scheme":"tagged-v2"}`))
		case "/auth/verify":
			_, _ = w.Write([]byte(`{"token":"t","scope":"member"}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func deviceClient(t *testing.T, hub string, seed byte) (*wavvon.Client, wavvon.DeviceKeyRecord) {
	t.Helper()
	c, err := wavvon.NewClient(wavvon.ClientOptions{HubURL: hub, Seed: bytes.Repeat([]byte{seed}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := c.Devices().OwnRecord(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return c, rec
}

func received(from string, fromID uint16, senderDevice, recipientDevice string, ct []byte, nonce [12]byte) (*wavvon.UnknownEvent, map[string]any) {
	m := map[string]any{
		"type": "voice_key_received", "channel_id": "c", "from_pubkey": from, "from_sender_id": float64(fromID),
		"sender_device_id": senderDevice, "recipient_device_id": recipientDevice,
		"ciphertext_hex": hex.EncodeToString(ct), "nonce_hex": hex.EncodeToString(nonce[:]),
	}
	raw, _ := json.Marshal(m)
	return &wavvon.UnknownEvent{RawType: "voice_key_received", Raw: raw}, m
}

func TestAKeyIsUnwrappedOnlyWithTheRecordItsSenderJoinedWith(t *testing.T) {
	hub := certHub(t)
	alice, aliceRec := deviceClient(t, hub, 1)
	bob, bobRec := deviceClient(t, hub, 2)
	v := &Voice{
		q: newQueue(), channelID: "c", client: bob, devices: bob.Devices(), record: bobRec,
		roster: map[uint16]Participant{}, remote: map[remoteID]remoteKey{}, marks: map[markID]uint64{},
		records: map[string]wavvon.DeviceKeyRecord{}, checked: map[string]checkedKey{}, waiting: map[string][]pending{},
	}
	v.ctx, v.cancel = context.WithCancel(context.Background())
	defer v.cancel()

	key, salt := freshKey()
	bobDH, _ := hex.DecodeString(bobRec.DHPubkeyHex)
	ct, nonce, err := alice.Devices().VoiceKeyWrap([32]byte(bobDH), "c", key, salt, 7)
	if err != nil {
		t.Fatal(err)
	}
	from := alice.Identity.PublicKey

	// Wrapped to another device of bob's: not this one's.
	e, m := received(from, 5, aliceRec.DeviceID, strings.Repeat("f", 32), ct, nonce)
	v.handleVoice(e, m, bob.Identity.PublicKey)
	// Before alice's join is seen: held, not dropped.
	e, m = received(from, 5, aliceRec.DeviceID, bobRec.DeviceID, ct, nonce)
	v.handleVoice(e, m, bob.Identity.PublicKey)
	time.Sleep(50 * time.Millisecond)
	v.keysMu.Lock()
	held := len(v.waiting[from])
	v.keysMu.Unlock()
	if held != 1 {
		t.Fatalf("held %d bundles, want 1", held)
	}

	joined := map[string]any{"type": "voice_participant_joined", "channel_id": "c", "participant": map[string]any{
		"public_key": from, "sender_id": float64(5), "device_record": aliceRec,
	}}
	raw, _ := json.Marshal(joined)
	var jm map[string]any
	_ = json.Unmarshal(raw, &jm)
	v.handleVoice(&wavvon.UnknownEvent{RawType: "voice_participant_joined", Raw: raw}, jm, bob.Identity.PublicKey)

	deadline := time.Now().Add(2 * time.Second)
	for {
		v.mu.Lock()
		got, ok := v.remote[remoteID{from, 7}]
		v.mu.Unlock()
		if ok {
			if got.key != key || got.salt != salt {
				t.Fatal("unwrapped another key")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the held bundle was never unwrapped")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if p := v.roster[5]; p.DeviceID != aliceRec.DeviceID {
		t.Fatalf("roster device %q", p.DeviceID)
	}

	// The same device id with another key is skipped and reported.
	forged := aliceRec
	forged.DHPubkeyHex = bobRec.DHPubkeyHex
	v.keysMu.Lock()
	v.records[from] = forged
	v.checked = map[string]checkedKey{}
	v.keysMu.Unlock()
	if _, ok, skip, fatal := v.deviceKey(from, ""); !ok || skip == nil || fatal != nil {
		t.Fatalf("a forged record: ok %v skip %v fatal %v", ok, skip, fatal)
	}
}
