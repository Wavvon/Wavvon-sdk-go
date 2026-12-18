package wavvon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// dmHub is an in-process hub with just enough of the device-key and DM
// routes for the multi-device flows: certs, designations, device records with
// retirements and detachment, conversations and messages with the 409
// devices_changed check. Each bearer token is the caller's public key.
type dmHub struct {
	mu      sync.Mutex
	url     string
	certs   map[string]string // subkey -> master
	desig   map[string]json.RawMessage
	devices map[string]map[string]*hubDevice // master -> device id -> device
	convs   map[string][]string
	msgs    map[string][]map[string]any
	next    int
	log     []string
	leftOut []string
}

type hubDevice struct {
	record   json.RawMessage
	policy   json.RawMessage
	retired  json.RawMessage
	detached bool
	seen     uint64
}

func newDMHub(t *testing.T) *dmHub {
	h := &dmHub{
		certs: map[string]string{}, desig: map[string]json.RawMessage{},
		devices: map[string]map[string]*hubDevice{}, convs: map[string][]string{}, msgs: map[string][]map[string]any{},
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	h.url = srv.URL
	return h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *dmHub) masterOf(pubkey string) string {
	if m, ok := h.certs[pubkey]; ok {
		return m
	}
	return pubkey
}

func (h *dmHub) listOf(master string) map[string]any {
	devs, rets, det := []any{}, []any{}, []any{}
	for _, d := range h.devices[master] {
		switch {
		case d.retired != nil:
			rets = append(rets, d.retired)
		case d.detached:
			det = append(det, map[string]any{"record": d.record, "idle_policy": d.policy, "detached_at": 1})
		default:
			devs = append(devs, map[string]any{"record": d.record, "idle_policy": d.policy, "last_seen_at": d.seen})
		}
	}
	return map[string]any{"devices": devs, "retirements": rets, "detached": det}
}

func (h *dmHub) live(master string) []string {
	var out []string
	for id, d := range h.devices[master] {
		if d.retired == nil && !d.detached {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func (h *dmHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.log = append(h.log, r.Method+" "+r.URL.Path)
	var body json.RawMessage
	_ = json.NewDecoder(r.Body).Decode(&body)
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	me := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case r.URL.Path == "/info":
		writeJSON(w, 200, map[string]any{"public_key": "aa", "capabilities": []string{"dms.devices", "voice.devicekeys"}})
	case r.URL.Path == "/auth/challenge":
		writeJSON(w, 200, map[string]string{"challenge": strings.Repeat("00", 32), "scheme": "tagged-v2"})
	case r.URL.Path == "/auth/verify":
		var v struct {
			PublicKey string `json:"public_key"`
		}
		_ = json.Unmarshal(body, &v)
		writeJSON(w, 200, map[string]string{"token": v.PublicKey, "scope": "member", "canonical_pubkey": v.PublicKey})
	case parts[0] == "identity" && len(parts) == 3 && parts[2] == "devices":
		var c SubkeyCert
		_ = json.Unmarshal(body, &c)
		if c.SubkeyPubkey != me || c.Verify() != nil {
			writeJSON(w, 403, map[string]string{"error": "forbidden"})
			return
		}
		h.certs[c.SubkeyPubkey] = c.MasterPubkey
		writeJSON(w, 200, map[string]any{})
	case parts[0] == "identity" && len(parts) == 3 && parts[2] == "designation":
		if r.Method == http.MethodPost {
			h.desig[parts[1]] = body
			writeJSON(w, 200, map[string]any{})
		} else if d, ok := h.desig[parts[1]]; ok {
			writeJSON(w, 200, d)
		} else {
			writeJSON(w, 404, map[string]string{"error": "not_found"})
		}
	case parts[0] == "identity" && len(parts) == 3 && parts[2] == "device-keys" && r.Method == http.MethodPut:
		var b struct {
			Record     json.RawMessage `json:"record"`
			IdlePolicy json.RawMessage `json:"idle_policy"`
		}
		_ = json.Unmarshal(body, &b)
		var rec DeviceKeyRecord
		_ = json.Unmarshal(b.Record, &rec)
		if rec.Verify() != nil || rec.MasterPubkey != parts[1] {
			writeJSON(w, 400, map[string]string{"error": "bad_record"})
			return
		}
		if h.devices[rec.MasterPubkey] == nil {
			h.devices[rec.MasterPubkey] = map[string]*hubDevice{}
		}
		d := h.devices[rec.MasterPubkey][rec.DeviceID]
		switch {
		case d == nil:
			d = &hubDevice{record: b.Record}
			h.devices[rec.MasterPubkey][rec.DeviceID] = d
		case d.retired != nil:
			writeJSON(w, 409, map[string]string{"error": "device_retired"})
			return
		case d.detached:
			writeJSON(w, 409, map[string]string{"error": "device_detached"})
			return
		}
		if len(b.IdlePolicy) > 0 {
			d.policy = b.IdlePolicy
		}
		writeJSON(w, 200, map[string]any{})
	case parts[0] == "identity" && len(parts) == 3 && parts[2] == "device-keys":
		master := h.masterOf(parts[1])
		if len(h.devices[master]) == 0 {
			writeJSON(w, 404, map[string]string{"error": "not_found"})
			return
		}
		writeJSON(w, 200, h.listOf(master))
	case parts[0] == "identity" && len(parts) == 5 && parts[4] == "seen":
		d := h.devices[parts[1]][parts[3]]
		switch {
		case d == nil:
			writeJSON(w, 404, map[string]string{"error": "not_found"})
		case d.detached:
			writeJSON(w, 409, map[string]string{"error": "device_detached"})
		default:
			d.seen = 100
			writeJSON(w, 200, map[string]any{})
		}
	case parts[0] == "identity" && len(parts) == 5 && parts[4] == "retire":
		if d := h.devices[parts[1]][parts[3]]; d != nil {
			d.retired = body
		}
		writeJSON(w, 200, map[string]any{})
	case r.URL.Path == "/conversations" && r.Method == http.MethodPost:
		var b struct {
			Members []string `json:"members"`
		}
		_ = json.Unmarshal(body, &b)
		members := []string{me, b.Members[0]}
		for id, m := range h.convs {
			if slices.Equal(m, members) || slices.Equal(m, []string{members[1], members[0]}) {
				writeJSON(w, 200, map[string]any{"id": id, "conv_type": "dm", "members": m})
				return
			}
		}
		id := fmt.Sprintf("conv-%d", len(h.convs)+1)
		h.convs[id] = members
		writeJSON(w, 201, map[string]any{"id": id, "conv_type": "dm", "members": members})
	case parts[0] == "conversations" && len(parts) == 2:
		writeJSON(w, 200, map[string]any{"id": parts[1], "conv_type": "dm", "members": h.convs[parts[1]]})
	case parts[0] == "conversations" && len(parts) == 3 && r.Method == http.MethodGet:
		rows := h.msgs[parts[1]]
		if rows == nil {
			rows = []map[string]any{}
		}
		writeJSON(w, 200, rows)
	case parts[0] == "conversations" && len(parts) == 3:
		var b struct {
			Envelope DMEnvelopeV3 `json:"encrypted_envelope"`
			LeftOut  []string     `json:"left_out_devices"`
		}
		_ = json.Unmarshal(body, &b)
		env := b.Envelope
		if _, _, err := verifyEnvelope(parts[1], &env, me); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		var got []string
		for _, s := range env.Slots {
			got = append(got, s.DeviceID)
		}
		var want, all []string
		masters := map[string]any{}
		for _, m := range h.convs[parts[1]] {
			master := h.masterOf(m)
			masters[master] = h.listOf(master)
			for _, id := range h.live(master) {
				all = append(all, id)
				if id != env.SenderDeviceID {
					want = append(want, id)
				}
			}
		}
		for _, id := range b.LeftOut {
			if !slices.Contains(all, id) || slices.Contains(got, id) {
				writeJSON(w, 400, map[string]string{"error": "left_out_devices"})
				return
			}
		}
		h.leftOut = b.LeftOut
		got = append(got, b.LeftOut...)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			writeJSON(w, 409, map[string]any{"error": "devices_changed", "masters": masters})
			return
		}
		h.next++
		raw, _ := json.Marshal(env)
		h.msgs[parts[1]] = append(h.msgs[parts[1]], map[string]any{
			"id": env.MessageID, "conversation_id": parts[1], "sender": me, "created_at": h.next,
			"is_encrypted": true, "content": "[encrypted]", "encrypted_envelope": json.RawMessage(raw),
		})
		writeJSON(w, 201, map[string]any{"id": env.MessageID, "created_at": h.next})
	default:
		writeJSON(w, 404, map[string]string{"error": "no route " + r.URL.Path})
	}
}

func dmClient(t *testing.T, h *dmHub, seed byte, label string) *Client {
	t.Helper()
	c, err := NewClient(ClientOptions{HubURL: h.url, Seed: bytes.Repeat([]byte{seed}, 32), Device: DeviceOptions{Label: label}, Retry: RetryOptions{MaxAttempts: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Devices().Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Devices().Stop)
	return c
}

func readAll(t *testing.T, c *Client, conv string) map[string]DMMessage {
	t.Helper()
	msgs, err := c.DMs().Messages(context.Background(), conv, MessagesPage{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]DMMessage{}
	for _, m := range msgs {
		out[m.ID] = m
	}
	return out
}

type eventLog struct {
	mu sync.Mutex
	ev []DeviceEvent
}

func (l *eventLog) add(e DeviceEvent) { l.mu.Lock(); l.ev = append(l.ev, e); l.mu.Unlock() }

func (l *eventLog) all() []DeviceEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.ev)
}

func TestEveryDeviceReadsAndWritesEveryDM(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	alice := dmClient(t, h, 1, "alice-1")
	bob := dmClient(t, h, 2, "bob")

	// The device publishes its idle setting with the default and names its hub.
	own, _ := alice.Devices().OwnKey()
	var policy DeviceIdlePolicy
	_ = json.Unmarshal(h.devices[alice.Identity.MasterPublicKey()][own.DeviceID].policy, &policy)
	if policy.MaxIdleDays != DefaultIdleDays || h.desig[alice.Identity.MasterPublicKey()] == nil {
		t.Fatalf("published policy %+v, designation %s", policy, h.desig[alice.Identity.MasterPublicKey()])
	}

	conv, err := alice.DMs().CreateConversation(ctx, bob.Identity.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	first, err := alice.DMs().SendText(ctx, conv.ID, "hello bob")
	if err != nil {
		t.Fatal(err)
	}
	if first.Devices != 1 || !first.Stashed {
		t.Fatalf("sent %+v", first)
	}
	if m := readAll(t, bob, conv.ID)[first.ID]; m.Err != nil || m.Content.Content != "hello bob" {
		t.Fatalf("bob reads %+v", m)
	}
	if m := readAll(t, alice, conv.ID)[first.ID]; m.Err != nil || m.Content.Content != "hello bob" {
		t.Fatalf("alice reads her own %+v", m)
	}

	// A second install of the same account: a new device under the same master.
	var bobEvents eventLog
	bob.Devices().OnEvent(bobEvents.add)
	alice2 := dmClient(t, h, 1, "alice-2")
	if m := readAll(t, alice2, conv.ID)[first.ID]; !errors.Is(m.Err, ErrDMNotForThisDevice) {
		t.Fatalf("a message from before the link: %+v", m)
	}

	// Bob's list is cached without alice-2: the hub refuses, Bob refreshes and seals again.
	reply, err := bob.DMs().SendText(ctx, conv.ID, "hi both")
	if err != nil {
		t.Fatal(err)
	}
	if reply.Devices != 2 {
		t.Fatalf("reply sealed to %d devices", reply.Devices)
	}
	if !slices.ContainsFunc(bobEvents.all(), func(e DeviceEvent) bool {
		a, ok := e.(DeviceAdded)
		return ok && a.Record.Label == "alice-2" && !a.Own
	}) {
		t.Fatalf("no DeviceAdded notice: %#v", bobEvents.all())
	}
	for _, c := range []*Client{alice, alice2} {
		if m := readAll(t, c, conv.ID)[reply.ID]; m.Err != nil || m.Content.Content != "hi both" {
			t.Fatalf("a device of alice reads %+v", m)
		}
	}

	// What one of alice's devices sends, the other reads.
	fromTwo, err := alice2.DMs().SendText(ctx, conv.ID, "from my phone")
	if err != nil {
		t.Fatal(err)
	}
	if fromTwo.Devices != 2 {
		t.Fatalf("sealed to %d devices", fromTwo.Devices)
	}
	// The hub tells alice's first device its list changed when alice-2 published.
	alice.Devices().HandleEvent(ctx, &DMDevicesChanged{Master: alice.Identity.MasterPublicKey()})
	for _, c := range []*Client{alice, bob, alice2} {
		if m := readAll(t, c, conv.ID)[fromTwo.ID]; m.Err != nil || m.Content.Content != "from my phone" {
			t.Fatalf("reads %+v", m)
		}
	}
	// Read again: the ratchet key is spent, the kept copy answers.
	alice.DMs().plain = map[string]DMPlaintext{}
	if m := readAll(t, alice, conv.ID)[fromTwo.ID]; m.Err != nil {
		t.Fatalf("re-read: %v", m.Err)
	}

	// Alice-2 retires itself: senders stop wrapping for it.
	if _, err := alice2.Devices().Retire(ctx, ""); err != nil {
		t.Fatal(err)
	}
	bob.Devices().HandleEvent(ctx, &DMDevicesChanged{Master: alice.Identity.MasterPublicKey()})
	last, err := bob.DMs().SendText(ctx, conv.ID, "just you")
	if err != nil {
		t.Fatal(err)
	}
	if last.Devices != 1 {
		t.Fatalf("sealed to %d devices after a retirement", last.Devices)
	}
	if !slices.ContainsFunc(bobEvents.all(), func(e DeviceEvent) bool {
		// A retirement signed by the device itself cannot be checked once the
		// hub stops listing its record, so it reads as gone, as in the
		// reference SDKs.
		r, ok := e.(DeviceRemoved)
		return ok && r.Label == "alice-2"
	}) {
		t.Fatalf("no DeviceRemoved notice: %#v", bobEvents.all())
	}
}

func TestAChangedKeyBlocksOnlyThatDevice(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	alice := dmClient(t, h, 1, "alice-1")
	alice2 := dmClient(t, h, 1, "alice-2")
	bob := dmClient(t, h, 2, "bob")
	conv, err := bob.DMs().CreateConversation(ctx, alice.Identity.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := bob.DMs().SendText(ctx, conv.ID, "one"); err != nil || s.Devices != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	var events eventLog
	bob.Devices().OnEvent(events.add)

	// The hub now serves alice-2's device id under another key, validly signed.
	master := alice.Identity.MasterPublicKey()
	k2, _ := alice2.Devices().OwnKey()
	cert, _ := alice2.Devices().OwnCert(ctx)
	other := x25519Pub(randomKey())
	forged := buildDeviceKeyRecord(alice2.Identity.key, cert, k2.DeviceID, fmt.Sprintf("%x", other[:]), "alice-2", 9)
	raw, _ := json.Marshal(forged)
	h.mu.Lock()
	h.devices[master][k2.DeviceID].record = raw
	h.mu.Unlock()

	list, err := bob.Devices().List(ctx, alice.Identity.PublicKey, ListOptions{Fresh: true})
	if err != nil {
		t.Fatal(err)
	}
	blocked := 0
	for _, d := range list.Devices {
		if d.Blocked {
			blocked++
		}
	}
	if blocked != 1 || !slices.ContainsFunc(events.all(), func(e DeviceEvent) bool {
		c, ok := e.(DeviceKeyChanged)
		return ok && c.DeviceID == k2.DeviceID
	}) {
		t.Fatalf("blocked %d, events %#v", blocked, events.all())
	}
	// Only that device is left out: the send still reaches alice-1, and the
	// blocked one is named so the hub accepts it (Wavvon-server#656).
	s, err := bob.DMs().SendText(ctx, conv.ID, "two")
	if err != nil || s.Devices != 1 {
		t.Fatalf("send with one device blocked: %+v %v", s, err)
	}
	h.mu.Lock()
	left := slices.Clone(h.leftOut)
	h.mu.Unlock()
	if !slices.Equal(left, []string{k2.DeviceID}) {
		t.Fatalf("left_out_devices %v, want %v", left, []string{k2.DeviceID})
	}
	got, err := alice.DMs().Messages(ctx, conv.ID, MessagesPage{})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(got); n != 2 || got[1].Err != nil || got[1].Content.Content != "two" {
		t.Fatalf("alice-1 reads %#v", got)
	}
	if err := bob.Devices().AcceptDeviceKey(master, k2.DeviceID); err != nil {
		t.Fatal(err)
	}
	list, _ = bob.Devices().List(ctx, master, ListOptions{})
	for _, d := range list.Devices {
		if d.Blocked {
			t.Fatal("still blocked after AcceptDeviceKey")
		}
	}
}

func TestAnotherMasterBlocksTheConversation(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	alice := dmClient(t, h, 1, "alice")
	bob := dmClient(t, h, 2, "bob")
	conv, _ := bob.DMs().CreateConversation(ctx, alice.Identity.PublicKey)
	if _, err := bob.DMs().SendText(ctx, conv.ID, "one"); err != nil {
		t.Fatal(err)
	}
	// The hub now says alice's key belongs to mallory's master.
	mallory := dmClient(t, h, 3, "mallory")
	h.mu.Lock()
	h.certs[alice.Identity.PublicKey] = mallory.Identity.MasterPublicKey()
	h.mu.Unlock()
	bob.Devices().Invalidate(alice.Identity.MasterPublicKey())
	bob.Devices().mu.Lock()
	delete(bob.Devices().masterOfKey, alice.Identity.PublicKey)
	bob.Devices().mu.Unlock()
	var mc *MasterChangedError
	if _, err := bob.DMs().SendText(ctx, conv.ID, "two"); !errors.As(err, &mc) || mc.Pinned != alice.Identity.MasterPublicKey() {
		t.Fatalf("send: %v", err)
	}
	if err := bob.DMs().PeerMasterChanged(ctx, conv); !errors.As(err, &mc) {
		t.Fatalf("PeerMasterChanged: %v", err)
	}
}

func TestADetachedDeviceGivesItselfUp(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	bob := dmClient(t, h, 2, "bob")
	var events eventLog
	bob.Devices().OnEvent(events.add)
	own, _ := bob.Devices().OwnKey()
	h.mu.Lock()
	h.devices[bob.Identity.MasterPublicKey()][own.DeviceID].detached = true
	h.mu.Unlock()
	var det *DeviceDetachedError
	if err := bob.Devices().Seen(ctx); !errors.As(err, &det) || det.DeviceID != own.DeviceID || det.MustRelink {
		t.Fatalf("seen: %v", err)
	}
	if !slices.ContainsFunc(events.all(), func(e DeviceEvent) bool { _, ok := e.(DeviceDetached); return ok }) {
		t.Fatal("no DeviceDetached notice")
	}
	h.mu.Lock()
	retired := h.devices[bob.Identity.MasterPublicKey()][own.DeviceID].retired
	h.mu.Unlock()
	if retired == nil {
		t.Fatal("the detached device did not retire itself")
	}
	// It publishes a fresh device on its next use.
	again, err := bob.Devices().Start(ctx)
	if err != nil || again.DeviceID == own.DeviceID {
		t.Fatalf("restart: %v, %s", err, again.DeviceID)
	}
}
