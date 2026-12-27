package wavvon

import (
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

// dmHub is an in-process hub with just enough of the identity, device-key
// and DM routes for the multi-device flows: logins with a cert and a control
// chain, chains and designations, device records with retirements, idle
// policies and detachment, conversations and messages with the 409
// devices_changed check. Each bearer token is the caller's signing key.
type dmHub struct {
	taken   int  // how many sends to answer id_taken
	lose    bool // sends are stored and their answer is lost
	mu      sync.Mutex
	url     string
	canon   map[string]string // signing key -> identity id
	chains  map[string][]ControlRecord
	desig   map[string]json.RawMessage
	devices map[string]map[string]*hubDevice // identity id -> device id -> device
	revoked []string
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
		canon: map[string]string{}, chains: map[string][]ControlRecord{}, desig: map[string]json.RawMessage{},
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

func (h *dmHub) chainOf(id string) *ControlChain {
	c, err := VerifyControlChain(id, h.chains[id])
	if err != nil {
		return nil
	}
	return c
}

func (h *dmHub) listOf(id string) map[string]any {
	devs, rets, det := []any{}, []any{}, []any{}
	for _, d := range h.devices[id] {
		switch {
		case d.retired != nil:
			rets = append(rets, d.retired)
		case d.detached:
			det = append(det, map[string]any{"record": d.record, "idle_policy": d.policy, "detached_at": 1})
		default:
			devs = append(devs, map[string]any{"record": d.record, "idle_policy": d.policy, "last_seen_at": d.seen})
		}
	}
	return map[string]any{"devices": devs, "retirements": rets, "detached": det, "control": h.chains[id]}
}

func (h *dmHub) live(id string) []string {
	var out []string
	for dev, d := range h.devices[id] {
		if d.retired == nil && !d.detached {
			out = append(out, dev)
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
	if h.taken > 0 && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/messages") {
		h.taken--
		http.Error(w, "id_taken", http.StatusConflict)
		return
	}
	if h.lose && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/messages") {
		defer http.Error(w, "", http.StatusBadGateway)
		w = httptest.NewRecorder()
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	me := h.canon[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	switch {
	case r.URL.Path == "/info":
		writeJSON(w, 200, map[string]any{"public_key": "aa", "capabilities": []string{"identity.control", "dms.devices", "voice.devicekeys", "dms.plaintext.v2", "dms.plaintext.signercert"}, "now": 5000})
	case r.URL.Path == "/auth/challenge":
		writeJSON(w, 200, map[string]string{"challenge": strings.Repeat("00", 32), "scheme": "tagged-v2"})
	case r.URL.Path == "/auth/verify":
		var v struct {
			PublicKey string          `json:"public_key"`
			Cert      *SubkeyCert     `json:"subkey_cert"`
			Chain     []ControlRecord `json:"control_chain"`
		}
		_ = json.Unmarshal(body, &v)
		canonical := v.PublicKey
		if v.Cert != nil {
			chain, err := VerifyControlChain(v.Cert.IdentityID, v.Chain)
			if err != nil || v.Cert.SubkeyPubkey != v.PublicKey || chain.VerifyCert(v.Cert) != nil {
				writeJSON(w, 401, map[string]string{"error": "bad cert"})
				return
			}
			canonical = v.Cert.IdentityID
			if len(v.Chain) > len(h.chains[canonical]) {
				h.chains[canonical] = v.Chain
			}
		}
		h.canon[v.PublicKey] = canonical
		writeJSON(w, 200, map[string]string{"token": v.PublicKey, "scope": "member", "canonical_pubkey": canonical})
	case parts[0] == "identity" && len(parts) == 3 && parts[2] == "control":
		var records []ControlRecord
		_ = json.Unmarshal(body, &records)
		if _, err := VerifyControlChain(parts[1], records); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		h.chains[parts[1]] = records
		writeJSON(w, 200, map[string]any{})
	case parts[0] == "identity" && len(parts) == 3 && parts[2] == "designation":
		if r.Method == http.MethodPost {
			var l HomeHubList
			_ = json.Unmarshal(body, &l)
			c := h.chainOf(parts[1])
			if c == nil {
				writeJSON(w, 409, map[string]string{"error": "no chain"})
				return
			}
			if c.VerifyHomeHubList(&l) != nil {
				writeJSON(w, 400, map[string]string{"error": "bad list"})
				return
			}
			h.desig[parts[1]] = body
			writeJSON(w, 200, map[string]any{})
		} else if d, ok := h.desig[parts[1]]; ok {
			writeJSON(w, 200, d)
		} else {
			writeJSON(w, 404, map[string]string{"error": "not_found"})
		}
	case parts[0] == "identity" && len(parts) == 3 && parts[2] == "revocations":
		var e RevocationEntry
		_ = json.Unmarshal(body, &e)
		if c := h.chainOf(parts[1]); c == nil || c.VerifyRevocation(&e) != nil {
			writeJSON(w, 400, map[string]string{"error": "bad revocation"})
			return
		}
		h.revoked = append(h.revoked, e.SubkeyPubkey)
		writeJSON(w, 200, map[string]any{})
	case parts[0] == "identity" && len(parts) == 3 && parts[2] == "device-keys" && r.Method == http.MethodPut:
		var b struct {
			Record json.RawMessage `json:"record"`
		}
		_ = json.Unmarshal(body, &b)
		var rec DeviceKeyRecord
		_ = json.Unmarshal(b.Record, &rec)
		if rec.IdentityID != parts[1] || rec.Verify(h.chainOf(parts[1])) != nil {
			writeJSON(w, 400, map[string]string{"error": "bad_record"})
			return
		}
		if h.devices[rec.IdentityID] == nil {
			h.devices[rec.IdentityID] = map[string]*hubDevice{}
		}
		d := h.devices[rec.IdentityID][rec.DeviceID]
		switch {
		case d == nil:
			h.devices[rec.IdentityID][rec.DeviceID] = &hubDevice{record: b.Record}
		case d.retired != nil:
			writeJSON(w, 409, map[string]string{"error": "device_retired"})
			return
		case d.detached:
			writeJSON(w, 409, map[string]string{"error": "device_detached"})
			return
		}
		writeJSON(w, 200, map[string]any{})
	case parts[0] == "identity" && len(parts) == 3 && parts[2] == "device-keys":
		if h.devices[parts[1]] == nil {
			writeJSON(w, 404, map[string]string{"error": "not_found"})
			return
		}
		writeJSON(w, 200, h.listOf(parts[1]))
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
	case parts[0] == "identity" && len(parts) == 5 && parts[4] == "idle-policy":
		var p DeviceIdlePolicy
		_ = json.Unmarshal(body, &p)
		d := h.devices[parts[1]][parts[3]]
		if d == nil || p.Verify(h.chainOf(parts[1])) != nil {
			writeJSON(w, 400, map[string]string{"error": "bad policy"})
			return
		}
		d.policy = body
		writeJSON(w, 200, map[string]any{})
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
		if _, err := verifyEnvelope(parts[1], &env, me, h.chainOf(me)); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		var got []string
		for _, s := range env.Slots {
			got = append(got, s.DeviceID)
		}
		var want, all []string
		lists := map[string]any{}
		for _, m := range h.convs[parts[1]] {
			lists[m] = h.listOf(m)
			for _, id := range h.live(m) {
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
			writeJSON(w, 409, map[string]any{"error": "devices_changed", "masters": lists})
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

func programIdentity(t *testing.T, label string) *Identity {
	t.Helper()
	id, err := CreateProgramIdentity(ProgramIdentityOptions{DeviceLabel: label})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// linkedDevice is another device of master's identity, certified by its
// controller: what a person's second install looks like to a program.
func linkedDevice(t *testing.T, master *Identity, label string) *Identity {
	t.Helper()
	ctrl, chain, err := master.master("link a device")
	if err != nil {
		t.Fatal(err)
	}
	k, err := randomSigner()
	if err != nil {
		t.Fatal(err)
	}
	cert := buildSubkeyCert(ctrl, chain.IdentityID(), chain.Sequence(), signer{k}.public(), label, unixNow(), nil)
	return &Identity{PublicKey: signer{k}.public(), key: k, identityID: chain.IdentityID(), label: label, cert: &cert, chain: chain}
}

func dmClient(t *testing.T, h *dmHub, id *Identity) *Client {
	t.Helper()
	c, err := NewClient(ClientOptions{HubURL: h.url, Identity: id, Retry: RetryOptions{MaxAttempts: 1}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if id.IsMaster() {
		if _, _, err := c.Devices().PublishHomeHubs(ctx, []string{h.url}); err != nil {
			t.Fatal(err)
		}
	} else if _, err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Devices().Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Devices().Stop)
	return c
}

func TestAPlaintextDMCarriesTheHubsTime(t *testing.T) {
	c := dmClient(t, newDMHub(t), programIdentity(t, "bot"))
	if now, err := c.hubNow(context.Background()); err != nil || now != 5000 {
		t.Fatalf("hubNow = %d, %v", now, err)
	}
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

func has[T DeviceEvent](l *eventLog, match func(T) bool) bool {
	return slices.ContainsFunc(l.all(), func(e DeviceEvent) bool {
		x, ok := e.(T)
		return ok && match(x)
	})
}

func TestNothingNamesAHomeHubByItself(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	id := programIdentity(t, "bot")
	c, err := NewClient(ClientOptions{HubURL: h.url, Identity: id, Retry: RetryOptions{MaxAttempts: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Devices().EnsurePublished(ctx); !errors.Is(err, ErrNoHomeHub) {
		t.Fatalf("publish with no home hub: %v", err)
	}
	if _, err := c.DMs().SendText(ctx, "conv-1", "hi"); !errors.Is(err, ErrNoHomeHub) {
		t.Fatalf("send with no home hub: %v", err)
	}
	h.mu.Lock()
	n := len(h.desig)
	h.mu.Unlock()
	if n != 0 {
		t.Fatal("a home hub was designated without the program asking")
	}
	// Voice needs no home hub: its record is signed and checked, never published.
	rec, err := c.Devices().VoiceRecord(ctx)
	if err != nil || rec.IdentityID != id.IdentityID() {
		t.Fatalf("voice record with no home hub: %+v %v", rec, err)
	}
	h.mu.Lock()
	n, published := len(h.desig), len(h.devices)
	h.mu.Unlock()
	if n != 0 || published != 0 {
		t.Fatal("the voice record published or designated something")
	}
	l, out, err := c.Devices().PublishHomeHubs(ctx, []string{h.url + "/"})
	if err != nil || !slices.Equal(out.Accepted, []string{h.url}) || l.Sequence != 1 || l.ControlSeq != 0 {
		t.Fatalf("publish: %+v %+v %v", l, out, err)
	}
	if hubs, err := c.Devices().HomeHubs(ctx); err != nil || !slices.Equal(hubs, []string{h.url}) {
		t.Fatalf("home hubs %v, %v", hubs, err)
	}
	if l, _, err := c.Devices().PublishHomeHubs(ctx, []string{h.url}); err != nil || l.Sequence != 2 {
		t.Fatalf("a second list: %+v %v", l, err)
	}
	// A device that is not the master cannot name home hubs.
	other := dmClient(t, h, linkedDevice(t, id, "phone"))
	var nm *NotMasterError
	if _, _, err := other.Devices().PublishHomeHubs(ctx, []string{h.url}); !errors.As(err, &nm) {
		t.Fatalf("not master: %v", err)
	}
	// A bare key has no identity to name hubs for.
	bare, _ := NewClient(ClientOptions{HubURL: h.url, Seed: make([]byte, 32)})
	if _, _, err := bare.Devices().PublishHomeHubs(ctx, []string{h.url}); !errors.Is(err, ErrNoIdentityControl) {
		t.Fatalf("bare key: %v", err)
	}
}

// Every read needs the same message key, which is good for one.
func TestAMessageReadTwiceAtTheSameMomentOpensBothTimes(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	bobID := programIdentity(t, "b")
	alice, bob := dmClient(t, h, programIdentity(t, "a")), dmClient(t, h, bobID)
	conv, err := alice.DMs().CreateConversation(ctx, bobID.IdentityID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.DMs().SendText(ctx, conv.ID, "one"); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msgs, err := bob.DMs().Messages(ctx, conv.ID, MessagesPage{})
			if err != nil || len(msgs) != 1 || msgs[0].Err != nil || msgs[0].Content.Content != "one" {
				t.Errorf("read: %+v %v", msgs, err)
			}
		}()
	}
	wg.Wait()
}

func TestTheCallersMessageIDIsKeptAndItsRefusalReachesTheCaller(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	bobID := programIdentity(t, "b")
	alice := dmClient(t, h, programIdentity(t, "a"))
	conv, err := alice.DMs().CreateConversation(ctx, bobID.IdentityID())
	if err != nil {
		t.Fatal(err)
	}
	_ = dmClient(t, h, bobID)
	const mine = "0b9f3f0e-6d5c-4f0e-9a53-0d2f2f6f4a11"
	refuse := func(n int) { h.mu.Lock(); h.taken = n; h.mu.Unlock() }
	sent, err := alice.DMs().SendWithID(ctx, conv.ID, mine, DMPlaintext{Content: "hi"})
	if err != nil || sent.ID != mine {
		t.Fatalf("sent %+v %v", sent, err)
	}
	refuse(1)
	var he *HubError
	if _, err = alice.DMs().SendWithID(ctx, conv.ID, mine, DMPlaintext{Content: "hi"}); !errors.As(err, &he) || he.Status != http.StatusConflict {
		t.Fatalf("the caller's refused id: %v", err)
	}
	// Made here: another one is made and the message goes.
	refuse(1)
	if sent, err = alice.DMs().SendText(ctx, conv.ID, "hello"); err != nil || sent.ID == mine {
		t.Fatalf("sent %+v %v", sent, err)
	}
}

func TestAMessageWhoseAnswerWasLostIsStillReadable(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	aliceID, bobID := programIdentity(t, "a"), programIdentity(t, "b")
	alice, bob := dmClient(t, h, aliceID), dmClient(t, h, bobID)
	conv, err := alice.DMs().CreateConversation(ctx, bobID.IdentityID())
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.lose = true
	h.mu.Unlock()
	if _, err := alice.DMs().SendText(ctx, conv.ID, "did it go?"); err == nil {
		t.Fatal("the answer was not lost")
	}
	h.mu.Lock()
	h.lose = false
	h.mu.Unlock()
	theirs, err := bob.DMs().SendText(ctx, conv.ID, "from bob")
	if err != nil {
		t.Fatal(err)
	}
	// An id that belongs to somebody else's message does not show ours there.
	h.mu.Lock()
	h.taken = 1
	h.mu.Unlock()
	if _, err := alice.DMs().SendWithID(ctx, conv.ID, theirs.ID, DMPlaintext{Content: "mine"}); err == nil {
		t.Fatal("somebody else's id was taken")
	}
	got, err := alice.DMs().Messages(ctx, conv.ID, MessagesPage{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Content.Content != "did it go?" || got[1].Content.Content != "from bob" {
		t.Fatalf("got %+v", got)
	}
}

func TestAnEmptyDeviceListIsNotKept(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	alice, bobID := dmClient(t, h, programIdentity(t, "a")), programIdentity(t, "b")
	h.mu.Lock()
	h.chains[bobID.IdentityID()] = bobID.ControlChain()
	h.devices[bobID.IdentityID()] = map[string]*hubDevice{}
	h.mu.Unlock()
	for _, want := range []int{0, 1} {
		l, err := alice.Devices().List(ctx, bobID.IdentityID(), ListOptions{})
		if err != nil || len(l.Devices) != want {
			t.Fatalf("want %d devices: %+v %v", want, l, err)
		}
		if want == 0 {
			dmClient(t, h, bobID)
		}
	}
}

func TestEveryDeviceReadsAndWritesEveryDM(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	aliceID := programIdentity(t, "alice-1")
	alice := dmClient(t, h, aliceID)
	bob := dmClient(t, h, programIdentity(t, "bob"))

	conv, err := alice.DMs().CreateConversation(ctx, bob.Identity.IdentityID())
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

	// A second device of alice's identity, certified by her controller.
	var bobEvents, aliceEvents eventLog
	bob.Devices().OnEvent(bobEvents.add)
	alice.Devices().OnEvent(aliceEvents.add)
	alice2 := dmClient(t, h, linkedDevice(t, aliceID, "alice-2"))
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
	if !has(&bobEvents, func(a DeviceAdded) bool { return a.Record.Label == "alice-2" && !a.Own }) {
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
	// The hub tells alice's master its list changed when alice-2 published:
	// reading it signs nothing.
	alice.Devices().HandleEvent(ctx, &DMDevicesChanged{Master: aliceID.IdentityID()})
	for _, c := range []*Client{alice, bob, alice2} {
		if m := readAll(t, c, conv.ID)[fromTwo.ID]; m.Err != nil || m.Content.Content != "from my phone" {
			t.Fatalf("reads %+v", m)
		}
	}
	k2, _ := alice2.Devices().OwnKey()
	alice2.Devices().Invalidate(aliceID.IdentityID())
	if days, err := alice2.Devices().IdleDays(ctx, ""); err != nil || days != 0 {
		t.Fatalf("an idle limit nobody asked for: %d, %v", days, err)
	}
	if _, err := alice.Devices().SetIdleDays(ctx, k2.DeviceID, 90); err != nil {
		t.Fatal(err)
	}
	alice2.Devices().Invalidate(aliceID.IdentityID())
	if days, err := alice2.Devices().IdleDays(ctx, ""); err != nil || days != 90 {
		t.Fatalf("idle days %d, %v", days, err)
	}
	if _, err := alice.Devices().SetIdleDays(ctx, k2.DeviceID, 30); err != nil {
		t.Fatal(err)
	}
	ownKey, _ := alice.Devices().OwnKey()
	if _, err := alice.Devices().SetIdleDays(ctx, ownKey.DeviceID, 30); err == nil {
		t.Fatal("the master device took an idle limit")
	}
	var nm *NotMasterError
	if _, err := alice2.Devices().SetIdleDays(ctx, ownKey.DeviceID, 30); !errors.As(err, &nm) {
		t.Fatalf("a linked device set an idle limit: %v", err)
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
	bob.Devices().HandleEvent(ctx, &DMDevicesChanged{Master: aliceID.IdentityID()})
	last, err := bob.DMs().SendText(ctx, conv.ID, "just you")
	if err != nil {
		t.Fatal(err)
	}
	if last.Devices != 1 {
		t.Fatalf("sealed to %d devices after a retirement", last.Devices)
	}
	if !has(&bobEvents, func(r DeviceRemoved) bool { return r.Label == "alice-2" }) {
		t.Fatalf("no DeviceRemoved notice: %#v", bobEvents.all())
	}
}

func TestAChangedKeyBlocksOnlyThatDevice(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	aliceID := programIdentity(t, "alice-1")
	alice := dmClient(t, h, aliceID)
	alice2ID := linkedDevice(t, aliceID, "alice-2")
	alice2 := dmClient(t, h, alice2ID)
	bob := dmClient(t, h, programIdentity(t, "bob"))
	id := aliceID.IdentityID()
	conv, err := bob.DMs().CreateConversation(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := bob.DMs().SendText(ctx, conv.ID, "one"); err != nil || s.Devices != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	var events eventLog
	bob.Devices().OnEvent(events.add)

	// The hub now serves alice-2's device id under another key, validly signed.
	k2, _ := alice2.Devices().OwnKey()
	cert, _ := alice2.Devices().OwnCert()
	other := x25519Pub(randomKey())
	forged := buildDeviceKeyRecord(alice2ID.device(), cert, k2.DeviceID, fmt.Sprintf("%x", other[:]), "alice-2", 9)
	raw, _ := json.Marshal(forged)
	h.mu.Lock()
	h.devices[id][k2.DeviceID].record = raw
	h.mu.Unlock()

	list, err := bob.Devices().List(ctx, id, ListOptions{Fresh: true})
	if err != nil {
		t.Fatal(err)
	}
	blocked := 0
	for _, d := range list.Devices {
		if d.Blocked {
			blocked++
		}
	}
	if blocked != 1 || !has(&events, func(c DeviceKeyChanged) bool { return c.DeviceID == k2.DeviceID }) {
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
	if err := bob.Devices().AcceptDeviceKey(id, k2.DeviceID); err != nil {
		t.Fatal(err)
	}
	list, _ = bob.Devices().List(ctx, id, ListOptions{})
	for _, d := range list.Devices {
		if d.Blocked {
			t.Fatal("still blocked after AcceptDeviceKey")
		}
	}
}

// transferOf is a transfer record extending chain to a fresh controller,
// signed by the head's controller, carrying every subkey given.
func transferOf(t *testing.T, ctrl signer, chain *ControlChain, issuedAt uint64, carried ...string) ControlRecord {
	t.Helper()
	next, err := randomSigner()
	if err != nil {
		t.Fatal(err)
	}
	head := chain.Head()
	r := ControlRecord{
		IdentityID: chain.IdentityID(), Sequence: head.Sequence + 1, PrevHash: chain.HeadHash(), Kind: ControlTransfer,
		ControllerPubkey: signer{next}.public(), ControllerSubkey: head.ControllerSubkey,
		CarriedSubkeys: carried, CarriedRecords: []string{}, IssuedAt: issuedAt,
	}
	r.Signature = ctrl.signHex(ControlRecordSigningBytes(&r))
	return r
}

func TestAPeerChainIsPinnedAndNeverGoesBack(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	aliceID := programIdentity(t, "alice")
	alice := dmClient(t, h, aliceID)
	bob := dmClient(t, h, programIdentity(t, "bob"))
	id := aliceID.IdentityID()
	conv, _ := bob.DMs().CreateConversation(ctx, id)
	if _, err := bob.DMs().SendText(ctx, conv.ID, "one"); err != nil {
		t.Fatal(err)
	}
	var events eventLog
	bob.Devices().OnEvent(events.add)

	ctrl, chain, _ := aliceID.master("test")
	genesis := chain.Records()
	subkey := aliceID.PublicKey

	// The chain advances by a transfer that keeps alice's device: a notice, no block.
	t1 := transferOf(t, ctrl, chain, 1700000100, subkey)
	h.mu.Lock()
	h.chains[id] = append(slices.Clone(genesis), t1)
	h.mu.Unlock()
	bob.Devices().HandleEvent(ctx, &IdentityControlChanged{IdentityID: id, Sequence: 1})
	if !has(&events, func(e IdentityChanged) bool {
		return e.IdentityID == id && e.Kind == ControlTransfer && e.Sequence == 1
	}) {
		t.Fatalf("no IdentityChanged: %#v", events.all())
	}
	if s, err := bob.DMs().SendText(ctx, conv.ID, "after the transfer"); err != nil || s.Devices != 1 {
		t.Fatalf("send after a transfer: %+v %v", s, err)
	}

	// A hub serving the old chain is behind: the pin holds.
	h.mu.Lock()
	h.chains[id] = slices.Clone(genesis)
	h.mu.Unlock()
	bob.Devices().Invalidate(id)
	list, err := bob.Devices().List(ctx, id, ListOptions{Fresh: true})
	if err != nil || list.Chain.Sequence() != 1 {
		t.Fatalf("list from a hub behind: %v", err)
	}
	if !has(&events, func(e ControlBehind) bool {
		return e.IdentityID == id && e.PinnedSequence == 1 && e.ServedSequence == 0
	}) {
		t.Fatalf("no ControlBehind: %#v", events.all())
	}

	// A second transfer off the same head: an identity conflict blocks the conversation.
	t2 := transferOf(t, ctrl, chain, 1700000200, subkey)
	h.mu.Lock()
	h.chains[id] = append(slices.Clone(genesis), t2)
	h.mu.Unlock()
	bob.Devices().Invalidate(id)
	var conflict *IdentityConflictError
	if _, err := bob.DMs().SendText(ctx, conv.ID, "two"); !errors.As(err, &conflict) || conflict.IdentityID != id {
		t.Fatalf("send: %v", err)
	}
	if !has(&events, func(e IdentityConflict) bool { return e.IdentityID == id }) {
		t.Fatalf("no IdentityConflict: %#v", events.all())
	}
	if err := bob.DMs().PeerIdentityConflict(ctx, conv); !errors.As(err, &conflict) {
		t.Fatalf("PeerIdentityConflict: %v", err)
	}
	// It stays blocked until the user accepts the head served now.
	if _, err := bob.Devices().List(ctx, id, ListOptions{Fresh: true}); !errors.As(err, &conflict) {
		t.Fatalf("still in conflict: %v", err)
	}
	if err := bob.DMs().AcceptIdentityHead(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := bob.DMs().PeerIdentityConflict(ctx, conv); err != nil {
		t.Fatalf("after accepting: %v", err)
	}
	if s, err := bob.DMs().SendText(ctx, conv.ID, "three"); err != nil || s.Devices != 1 {
		t.Fatalf("send after accepting: %+v %v", s, err)
	}
	_ = alice
}

func TestADetachedMasterDevicePublishesAgain(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	bobID := programIdentity(t, "bob")
	bob := dmClient(t, h, bobID)
	var events eventLog
	bob.Devices().OnEvent(events.add)
	own, _ := bob.Devices().OwnKey()
	h.mu.Lock()
	h.devices[bobID.IdentityID()][own.DeviceID].detached = true
	h.mu.Unlock()
	var det *DeviceDetachedError
	if err := bob.Devices().Seen(ctx); !errors.As(err, &det) || det.DeviceID != own.DeviceID || det.MustRelink {
		t.Fatalf("seen: %v", err)
	}
	if !has(&events, func(DeviceDetached) bool { return true }) {
		t.Fatal("no DeviceDetached notice")
	}
	h.mu.Lock()
	retired := h.devices[bobID.IdentityID()][own.DeviceID].retired
	h.mu.Unlock()
	if retired != nil {
		t.Fatal("the detached device retired itself without being asked")
	}
	if k, _ := bob.Devices().OwnKey(); k.DeviceID != own.DeviceID {
		t.Fatal("the DM key was deleted without being asked")
	}
	if _, err := bob.Devices().Retire(ctx, ""); err != nil {
		t.Fatal(err)
	}
	// It publishes a fresh device on its next use.
	again, err := bob.Devices().Start(ctx)
	if err != nil || again.DeviceID == own.DeviceID {
		t.Fatalf("restart: %v, %s", err, again.DeviceID)
	}
}

func TestTheMasterRevokesNothingOnItsOwn(t *testing.T) {
	ctx := context.Background()
	h := newDMHub(t)
	aliceID := programIdentity(t, "alice")
	alice := dmClient(t, h, aliceID)
	phoneID := linkedDevice(t, aliceID, "phone")
	phone := dmClient(t, h, phoneID)
	var events eventLog
	alice.Devices().OnEvent(events.add)
	k, _ := phone.Devices().OwnKey()
	h.mu.Lock()
	h.devices[aliceID.IdentityID()][k.DeviceID].detached = true
	h.mu.Unlock()
	list, err := alice.Devices().List(ctx, aliceID.IdentityID(), ListOptions{Fresh: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(list.Detached, func(x DetachedDevice) bool { return x.Record.DeviceID == k.DeviceID }) {
		t.Fatalf("detached %#v", list.Detached)
	}
	h.mu.Lock()
	revoked := slices.Clone(h.revoked)
	h.mu.Unlock()
	if len(revoked) != 0 {
		t.Fatalf("revoked on its own: %v", revoked)
	}
	if err := alice.Devices().Unlink(ctx, phoneID.PublicKey); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	revoked = slices.Clone(h.revoked)
	h.mu.Unlock()
	if !slices.Equal(revoked, []string{phoneID.PublicKey}) {
		t.Fatalf("revoked %v", revoked)
	}
	if err := phone.Devices().Unlink(ctx, aliceID.PublicKey); err == nil {
		t.Fatal("a linked device unlinked another")
	}
	// A linked device that is detached must be linked again.
	var det *DeviceDetachedError
	if err := phone.Devices().Seen(ctx); !errors.As(err, &det) || !det.MustRelink {
		t.Fatalf("seen: %v", err)
	}
}
