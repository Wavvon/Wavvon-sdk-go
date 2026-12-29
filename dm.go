package wavvon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// End-to-end encrypted DMs for a program (sdk-dm.md, multi-device-dms.md):
// every linked device reads and writes every conversation. A message is
// sealed once under a fresh key K (envelope v3), and K is wrapped in one slot
// per device of the peer and of this program's own other devices, each
// through a double ratchet between the two device keys. Nothing here ever
// falls back to plaintext: that is the separate, explicit SendPlaintext.

const (
	maxSkip     = 1000
	plainCache  = 2048
	seenCap     = 4096
	sendAttempt = 4
)

// DMPlaintext is what a DM carries inside its ciphertext.
type DMPlaintext struct {
	Content string `json:"content"`
	// Attachments are descriptors as the clients write them. Omitted when empty.
	Attachments []any `json:"attachments,omitempty"`
}

// Conversation is a DM conversation.
type Conversation struct {
	ID string `json:"id"`
	// ConvType is "dm": direct messages are 1:1 only.
	ConvType string   `json:"conv_type"`
	Members  []string `json:"members"`
}

// DMMessage is one message of a conversation as read. Err is per message: a
// program keeps going past one it cannot read (ErrDMNotForThisDevice for one
// sealed before this device was linked). A row the hub stored in the clear
// has Encrypted false; what to do about that is the program's call.
type DMMessage struct {
	ID             string
	ConversationID string
	Sender         string
	SenderName     *string
	CreatedAt      int64
	Encrypted      bool
	// SenderDeviceID is the device that sent an encrypted message.
	SenderDeviceID string
	DeliveryFailed bool
	// Content is valid when Err is nil.
	Content DMPlaintext
	// Err says why the message could not be read: a *DMError, or a
	// *RecipientHasNoDevicesError or *IdentityConflictError for the sender.
	Err error
}

// Sent is a message the hub accepted.
type Sent struct {
	ID        string
	CreatedAt int64
	// Stashed is false when the message went out but this device's readable
	// copy could not be stored (always false for a plaintext send).
	Stashed bool
	// Devices is how many devices it was sealed to: the peer's and this
	// program's other ones.
	Devices int
}

// Via says where a person on another hub is reached, for
// CreateConversationVia.
type Via struct {
	HubURL string
}

// MessagesPage selects a page of Messages.
type MessagesPage struct {
	// Limit is 1..100; 0 is the hub's default.
	Limit int
	// Cursor pages backwards: the id of the oldest message already held.
	Cursor string
}

// Dms is a program's DMs. Obtain it with Client.DMs.
type Dms struct {
	c       *Client
	devices *Devices

	mu sync.Mutex // one ratchet is never advanced by two goroutines at once

	cacheMu   sync.Mutex
	plain     map[string]DMPlaintext
	order     []string
	seen      map[string]struct{}
	seenOrder []string
}

// DMs returns the client's E2E DMs, sealing with Client.Devices. Every call
// returns the same value: its sessions and caches are shared.
func (c *Client) DMs() *Dms {
	devices := c.Devices()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dms == nil {
		c.dms = &Dms{c: c, devices: devices, plain: map[string]DMPlaintext{}, seen: map[string]struct{}{}}
	}
	return c.dms
}

// Devices is the device layer these DMs seal with.
func (d *Dms) Devices() *Devices { return d.devices }

func (d *Dms) me() string {
	if id := d.c.Identity.IdentityID(); id != "" {
		return id
	}
	if k := d.c.CanonicalPubkey(); k != "" {
		return k
	}
	return d.c.Identity.PublicKey
}

func (d *Dms) store() StateStore { return d.c.store }

// ---------------------------------------------------------------------------
// Conversations
// ---------------------------------------------------------------------------

// Conversation fetches one conversation.
func (d *Dms) Conversation(ctx context.Context, id string) (*Conversation, error) {
	var conv Conversation
	if err := d.c.jsonCall(ctx, http.MethodGet, "/conversations/"+url.PathEscape(id), nil, nil, &conv); err != nil {
		return nil, err
	}
	return &conv, nil
}

// Conversations lists every direct conversation, paged to exhaustion where
// the hub pages (capability list.cursor.lists).
func (d *Dms) Conversations(ctx context.Context) ([]Conversation, error) {
	paged, err := d.c.HasCapability(ctx, "list.cursor.lists")
	if err != nil {
		return nil, err
	}
	var out []Conversation
	for {
		q := url.Values{}
		if paged {
			q.Set("limit", "500")
			if len(out) > 0 {
				q.Set("cursor", out[len(out)-1].ID)
			}
		}
		var page []Conversation
		if err := d.c.jsonCall(ctx, http.MethodGet, "/conversations", q, nil, &page); err != nil {
			return nil, err
		}
		out = append(out, page...)
		if !paged || len(page) < 500 {
			direct := out[:0]
			for _, c := range out {
				if isDirect(&c) {
					direct = append(direct, c)
				}
			}
			return direct, nil
		}
	}
}

// CreateConversation creates a direct conversation with member (the hub adds
// the caller). One with a member you already talk to is returned, not
// duplicated.
func (d *Dms) CreateConversation(ctx context.Context, member string) (*Conversation, error) {
	return d.create(ctx, member, nil)
}

// CreateConversationVia is CreateConversation for a person on another hub:
// where to reach them. Their identity is pinned on the first list read.
func (d *Dms) CreateConversationVia(ctx context.Context, member string, via Via) (*Conversation, error) {
	return d.create(ctx, member, &via)
}

func (d *Dms) create(ctx context.Context, member string, via *Via) (*Conversation, error) {
	body := map[string]any{"members": []string{member}}
	if via != nil {
		body["member_hubs"] = map[string]string{member: via.HubURL}
	}
	var conv Conversation
	if err := d.c.jsonCall(ctx, http.MethodPost, "/conversations", nil, body, &conv); err != nil {
		return nil, err
	}
	if via != nil {
		if err := d.devices.RememberPeer(member, via.HubURL); err != nil {
			return nil, err
		}
	}
	return &conv, nil
}

func isDirect(c *Conversation) bool {
	return c.ConvType == "dm" && len(c.Members) == 2
}

// peerOf is the other member of a direct conversation, held to the one first
// seen.
func (d *Dms) peerOf(c *Conversation, me string) (string, error) {
	peer := ""
	for _, m := range c.Members {
		if m == me {
			continue
		}
		if peer != "" && peer != m {
			return "", dmErr(ErrDMNoPeer, "")
		}
		peer = m
	}
	if peer == "" {
		return "", dmErr(ErrDMNoPeer, "")
	}
	key := "peer/" + c.ID
	pinned, err := d.store().Get(key)
	switch {
	case err != nil:
		return "", err
	case pinned == nil:
		return peer, d.store().Put(key, []byte(peer))
	case string(pinned) != peer:
		return "", dmErr(ErrDMPeerChanged, "")
	}
	return peer, nil
}

// PeerIdentityConflict is the *IdentityConflictError that blocks the
// conversation (two transfers extend the peer's chain), or nil. A failed
// lookup is not a conflict: sending checks again and refuses then.
func (d *Dms) PeerIdentityConflict(ctx context.Context, c *Conversation) error {
	me := d.me()
	for _, m := range c.Members {
		if m == me {
			continue
		}
		_, err := d.devices.List(ctx, m, ListOptions{})
		var conflict *IdentityConflictError
		if errors.As(err, &conflict) {
			return conflict
		}
		return nil
	}
	return nil
}

// AcceptIdentityHead records that the user checked with the peer out of band
// and accepts the identity chain its hubs serve now.
func (d *Dms) AcceptIdentityHead(ctx context.Context, identityID string) error {
	return d.devices.AcceptIdentityHead(ctx, identityID)
}

// AcceptDeviceKey records that the user checked and accepts the new key of
// one known device.
func (d *Dms) AcceptDeviceKey(identityID, deviceID string) error {
	return d.devices.AcceptDeviceKey(identityID, deviceID)
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

// SendText is Send with a text-only message.
func (d *Dms) SendText(ctx context.Context, conv, text string) (*Sent, error) {
	return d.Send(ctx, conv, DMPlaintext{Content: text})
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func idOrNew(id string) (string, error) {
	if id != "" {
		return id, nil
	}
	return newUUID()
}

// Send seals the message once and wraps its key for every live device of the
// peer and of this program's other devices, then sends. A devices_changed
// answer refreshes the lists and seals again. It fails with
// *RecipientHasNoDevicesError, *IdentityConflictError or a hub error (a
// transient lookup failure included) rather than ever sending in the clear.
func (d *Dms) Send(ctx context.Context, conv string, message DMPlaintext) (*Sent, error) {
	return d.send(ctx, conv, "", message)
}

// SendWithID is Send under a message id the caller makes, a UUID. After a send
// whose answer was lost, the same id again stores nothing twice.
func (d *Dms) SendWithID(ctx context.Context, conv, id string, message DMPlaintext) (*Sent, error) {
	return d.send(ctx, conv, id, message)
}

func (d *Dms) send(ctx context.Context, conv, id string, message DMPlaintext) (*Sent, error) {
	if err := d.c.RequireCapability(ctx, "dms.devices"); err != nil {
		return nil, err
	}
	if _, err := d.devices.EnsurePublished(ctx); err != nil {
		return nil, err
	}
	me := d.me()
	c, err := d.Conversation(ctx, conv)
	if err != nil {
		return nil, err
	}
	if !isDirect(c) {
		return nil, dmErr(ErrDMMalformed, "not a direct conversation")
	}
	peer, err := d.peerOf(c, me)
	if err != nil {
		return nil, err
	}
	// A session of the shared-key model can never be read again.
	if err := d.store().Delete("dr/" + conv); err != nil {
		return nil, err
	}
	plaintext, err := json.Marshal(message)
	if err != nil {
		return nil, err
	}
	cert, err := d.devices.OwnCert()
	if err != nil {
		return nil, err
	}
	ownIdentity := d.devices.OwnIdentity()
	messageID, err := idOrNew(id)
	if err != nil {
		return nil, err
	}
	fresh := false
	for range sendAttempt {
		opts := ListOptions{Fresh: fresh}
		mine, err := d.devices.List(ctx, ownIdentity, opts)
		if err != nil {
			return nil, err
		}
		theirs, err := d.devices.List(ctx, peer, opts)
		if err != nil {
			return nil, err
		}
		d.mu.Lock()
		env, err := d.seal(c.ID, me, messageID, peer, mine, theirs, plaintext)
		d.mu.Unlock()
		if err != nil {
			return nil, err
		}
		env.SignerCert = &cert
		env.SignatureHex = hex.EncodeToString(d.c.Identity.Sign(env.SigningBytes()))
		var v struct {
			ID        string `json:"id"`
			CreatedAt int64  `json:"created_at"`
		}
		own, err := d.devices.OwnKey()
		if err != nil {
			return nil, err
		}
		body := map[string]any{"encrypted_envelope": env, "left_out_devices": leftOut(own.DeviceID, mine, theirs)}
		// Kept before the hub is asked: the answer may be what gets lost.
		isNew := !hasSent(d.store(), messageID)
		stashed := keepSent(d.store(), messageID, message)
		err = d.c.jsonCall(ctx, http.MethodPost, "/conversations/"+url.PathEscape(conv)+"/messages", nil, body, &v)
		var he *HubError
		if errors.As(err, &he) && he.Status == http.StatusConflict {
			// message_id_taken on an older hub.
			if strings.Contains(he.Body, "id_taken") {
				// The id is another message's: ours must not be read in its place.
				if isNew {
					forgetSent(d.store(), messageID)
				}
				if id != "" {
					return nil, err
				}
				if messageID, err = newUUID(); err != nil {
					return nil, err
				}
				continue
			}
			var body struct {
				Error   string                     `json:"error"`
				Masters map[string]json.RawMessage `json:"masters"`
			}
			if json.Unmarshal([]byte(he.Body), &body) == nil && body.Error == "devices_changed" {
				if err := d.devices.ingestFromConflict(ctx, body.Masters); err != nil {
					return nil, err
				}
				fresh = true
				continue
			}
			return nil, err
		}
		if err != nil {
			return nil, err
		}
		return &Sent{ID: v.ID, CreatedAt: v.CreatedAt, Stashed: stashed, Devices: len(env.Slots)}, nil
	}
	return nil, dmErr(ErrDMDevicesChanged, "")
}

// leftOut names the blocked devices of both sides, which have no slot: the
// hub then accepts the send for the others instead of answering
// devices_changed for good.
func leftOut(ownDevice string, mine, theirs *DeviceList) []string {
	out := []string{}
	for _, l := range []*DeviceList{theirs, mine} {
		for _, t := range l.Devices {
			if t.Blocked && t.Record.DeviceID != ownDevice {
				out = append(out, t.Record.DeviceID)
			}
		}
	}
	return out
}

func sessionKey(conv, mine, theirs string) string { return "dr3/" + conv + "/" + mine + "/" + theirs }

func prevKey(conv, mine, theirs string) string { return "dr3prev/" + conv + "/" + mine + "/" + theirs }

// seal builds the envelope, unsigned. The caller holds d.mu.
func (d *Dms) seal(conv, me, messageID, peer string, mine, theirs *DeviceList, plaintext []byte) (*DMEnvelopeV3, error) {
	own, err := d.devices.OwnKey()
	if err != nil {
		return nil, err
	}
	secret, err := d.devices.ownSecret()
	if err != nil {
		return nil, err
	}
	var targets []LiveDevice
	for _, t := range theirs.Devices {
		if !t.Blocked {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		return nil, &RecipientHasNoDevicesError{PublicKey: peer}
	}
	for _, t := range mine.Devices {
		if !t.Blocked && t.Record.DeviceID != own.DeviceID {
			targets = append(targets, t)
		}
	}
	k := randomKey()
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	body := dmV3BodySeal(k, nonce, conv, messageID, plaintext)
	slots := make([]DMSlot, 0, len(targets))
	for _, t := range targets {
		theirsID := t.Record.DeviceID
		sk := sessionKey(conv, own.DeviceID, theirsID)
		session, err := getJSON[drSession](d.store(), sk)
		if err != nil {
			return nil, err
		}
		if session == nil {
			dh, err := h32(t.Record.DHPubkeyHex)
			if err != nil {
				return nil, err
			}
			if session, err = newDRInitiator(secret, dh, conv, randomKey()); err != nil {
				return nil, err
			}
		}
		dhPub := session.DHSPub
		keyCt, index, prev, err := session.seal(k[:])
		if err != nil {
			return nil, err
		}
		// Persisted before the POST: a key is never used twice, and a failed
		// send leaves a gap the receiver skips over.
		if err := putJSON(d.store(), sk, session); err != nil {
			return nil, err
		}
		slots = append(slots, DMSlot{DeviceID: theirsID, DHPubkeyHex: dhPub, MessageIndex: index, PrevCount: prev, KeyCtHex: hex.EncodeToString(keyCt)})
	}
	return &DMEnvelopeV3{
		V: 3, ConvID: conv, MessageID: messageID, SenderPubkey: me, SenderDeviceID: own.DeviceID,
		BodyNonceHex: hex.EncodeToString(nonce[:]), BodyCtHex: hex.EncodeToString(body), Slots: slots,
	}, nil
}

// SendPlaintext is the explicit, signed plaintext DM. Whether to ever call it
// is the program's decision; Send never does. A controlled identity signs
// with its device subkey and sends its cert beside the signature.
func (d *Dms) SendPlaintext(ctx context.Context, conv, content string) (*Sent, error) {
	return d.SendPlaintextWithID(ctx, conv, "", content)
}

// SendPlaintextWithID is SendPlaintext under a message id the caller makes, as
// in SendWithID.
func (d *Dms) SendPlaintextWithID(ctx context.Context, conv, id, content string) (*Sent, error) {
	c, err := d.Conversation(ctx, conv)
	if err != nil {
		return nil, err
	}
	if err := d.c.RequireCapability(ctx, "dms.plaintext.v2"); err != nil {
		return nil, err
	}
	cert := d.c.Identity.Cert()
	if cert != nil {
		if err := d.c.RequireCapability(ctx, "dms.plaintext.signercert"); err != nil {
			return nil, err
		}
	}
	messageID, err := idOrNew(id)
	if err != nil {
		return nil, err
	}
	createdAt, err := d.c.hubNow(ctx)
	if err != nil {
		return nil, err
	}
	signing := FederatedPlaintextDMV2SigningBytes(conv, c.ConvType, content, messageID, createdAt, c.Members)
	body := map[string]any{
		"content":             content,
		"attachments":         []any{},
		"plaintext_signature": hex.EncodeToString(d.c.Identity.Sign(signing)),
		"message_id":          messageID,
		"created_at":          createdAt,
	}
	if cert != nil {
		body["plaintext_signer_cert"] = cert
	}
	var v struct {
		ID        string `json:"id"`
		CreatedAt int64  `json:"created_at"`
	}
	if err := d.c.jsonCall(ctx, http.MethodPost, "/conversations/"+url.PathEscape(conv)+"/messages", nil, body, &v); err != nil {
		return nil, err
	}
	return &Sent{ID: v.ID, CreatedAt: v.CreatedAt}, nil
}

// ---------------------------------------------------------------------------
// Receiving
// ---------------------------------------------------------------------------

type dmRow struct {
	ID                string          `json:"id"`
	ConversationID    string          `json:"conversation_id"`
	Sender            string          `json:"sender"`
	SenderName        *string         `json:"sender_name"`
	Content           *string         `json:"content"`
	CreatedAt         int64           `json:"created_at"`
	Attachments       []any           `json:"attachments"`
	IsEncrypted       bool            `json:"is_encrypted"`
	DeliveryFailed    bool            `json:"delivery_failed"`
	EncryptedEnvelope json.RawMessage `json:"encrypted_envelope"`
}

func (r *dmRow) envelope() json.RawMessage {
	if len(r.EncryptedEnvelope) == 0 || string(r.EncryptedEnvelope) == "null" {
		return nil
	}
	return r.EncryptedEnvelope
}

// Messages reads a page of a conversation, each message decrypted. Transient
// hub failures are the call's error; a message that cannot be read is that
// message's Err.
func (d *Dms) Messages(ctx context.Context, conv string, page MessagesPage) ([]DMMessage, error) {
	q := url.Values{}
	if page.Limit > 0 {
		q.Set("limit", strconv.Itoa(page.Limit))
	}
	if page.Cursor != "" {
		q.Set("cursor", page.Cursor)
	}
	rows, err := d.rows(ctx, conv, q)
	if err != nil {
		return nil, err
	}
	out := make([]DMMessage, 0, len(rows))
	for _, row := range rows {
		m, err := d.readRow(ctx, conv, row)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// Poll returns the messages this handle has not returned yet. The first call
// for a conversation returns its newest page, so a program that only wants
// what arrives from now on calls SkipExisting first. The hub's dm event says a
// message arrived; Poll fetches it.
func (d *Dms) Poll(ctx context.Context, conv string) ([]DMMessage, error) {
	rows, err := d.rows(ctx, conv, url.Values{"limit": {"100"}})
	if err != nil {
		return nil, err
	}
	var out []DMMessage
	for _, row := range rows {
		if d.isSeen(row.ID) {
			continue
		}
		m, err := d.readRow(ctx, conv, row)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
		d.markSeen(row.ID)
	}
	return out, nil
}

// SkipExisting marks what is in the conversation now as delivered, without
// decrypting it: Poll then returns only later messages.
func (d *Dms) SkipExisting(ctx context.Context, conv string) error {
	rows, err := d.rows(ctx, conv, url.Values{"limit": {"100"}})
	if err != nil {
		return err
	}
	for _, row := range rows {
		d.markSeen(row.ID)
	}
	return nil
}

func (d *Dms) rows(ctx context.Context, conv string, q url.Values) ([]dmRow, error) {
	var rows []dmRow
	if err := d.c.jsonCall(ctx, http.MethodGet, "/conversations/"+url.PathEscape(conv)+"/messages", q, nil, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func (d *Dms) isSeen(id string) bool {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	_, ok := d.seen[id]
	return ok
}

func (d *Dms) markSeen(id string) {
	d.cacheMu.Lock()
	defer d.cacheMu.Unlock()
	if _, ok := d.seen[id]; ok {
		return
	}
	d.seen[id] = struct{}{}
	d.seenOrder = append(d.seenOrder, id)
	if len(d.seenOrder) > seenCap {
		delete(d.seen, d.seenOrder[0])
		d.seenOrder = d.seenOrder[1:]
	}
}

func (d *Dms) readRow(ctx context.Context, conv string, row dmRow) (DMMessage, error) {
	env := row.envelope()
	m := DMMessage{
		ID: row.ID, ConversationID: row.ConversationID, Sender: row.Sender, SenderName: row.SenderName,
		CreatedAt: row.CreatedAt, Encrypted: row.IsEncrypted || env != nil, DeliveryFailed: row.DeliveryFailed,
	}
	if env != nil {
		var head struct {
			SenderDeviceID string `json:"sender_device_id"`
		}
		_ = json.Unmarshal(env, &head)
		m.SenderDeviceID = head.SenderDeviceID
	}
	plain, err := d.openRow(ctx, conv, row, m.Encrypted)
	if err != nil && !perMessage(err) {
		return m, err
	}
	m.Content, m.Err = plain, err
	return m, nil
}

func (d *Dms) cached(id string) (*DMPlaintext, error) {
	d.cacheMu.Lock()
	hit, ok := d.plain[id]
	d.cacheMu.Unlock()
	if ok {
		return &hit, nil
	}
	return keptPlaintext(d.store(), id)
}

func (d *Dms) openRow(ctx context.Context, conv string, row dmRow, encrypted bool) (DMPlaintext, error) {
	if !encrypted {
		p := DMPlaintext{Attachments: row.Attachments}
		if row.Content != nil {
			p.Content = *row.Content
		}
		return p, nil
	}
	if hit, err := d.cached(row.ID); err != nil || hit != nil {
		if hit == nil {
			return DMPlaintext{}, err
		}
		return *hit, nil
	}
	return d.decrypt(ctx, conv, row)
}

func (d *Dms) keepRead(id string, plain DMPlaintext) {
	d.cacheMu.Lock()
	if _, ok := d.plain[id]; !ok {
		d.plain[id] = plain
		d.order = append(d.order, id)
		if len(d.order) > plainCache {
			delete(d.plain, d.order[0])
			d.order = d.order[1:]
		}
	}
	d.cacheMu.Unlock()
	keepReceived(d.store(), id, plain)
}

// verifyEnvelope checks that sender (the member the hub names) signed the
// envelope: directly, or through a cert for sender's identity that is live
// under chain (the sender's chain, as pinned) and whose subkey signed. It
// returns the signing key. The hub checked too; a program does not rely on
// that.
func verifyEnvelope(conv string, env *DMEnvelopeV3, sender string, chain *ControlChain) (signer string, err error) {
	bad := dmErr(ErrDMNotSignedBySender, "")
	if env.V != 3 {
		return "", dmErr(ErrDMMalformed, "not an envelope v3")
	}
	if env.SenderPubkey != sender || env.ConvID != conv {
		return "", bad
	}
	signer = sender
	if env.SignerCert != nil {
		if chain == nil || env.SignerCert.IdentityID != sender || chain.VerifyCert(env.SignerCert) != nil {
			return "", bad
		}
		signer = env.SignerCert.SubkeyPubkey
	}
	if verifySigHex(signer, env.SigningBytes(), env.SignatureHex) != nil {
		return "", bad
	}
	return signer, nil
}

func parsePlaintext(b []byte) (DMPlaintext, error) {
	var p DMPlaintext
	if err := json.Unmarshal(b, &p); err != nil {
		return p, dmErr(ErrDMMalformed, "plaintext JSON: "+err.Error())
	}
	return p, nil
}

func (d *Dms) decrypt(ctx context.Context, conv string, row dmRow) (DMPlaintext, error) {
	raw := row.envelope()
	if raw == nil {
		return DMPlaintext{}, dmErr(ErrDMMalformed, "the hub sent an encrypted message without its envelope")
	}
	var env DMEnvelopeV3
	if json.Unmarshal(raw, &env) != nil {
		return DMPlaintext{}, dmErr(ErrDMMalformed, "not an envelope v3")
	}
	if env.MessageID != row.ID {
		return DMPlaintext{}, dmErr(ErrDMNotSignedBySender, "")
	}
	me := d.me()
	var chain *ControlChain
	var err error
	if env.SignerCert != nil {
		if chain, err = d.senderChain(ctx, row.Sender, me); err != nil {
			return DMPlaintext{}, err
		}
	}
	signer, err := verifyEnvelope(conv, &env, row.Sender, chain)
	if err != nil {
		return DMPlaintext{}, err
	}
	own, err := d.devices.OwnKey()
	if err != nil {
		return DMPlaintext{}, err
	}
	if row.Sender == me && env.SenderDeviceID == own.DeviceID {
		return DMPlaintext{}, dmErr(ErrDMNotForThisDevice, "")
	}
	senderDH, err := d.senderDevice(ctx, row.Sender, me, &env, signer)
	if err != nil {
		return DMPlaintext{}, err
	}
	var slot *DMSlot
	for i := range env.Slots {
		if env.Slots[i].DeviceID == own.DeviceID {
			slot = &env.Slots[i]
		}
	}
	if slot == nil {
		return DMPlaintext{}, dmErr(ErrDMNotForThisDevice, "")
	}
	nonce, err1 := hex.DecodeString(env.BodyNonceHex)
	ct, err2 := hex.DecodeString(env.BodyCtHex)
	if err1 != nil || err2 != nil {
		return DMPlaintext{}, dmErr(ErrDMMalformed, "body is not hex")
	}
	// A ratchet message key is spent by its first read, so the plaintext is
	// kept before the lock goes: a second read at the same moment finds it.
	d.mu.Lock()
	defer d.mu.Unlock()
	if read, err := d.cached(row.ID); err != nil {
		return DMPlaintext{}, err
	} else if read != nil {
		return *read, nil
	}
	k, err := d.openSlot(conv, own.DeviceID, env.SenderDeviceID, senderDH, slot)
	if err != nil {
		return DMPlaintext{}, err
	}
	b, err := dmV3BodyOpen(k, nonce, conv, env.MessageID, ct)
	if err != nil {
		return DMPlaintext{}, dmErr(ErrDMDecryptionFailed, "")
	}
	plain, err := parsePlaintext(b)
	if err != nil {
		return plain, err
	}
	d.keepRead(row.ID, plain)
	return plain, nil
}

// identityOf is the identity a member of a conversation signs for: this
// program's own when the member is this program.
func (d *Dms) identityOf(sender, me string) string {
	if sender == me {
		if id := d.devices.OwnIdentity(); id != "" {
			return id
		}
	}
	return sender
}

// senderChain is the sender's control chain as pinned (refreshed through its
// device list), to check an envelope's cert against.
func (d *Dms) senderChain(ctx context.Context, sender, me string) (*ControlChain, error) {
	id := d.identityOf(sender, me)
	list, err := d.devices.List(ctx, id, ListOptions{})
	var conflict *IdentityConflictError
	var nd *RecipientHasNoDevicesError
	var rollback *ControlRollbackError
	switch {
	case err == nil:
		return list.Chain, nil
	case errors.As(err, &conflict):
		return nil, dmErr(ErrDMIdentityConflict, conflict.Error())
	case !errors.As(err, &nd) && !errors.As(err, &rollback):
		return nil, err
	}
	pinned, err := d.devices.PinnedChain(id)
	if err != nil {
		return nil, err
	}
	if pinned == nil {
		return nil, dmErr(ErrDMUnknownDevice, "")
	}
	return pinned, nil
}

// senderDevice is the sending device's DM key: a device of the sender's
// identity, whose record is signed by the key that signed the envelope, and
// not one whose key changed. One that has left the list since is read from
// its pin.
func (d *Dms) senderDevice(ctx context.Context, sender, me string, env *DMEnvelopeV3, signer string) (string, error) {
	identityID := d.identityOf(sender, me)
	list, err := d.devices.List(ctx, identityID, ListOptions{})
	var conflict *IdentityConflictError
	var nd *RecipientHasNoDevicesError
	switch {
	case errors.As(err, &conflict):
		return "", dmErr(ErrDMIdentityConflict, conflict.Error())
	case errors.As(err, &nd):
		list = nil
	case err != nil:
		return "", err
	}
	if env.SignerCert != nil && env.SignerCert.IdentityID != identityID {
		return "", dmErr(ErrDMNotSignedBySender, "the envelope is certified for another identity")
	}
	var gone *DeviceKeyRecord
	if list != nil {
		for _, live := range list.Devices {
			if live.Record.DeviceID != env.SenderDeviceID {
				continue
			}
			if live.Blocked {
				return "", dmErr(ErrDMDeviceBlocked, "")
			}
			if live.Record.SignerPubkey != signer {
				return "", dmErr(ErrDMNotSignedBySender, "")
			}
			return live.Record.DHPubkeyHex, nil
		}
		for _, x := range list.Detached {
			if x.Record.DeviceID == env.SenderDeviceID {
				r := x.Record
				gone = &r
			}
		}
	}
	pin, err := d.devices.PinnedDevice(identityID, env.SenderDeviceID)
	if err != nil {
		return "", err
	}
	if gone != nil && (pin == nil || pin.DH == gone.DHPubkeyHex) && gone.SignerPubkey == signer {
		return gone.DHPubkeyHex, nil
	}
	if pin != nil && pin.Blocked == "" && (pin.Signer == "" || pin.Signer == signer) {
		return pin.DH, nil
	}
	return "", dmErr(ErrDMUnknownDevice, "")
}

// openSlot opens this device's slot to K. The caller holds d.mu.
func (d *Dms) openSlot(conv, mine, theirs, theirDH string, slot *DMSlot) (key32, error) {
	secret, err := d.devices.ownSecret()
	if err != nil {
		return key32{}, err
	}
	keyCt, err := hex.DecodeString(slot.KeyCtHex)
	if err != nil {
		return key32{}, dmErr(ErrDMMalformed, "key_ct_hex")
	}
	sk, pk := sessionKey(conv, mine, theirs), prevKey(conv, mine, theirs)
	current, err := getJSON[drSession](d.store(), sk)
	if err != nil {
		return key32{}, err
	}
	previous, err := getJSON[drSession](d.store(), pk)
	if err != nil {
		return key32{}, err
	}
	var failure error
	attempt := func(s *drSession) (*drSession, key32, bool) {
		s = s.clone()
		out, err := s.open(slot.DHPubkeyHex, slot.MessageIndex, slot.PrevCount, keyCt)
		if err == nil && len(out) != 32 {
			err = dmErr(ErrDMMalformed, "slot key is not 32 bytes")
		}
		if err != nil {
			if failure == nil {
				failure = err
			}
			return nil, key32{}, false
		}
		return s, key32(out), true
	}
	if current != nil {
		if s, k, ok := attempt(current); ok {
			return k, putJSON(d.store(), sk, s)
		}
	}
	if previous != nil {
		if s, k, ok := attempt(previous); ok {
			return k, putJSON(d.store(), pk, s)
		}
	}
	// A chain that never took a DH-ratchet step is a fresh start from the two
	// device keys: the first message of this pair, or both sides starting at
	// once, where the incoming session is adopted and ours kept for what is
	// in flight.
	known := false
	for _, s := range []*drSession{current, previous} {
		if s != nil && s.DHR != nil && *s.DHR == slot.DHPubkeyHex {
			known = true
		}
	}
	if slot.PrevCount == 0 && !known {
		their, err := h32(theirDH)
		if err != nil {
			return key32{}, err
		}
		fresh, err := newDRResponder(secret, their, conv, slot.DHPubkeyHex, randomKey())
		if err != nil {
			if failure == nil {
				failure = err
			}
		} else if s, k, ok := attempt(fresh); ok {
			if current != nil {
				if err := putJSON(d.store(), pk, current); err != nil {
					return key32{}, err
				}
			}
			return k, putJSON(d.store(), sk, s)
		}
	}
	if failure == nil {
		failure = dmErr(ErrDMDecryptionFailed, "")
	}
	return key32{}, failure
}
