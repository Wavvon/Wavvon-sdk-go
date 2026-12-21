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
	"slices"
	"strings"
	"sync"
	"time"
)

// Multi-device DM keys (multi-device-dms.md, identity-control.md sections 6
// and 8): this install's own random X25519 device key, its publication on
// every home hub, use reports, idle limits, and everyone's device lists,
// verified here against the identity's control chain so a hub can hide a
// device but never add one. Every chain is pinned (id, sequence, head) and
// never allowed to go back. The notices those checks raise live here too;
// Dms and voice seal to what this hands them.

// ErrDeviceRecordInvalid: a device record presented inline does not verify
// (its chain, its signature or its cert's expiry).
var ErrDeviceRecordInvalid = errors.New("wavvon: the device record does not verify")

// ErrNoHomeHub: the identity has no home hub yet. DMs and voice keys wait for
// one: the program names it with Devices.PublishHomeHubs. Nothing is chosen
// for it.
var ErrNoHomeHub = errors.New("wavvon: choose a home hub first (Devices.PublishHomeHubs): this identity has none")

// IdleDayChoices are the idle limits a master picks from, in days; 0 is never.
var IdleDayChoices = []uint32{7, 30, 90, 180, 365, 0}

// DefaultIdleDays is the idle limit the master signs for a linked device that
// has none.
const DefaultIdleDays uint32 = 90

const (
	deviceCacheFor = 10 * time.Minute
	seenEvery      = 24 * time.Hour
	warnBefore     = 7 * 86400
)

// DeviceOptions name this install in the identity's device lists
// (ClientOptions.Device).
type DeviceOptions struct {
	// Label is this device's name in other lists; "" is the cert's label.
	Label string
}

// OwnDeviceKey is this install's device id and DM public key.
type OwnDeviceKey struct {
	DeviceID    string
	DHPubkeyHex string
	Label       string
}

// LiveDevice is a device that can be sealed to.
type LiveDevice struct {
	Record     DeviceKeyRecord
	IdlePolicy *DeviceIdlePolicy
	// LastSeenAt is shown only to the identity's own devices.
	LastSeenAt *uint64
	// IsMaster: this device's subkey is the head's master subkey.
	IsMaster bool
	// Blocked: its key differs from the one pinned, so it is left out until
	// Devices.AcceptDeviceKey.
	Blocked bool
}

// DetachedDevice is a device its home hubs unlinked for going unused.
type DetachedDevice struct {
	Record     DeviceKeyRecord
	IdlePolicy *DeviceIdlePolicy
	DetachedAt uint64
}

// DeviceList is an identity's devices as every reachable home hub reported
// them, each checked against the control chain.
type DeviceList struct {
	IdentityID string
	// Chain is the chain the list was checked against: the pinned one, or a
	// newer one adopted now.
	Chain    *ControlChain
	Devices  []LiveDevice
	Detached []DetachedDevice
	// Retired holds the ids of retired devices.
	Retired []string
	// BehindHubs served a chain below the one kept: behind, or hiding newer
	// records.
	BehindHubs []string
}

func (l *DeviceList) clone() *DeviceList {
	c := *l
	c.Devices = slices.Clone(l.Devices)
	c.Detached = slices.Clone(l.Detached)
	c.Retired = slices.Clone(l.Retired)
	c.BehindHubs = slices.Clone(l.BehindHubs)
	return &c
}

// RemovedReason is why a device stopped being live.
type RemovedReason string

// The reasons a device leaves a list.
const (
	RemovedRetired  RemovedReason = "retired"
	RemovedDetached RemovedReason = "detached"
	RemovedGone     RemovedReason = "gone"
)

// DeviceEvent is what the device layer tells the program; each is a notice
// for the user. The concrete types follow.
type DeviceEvent interface{ deviceEvent() }

// DeviceAdded: a device appeared under an identity already pinned. A notice,
// not a block.
type DeviceAdded struct {
	IdentityID string
	Own        bool
	Record     DeviceKeyRecord
}

// DeviceRemoved: a device stopped being live (retired, detached for being
// unused, unlinked by a recovery, or gone from every list).
type DeviceRemoved struct {
	IdentityID string
	Own        bool
	DeviceID   string
	Label      string
	Reason     RemovedReason
	IdleDays   *uint32
}

// DeviceKeyChanged: a known device id now carries another key. Only that
// device is left out until Devices.AcceptDeviceKey.
type DeviceKeyChanged struct {
	IdentityID string
	Own        bool
	DeviceID   string
	Label      string
	Pinned     string
	Fetched    string
}

// IdentityChanged: an identity's control chain moved past the pin. A
// transfer changed its master device (for a contact: show nothing); a
// recovery, vouched by VouchedBy, unlinked its old devices (a contact shows
// a notice in the conversation). Own: persist Identity.KeyFile now.
type IdentityChanged struct {
	IdentityID string
	Own        bool
	Kind       ControlKind
	Sequence   uint64
	// VouchedBy is the key of the hub that vouched for a recovery.
	VouchedBy string
}

// IdentityConflict: two transfers extend the same head of an identity. The
// conversation is blocked until Devices.AcceptIdentityHead.
type IdentityConflict struct {
	IdentityID  string
	PinnedHead  string
	FetchedHead string
}

// ControlBehind: a hub served a control chain below the pin, or on a losing
// fork. Show it as behind or hiding newer records.
type ControlBehind struct {
	IdentityID     string
	HubURL         string
	PinnedSequence uint64
	ServedSequence uint64
}

// DeviceDetached: this device was unlinked; its DM key is deleted.
type DeviceDetached struct {
	DeviceID   string
	MustRelink bool
	IdleDays   *uint32
}

// DeviceIdleWarning: one of the identity's own devices will be detached at
// DetachesAt (unix seconds) unless it is used.
type DeviceIdleWarning struct {
	DeviceID   string
	Label      string
	DetachesAt uint64
}

// DeviceRevoked: the master revoked the subkey of a detached device.
type DeviceRevoked struct {
	DeviceID     string
	Label        string
	SubkeyPubkey string
}

// IdleLimitSet: the master signed the idle limit of a linked device that had
// none.
type IdleLimitSet struct {
	DeviceID string
	Days     uint32
}

// DevicesChanged: a list changed (dm_devices_changed, or a send the hub
// refused).
type DevicesChanged struct{ IdentityID string }

func (DeviceAdded) deviceEvent()       {}
func (DeviceRemoved) deviceEvent()     {}
func (DeviceKeyChanged) deviceEvent()  {}
func (IdentityChanged) deviceEvent()   {}
func (IdentityConflict) deviceEvent()  {}
func (ControlBehind) deviceEvent()     {}
func (DeviceDetached) deviceEvent()    {}
func (DeviceIdleWarning) deviceEvent() {}
func (DeviceRevoked) deviceEvent()     {}
func (IdleLimitSet) deviceEvent()      {}
func (DevicesChanged) deviceEvent()    {}

// PinnedDevice is what this program remembers of a device it has seen.
type PinnedDevice struct {
	DH    string `json:"dh"`
	Label string `json:"label"`
	// Signer is the subkey that signed its record.
	Signer string `json:"signer,omitempty"`
	Gone   bool   `json:"gone,omitempty"`
	// Blocked is the key it now presents, when that differs from DH.
	Blocked string `json:"blocked,omitempty"`
}

type storedKey struct {
	DeviceID  string `json:"device_id"`
	SecretHex string `json:"secret_hex"`
	Label     string `json:"label"`
	IssuedAt  uint64 `json:"issued_at"`
	// RecoverySeq is the last recovery in the chain when the key was made: a
	// recovery gives every device a new id.
	RecoverySeq uint64 `json:"recovery_seq"`
}

type wireList struct {
	Devices     []wireDevice      `json:"devices"`
	Retirements []json.RawMessage `json:"retirements"`
	Detached    []wireDetached    `json:"detached"`
	Control     []ControlRecord   `json:"control"`
}

type wireDevice struct {
	Record     json.RawMessage `json:"record"`
	IdlePolicy json.RawMessage `json:"idle_policy"`
	LastSeenAt *uint64         `json:"last_seen_at"`
}

type wireDetached struct {
	Record     json.RawMessage `json:"record"`
	IdlePolicy json.RawMessage `json:"idle_policy"`
	DetachedAt uint64          `json:"detached_at"`
}

type pins = map[string]PinnedDevice

type cachedList struct {
	at   time.Time
	list *DeviceList
}

type storedConflict struct {
	Pinned  string `json:"pinned"`
	Fetched string `json:"fetched"`
}

// ListOptions say how Devices.List reads a list.
type ListOptions struct {
	// Hub is where an identity on another hub lives (default: what
	// Devices.RememberPeer stored).
	Hub string
	// Fresh skips the ten-minute cache.
	Fresh bool
}

// HubFanOut is what a write to several hubs did on each.
type HubFanOut struct {
	Accepted []string
	Failed   map[string]error
}

// Devices is a program's device layer. Obtain it with Client.Devices.
type Devices struct {
	c *Client

	hmu      sync.Mutex
	handlers map[int]func(DeviceEvent)
	nextH    int

	mu            sync.Mutex
	cache         map[string]cachedList
	identityOfKey map[string]string
	warned        map[string]bool
	stopSeen      context.CancelFunc

	pinMu sync.Mutex // read-modify-write of the pins in the store

	pubMu     sync.Mutex
	published *DeviceKeyRecord
}

// Devices returns this install's device layer. Call Start on connect and pass
// every socket event to HandleEvent. Every call returns the same value.
func (c *Client) Devices() *Devices {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.devices == nil {
		c.devices = &Devices{
			c: c, handlers: map[int]func(DeviceEvent){},
			cache: map[string]cachedList{}, identityOfKey: map[string]string{}, warned: map[string]bool{},
		}
	}
	return c.devices
}

// OnEvent registers fn for device notices. fn runs on the goroutine that
// noticed the change and must not block: hand the work to another goroutine.
func (d *Devices) OnEvent(fn func(DeviceEvent)) (unsubscribe func()) {
	d.hmu.Lock()
	defer d.hmu.Unlock()
	id := d.nextH
	d.nextH++
	d.handlers[id] = fn
	return func() {
		d.hmu.Lock()
		defer d.hmu.Unlock()
		delete(d.handlers, id)
	}
}

func (d *Devices) emit(e DeviceEvent) {
	d.hmu.Lock()
	fns := make([]func(DeviceEvent), 0, len(d.handlers))
	for _, f := range d.handlers {
		fns = append(fns, f)
	}
	d.hmu.Unlock()
	for _, f := range fns {
		f(e)
	}
}

func (d *Devices) store() StateStore { return d.c.store }

func (d *Devices) ownHub() string { return trimURL(d.c.HubURL) }

func path(parts ...string) string {
	var b strings.Builder
	for i, p := range parts {
		if i%2 == 0 {
			b.WriteString(p)
		} else {
			b.WriteString(url.PathEscape(p))
		}
	}
	return b.String()
}

// ---- own identity ----

// OwnIdentity is the identity id this program belongs to, "" for a bare key.
func (d *Devices) OwnIdentity() string { return d.c.Identity.IdentityID() }

// OwnCert is this device's cert, as presented at login.
func (d *Devices) OwnCert() (SubkeyCert, error) {
	c := d.c.Identity.Cert()
	if c == nil {
		return SubkeyCert{}, ErrNoIdentityControl
	}
	return *c, nil
}

// OwnChain is the own control chain as this device holds it (its pin).
func (d *Devices) OwnChain() (*ControlChain, error) {
	c := d.c.Identity.Chain()
	if c == nil {
		return nil, ErrNoIdentityControl
	}
	return c, nil
}

// IsMaster reports whether this device holds the head's controller key.
func (d *Devices) IsMaster() bool { return d.c.Identity.IsMaster() }

// designation is the home hub list hub holds for identityID, checked against
// chain, or nil when it holds none. A list that is not live under the chain
// is an error: the hub is not trusted with it.
func (d *Devices) designation(ctx context.Context, hub, identityID string, chain *ControlChain, quick bool) (*HomeHubList, error) {
	var l HomeHubList
	err := d.c.hubCall(ctx, hub, http.MethodGet, path("/identity/", identityID, "/designation"), nil, &l, quick)
	if hubStatus(err) == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if l.IdentityID != identityID || chain.VerifyHomeHubList(&l) != nil {
		return nil, &HubError{Status: http.StatusOK, Body: "the home hub list is not live under the identity's control chain"}
	}
	return &l, nil
}

// HomeHubs are the home hubs the program named, read from its hub and
// checked against its chain. Nothing is chosen here: with none named this is
// ErrNoHomeHub, and the program calls PublishHomeHubs.
func (d *Devices) HomeHubs(ctx context.Context) ([]string, error) {
	chain, err := d.OwnChain()
	if err != nil {
		return nil, err
	}
	l, err := d.designation(ctx, d.ownHub(), chain.IdentityID(), chain, false)
	if err != nil {
		if cached, cerr := getJSON[[]string](d.store(), "home/own"); cerr == nil && cached != nil && len(*cached) > 0 {
			return *cached, nil
		}
		return nil, err
	}
	if l == nil || len(l.Hubs) == 0 {
		return nil, ErrNoHomeHub
	}
	out := make([]string, len(l.Hubs))
	for i, h := range l.Hubs {
		out[i] = trimURL(h)
	}
	return out, putJSON(d.store(), "home/own", out)
}

// PublishHomeHubs names the identity's home hubs, in order of preference:
// the master signs the list and writes it to every hub in it, after the
// control chain each hub needs to check it. Each hub must have met the
// identity (the program signed in there once). This is the program's own
// decision, taken with the hub its operator configured: the SDK never names
// a home hub by itself. It fails only when no hub took the list.
func (d *Devices) PublishHomeHubs(ctx context.Context, hubs []string) (*HomeHubList, HubFanOut, error) {
	var urls []string
	for _, h := range hubs {
		if h = trimURL(h); h != "" && !slices.Contains(urls, h) {
			urls = append(urls, h)
		}
	}
	if len(urls) == 0 {
		return nil, HubFanOut{}, errors.New("wavvon: name at least one home hub")
	}
	ctrl, chain, err := d.c.Identity.master("choose the home hubs")
	if err != nil {
		return nil, HubFanOut{}, err
	}
	// A hub takes a chain only for an identity it has met: sign in here first.
	if _, err := d.c.Login(ctx); err != nil {
		return nil, HubFanOut{}, err
	}
	var current uint64
	for _, hub := range append([]string{d.ownHub()}, urls...) {
		if l, err := d.designation(ctx, hub, chain.IdentityID(), chain, true); err == nil && l != nil {
			current = max(current, l.Sequence)
		}
	}
	list := buildHomeHubList(ctrl, chain.IdentityID(), chain.Sequence(), urls, unixNow(), current+1)
	records := chain.Records()
	out := HubFanOut{Failed: map[string]error{}}
	for _, hub := range urls {
		err := d.c.hubCall(ctx, hub, http.MethodPost, path("/identity/", list.IdentityID, "/control"), records, nil, false)
		if err == nil {
			err = d.c.hubCall(ctx, hub, http.MethodPost, path("/identity/", list.IdentityID, "/designation"), list, nil, false)
		}
		if err != nil {
			out.Failed[hub] = err
			continue
		}
		out.Accepted = append(out.Accepted, hub)
	}
	if len(out.Accepted) == 0 {
		return nil, out, fmt.Errorf("wavvon: no hub took the home hub list: %w", out.Failed[urls[0]])
	}
	if err := putJSON(d.store(), "home/own", urls); err != nil {
		return nil, out, err
	}
	d.pubMu.Lock()
	d.published = nil
	d.pubMu.Unlock()
	return &list, out, nil
}

func (d *Devices) withOwnHub(hubs []string) []string {
	own := d.ownHub()
	out := []string{own}
	for _, h := range hubs {
		if h != own {
			out = append(out, h)
		}
	}
	return out
}

func (d *Devices) storedKey() (*storedKey, error) {
	chain, err := d.OwnChain()
	if err != nil {
		return nil, err
	}
	era := chain.LastRecovery()
	k, err := getJSON[storedKey](d.store(), "device/self")
	if err != nil {
		return nil, err
	}
	if k != nil && k.RecoverySeq == era {
		return k, nil
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	label := d.c.opts.Device.Label
	if label == "" {
		label = d.c.Identity.DeviceLabel()
	}
	secret := randomKey()
	k = &storedKey{DeviceID: hex.EncodeToString(id[:]), SecretHex: hex.EncodeToString(secret[:]), Label: label, IssuedAt: unixNow(), RecoverySeq: era}
	if err := putJSON(d.store(), "device/self", k); err != nil {
		return nil, err
	}
	return k, nil
}

func (k *storedKey) secret() (key32, error) {
	s, ok := hex32(k.SecretHex)
	if !ok {
		return key32{}, errors.New("wavvon: the stored device key is not 32 bytes of hex")
	}
	return s, nil
}

// OwnKey is this install's device id and DM public key, made on first use
// (and again after a recovery).
func (d *Devices) OwnKey() (OwnDeviceKey, error) {
	k, err := d.storedKey()
	if err != nil {
		return OwnDeviceKey{}, err
	}
	s, err := k.secret()
	if err != nil {
		return OwnDeviceKey{}, err
	}
	pub := x25519Pub(s)
	return OwnDeviceKey{DeviceID: k.DeviceID, DHPubkeyHex: hex.EncodeToString(pub[:]), Label: k.Label}, nil
}

func (d *Devices) ownSecret() (key32, error) {
	k, err := d.storedKey()
	if err != nil {
		return key32{}, err
	}
	return k.secret()
}

// OwnRecord is this device's signed record.
func (d *Devices) OwnRecord() (DeviceKeyRecord, error) {
	k, err := d.storedKey()
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	s, err := k.secret()
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	cert, err := d.OwnCert()
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	pub := x25519Pub(s)
	return buildDeviceKeyRecord(d.c.Identity.device(), cert, k.DeviceID, hex.EncodeToString(pub[:]), k.Label, k.IssuedAt), nil
}

// VoiceKeyWrap wraps a voice sender key (key, salt, keyID) from this device to
// the device whose DM public key is recipientDevicePub (voice-key/v2). It
// returns the ciphertext and the fresh nonce.
func (d *Devices) VoiceKeyWrap(recipientDevicePub [32]byte, channelID string, senderKey [32]byte, salt [4]byte, keyID uint32) (ciphertext []byte, nonce [12]byte, err error) {
	s, err := d.ownSecret()
	if err != nil {
		return nil, nonce, err
	}
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, nonce, err
	}
	ciphertext, err = voiceKeyWrapWithNonce(s, recipientDevicePub, channelID, senderKey, salt, keyID, nonce)
	return ciphertext, nonce, err
}

// VoiceKeyUnwrap is the inverse of VoiceKeyWrap, from the sending device's DM
// public key.
func (d *Devices) VoiceKeyUnwrap(senderDevicePub [32]byte, channelID string, ciphertext, nonce []byte) (senderKey [32]byte, salt [4]byte, keyID uint32, err error) {
	s, err := d.ownSecret()
	if err != nil {
		return senderKey, salt, 0, err
	}
	return voiceKeyUnwrap(s, senderDevicePub, channelID, ciphertext, nonce)
}

// ---- publication and use ----

// EnsurePublished makes sure the device can seal and be sealed to: its record
// on every home hub and a use report. Done once; Start forces it again. Fails
// with ErrNoHomeHub while the identity has none, *DeviceDetachedError when
// the hubs say this device was unlinked.
func (d *Devices) EnsurePublished(ctx context.Context) (DeviceKeyRecord, error) {
	return d.publish(ctx, false)
}

// VoiceRecord is the record a voice join carries. Voice needs no home hub:
// the record travels inline in voice_join, and the hub and every peer check it
// against the chain sent with it. With a home hub it is also published, as for
// DMs; without one it is only checked against the own chain.
func (d *Devices) VoiceRecord(ctx context.Context) (DeviceKeyRecord, error) {
	record, err := d.EnsurePublished(ctx)
	if !errors.Is(err, ErrNoHomeHub) {
		return record, err
	}
	chain, err := d.OwnChain()
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	cert, err := d.OwnCert()
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	if chain.VerifyCert(&cert) != nil {
		return DeviceKeyRecord{}, d.detached(ctx, nil, nil)
	}
	return d.OwnRecord()
}

func (d *Devices) publish(ctx context.Context, refresh bool) (DeviceKeyRecord, error) {
	d.pubMu.Lock()
	defer d.pubMu.Unlock()
	if !refresh && d.published != nil {
		return *d.published, nil
	}
	if err := d.c.RequireCapability(ctx, "identity.control"); err != nil {
		return DeviceKeyRecord{}, err
	}
	if err := d.c.RequireCapability(ctx, "dms.devices"); err != nil {
		return DeviceKeyRecord{}, err
	}
	chain, err := d.OwnChain()
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	cert, err := d.OwnCert()
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	if chain.VerifyCert(&cert) != nil {
		return DeviceKeyRecord{}, d.detached(ctx, nil, nil)
	}
	homes, err := d.HomeHubs(ctx)
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	record, err := d.OwnRecord()
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	own := d.ownHub()
	p := path("/identity/", record.IdentityID, "/device-keys")
	body := map[string]any{"record": record}
	for _, hub := range d.withOwnHub(homes) {
		err := d.c.hubCall(ctx, hub, http.MethodPut, p, body, nil, false)
		if isConflict(err, "device_detached") || isConflict(err, "device_retired") {
			d.published = nil
			return DeviceKeyRecord{}, d.detached(ctx, &record, nil)
		}
		if err != nil && hub == own {
			return DeviceKeyRecord{}, err
		}
	}
	if err := d.reportSeen(ctx, record); err != nil {
		d.published = nil
		return DeviceKeyRecord{}, err
	}
	d.published = &record
	return record, nil
}

// Seen reports that this device is in use (on connect and every 24 hours;
// see Start).
func (d *Devices) Seen(ctx context.Context) error {
	record, err := d.EnsurePublished(ctx)
	if err != nil {
		return err
	}
	err = d.reportSeen(ctx, record)
	var det *DeviceDetachedError
	if errors.As(err, &det) {
		d.pubMu.Lock()
		d.published = nil
		d.pubMu.Unlock()
	}
	return err
}

func (d *Devices) reportSeen(ctx context.Context, record DeviceKeyRecord) error {
	err := d.c.jsonCall(ctx, http.MethodPost, path("/identity/", record.IdentityID, "/device-keys/", record.DeviceID, "/seen"), nil, nil, nil)
	if isConflict(err, "device_detached") {
		return d.detached(ctx, &record, nil)
	}
	return err
}

// Start publishes, reports use now and then every 24 hours in a goroutine of
// its own. Stop ends the goroutine.
func (d *Devices) Start(ctx context.Context) (DeviceKeyRecord, error) {
	record, err := d.publish(ctx, true)
	if err != nil {
		return record, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopSeen == nil {
		sctx, cancel := context.WithCancel(context.Background())
		d.stopSeen = cancel
		go func() {
			t := time.NewTicker(seenEvery)
			defer t.Stop()
			for {
				select {
				case <-sctx.Done():
					return
				case <-t.C:
					var det *DeviceDetachedError
					if errors.As(d.Seen(sctx), &det) {
						d.mu.Lock()
						d.stopSeen = nil
						d.mu.Unlock()
						cancel()
						return
					}
				}
			}
		}()
	}
	return record, nil
}

// Stop ends the 24-hour use reports Start began.
func (d *Devices) Stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopSeen != nil {
		d.stopSeen()
		d.stopSeen = nil
	}
}

// HandleEvent follows dm_devices_changed and identity_control_changed: the
// list is fetched again, with its chain, and its notices emitted. Other
// events are ignored.
func (d *Devices) HandleEvent(ctx context.Context, ev Event) {
	switch e := ev.(type) {
	case *DMDevicesChanged:
		d.Invalidate(e.Master)
		d.emit(DevicesChanged{IdentityID: e.Master})
		_, _ = d.List(ctx, e.Master, ListOptions{})
	case *IdentityControlChanged:
		d.Invalidate(e.IdentityID)
		_, _ = d.List(ctx, e.IdentityID, ListOptions{Fresh: true})
	}
}

// Invalidate forgets the cached list of identityID, so the next use fetches
// it.
func (d *Devices) Invalidate(identityID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.cache, identityID)
}

// detached runs when this device was unlinked: it gives itself up with its
// own signature (when its record still verifies), deletes its DM key and says
// so. It returns the error to hand back. The caller holds pubMu or has
// cleared published itself.
func (d *Devices) detached(ctx context.Context, record *DeviceKeyRecord, idleDays *uint32) error {
	deviceID := ""
	if k, _ := getJSON[storedKey](d.store(), "device/self"); k != nil {
		deviceID = k.DeviceID
	}
	if record != nil {
		deviceID = record.DeviceID
		if chain, err := d.OwnChain(); err == nil {
			ret := buildDeviceRetirement(d.c.Identity.device(), record.IdentityID, chain.Sequence(), record.DeviceID, unixNow())
			homes, _ := d.HomeHubs(ctx)
			p := path("/identity/", ret.IdentityID, "/device-keys/", ret.DeviceID, "/retire")
			for _, hub := range d.withOwnHub(homes) {
				_ = d.c.hubCall(ctx, hub, http.MethodPost, p, ret, nil, true)
			}
		}
	}
	_ = d.store().Delete("device/self")
	mustRelink := !d.IsMaster()
	d.emit(DeviceDetached{DeviceID: deviceID, MustRelink: mustRelink, IdleDays: idleDays})
	return &DeviceDetachedError{DeviceID: deviceID, MustRelink: mustRelink, IdleDays: idleDays}
}

// ---- the master's settings of the identity's devices ----

// toHomeHubs writes to every home hub; the program's own hub must take it.
func (d *Devices) toHomeHubs(ctx context.Context, method, p string, body any) error {
	homes, err := d.HomeHubs(ctx)
	if err != nil {
		return err
	}
	own := d.ownHub()
	for _, hub := range d.withOwnHub(homes) {
		if err := d.c.hubCall(ctx, hub, method, p, body, nil, false); err != nil && hub == own {
			return err
		}
	}
	return nil
}

// SetIdleDays sets how long a linked device may go unused before its home
// hubs detach it (0 = never; see IdleDayChoices). Master only; the master
// device itself is never detached for being idle.
func (d *Devices) SetIdleDays(ctx context.Context, deviceID string, days uint32) (*DeviceIdlePolicy, error) {
	ctrl, chain, err := d.c.Identity.master("set a device's idle limit")
	if err != nil {
		return nil, err
	}
	list, err := d.List(ctx, chain.IdentityID(), ListOptions{Fresh: true})
	if err != nil {
		return nil, err
	}
	var current uint64
	for _, dev := range list.Devices {
		if dev.Record.DeviceID != deviceID {
			continue
		}
		if dev.IsMaster {
			return nil, errors.New("wavvon: the master device is never detached for being idle")
		}
		if dev.IdlePolicy != nil {
			current = dev.IdlePolicy.Sequence
		}
	}
	policy := buildDeviceIdlePolicy(ctrl, chain.IdentityID(), chain.Sequence(), deviceID, days, current+1, unixNow())
	if err := d.toHomeHubs(ctx, http.MethodPut, path("/identity/", policy.IdentityID, "/device-keys/", deviceID, "/idle-policy"), policy); err != nil {
		return nil, err
	}
	d.Invalidate(policy.IdentityID)
	return &policy, nil
}

// IdleDays is the idle limit of a device in days (0 = never: a device
// without a policy is never detached). deviceID "" is this device.
func (d *Devices) IdleDays(ctx context.Context, deviceID string) (uint32, error) {
	own, err := d.OwnKey()
	if err != nil {
		return 0, err
	}
	if deviceID == "" {
		deviceID = own.DeviceID
	}
	list, err := d.List(ctx, d.OwnIdentity(), ListOptions{})
	if err != nil {
		return 0, err
	}
	for _, dev := range list.Devices {
		if dev.Record.DeviceID == deviceID && dev.IdlePolicy != nil {
			return dev.IdlePolicy.MaxIdleDays, nil
		}
	}
	return 0, nil
}

// Retire retires a device's DM key for good. deviceID "" is this device
// ("Remove this device": any device may give itself up, and its DM key is
// then deleted); another device's needs the master.
func (d *Devices) Retire(ctx context.Context, deviceID string) (*DeviceKeyRetirement, error) {
	own, err := d.OwnKey()
	if err != nil {
		return nil, err
	}
	chain, err := d.OwnChain()
	if err != nil {
		return nil, err
	}
	target := deviceID
	if target == "" {
		target = own.DeviceID
	}
	isOwn := target == own.DeviceID
	by := d.c.Identity.device()
	if !isOwn {
		if by, _, err = d.c.Identity.master("retire another device"); err != nil {
			return nil, err
		}
	}
	ret := buildDeviceRetirement(by, chain.IdentityID(), chain.Sequence(), target, unixNow())
	if err := d.toHomeHubs(ctx, http.MethodPost, path("/identity/", ret.IdentityID, "/device-keys/", target, "/retire"), ret); err != nil {
		return nil, err
	}
	if isOwn {
		if err := d.store().Delete("device/self"); err != nil {
			return nil, err
		}
		d.pubMu.Lock()
		d.published = nil
		d.pubMu.Unlock()
	}
	d.Invalidate(ret.IdentityID)
	return &ret, nil
}

func (d *Devices) revokeSubkey(ctx context.Context, subkey string) error {
	ctrl, chain, err := d.c.Identity.master("unlink a device")
	if err != nil {
		return err
	}
	entry := buildRevocation(ctrl, chain.IdentityID(), chain.Sequence(), subkey, unixNow())
	return d.toHomeHubs(ctx, http.MethodPost, path("/identity/", entry.IdentityID, "/revocations"), entry)
}

// ---- lists ----

func (d *Devices) conflictOf(identityID string) (*IdentityConflictError, error) {
	c, err := getJSON[storedConflict](d.store(), "conflict/"+identityID)
	if err != nil || c == nil {
		return nil, err
	}
	return &IdentityConflictError{IdentityID: identityID, PinnedHead: c.Pinned, FetchedHead: c.Fetched}, nil
}

// List is the verified device list of pubkey, an identity id (the roster key
// of anyone who signed in with a cert). The chain served with it is verified
// and compared with the pin: a chain below it is ignored (ControlBehind), two
// transfers are an *IdentityConflictError until AcceptIdentityHead. Every
// record's cert is checked against the chain, so a hub can hide a device but
// never add one; retirements and detachments are the union of every home hub
// that answers. Fails with *RecipientHasNoDevicesError when no hub knows a
// device for it.
func (d *Devices) List(ctx context.Context, pubkey string, opts ListOptions) (*DeviceList, error) {
	d.mu.Lock()
	known := pubkey
	if m, ok := d.identityOfKey[pubkey]; ok {
		known = m
	}
	hit, ok := d.cache[known]
	d.mu.Unlock()
	if conflict, err := d.conflictOf(known); err != nil || conflict != nil {
		if err != nil {
			return nil, err
		}
		return nil, conflict
	}
	if ok && !opts.Fresh && time.Since(hit.at) < deviceCacheFor {
		return hit.list.clone(), nil
	}
	hub := opts.Hub
	if hub == "" {
		b, err := d.store().Get("hub/" + pubkey)
		if err != nil {
			return nil, err
		}
		hub = string(b)
	}
	q := url.Values{}
	if hub != "" {
		q.Set("hub", hub)
	}
	var wire wireList
	err := d.c.jsonCall(ctx, http.MethodGet, path("/identity/", pubkey, "/device-keys"), q, nil, &wire)
	if hubStatus(err) == http.StatusNotFound {
		return nil, &RecipientHasNoDevicesError{PublicKey: pubkey}
	}
	if err != nil {
		return nil, err
	}
	return d.ingest(ctx, pubkey, wire, hub)
}

// ingestFromConflict takes the lists a hub sent with a 409 devices_changed,
// keyed by identity id.
func (d *Devices) ingestFromConflict(ctx context.Context, lists map[string]json.RawMessage) error {
	for id, raw := range lists {
		d.Invalidate(id)
		d.emit(DevicesChanged{IdentityID: id})
		var wire wireList
		_ = json.Unmarshal(raw, &wire)
		if _, err := d.ingest(ctx, id, wire, ""); err != nil {
			return err
		}
	}
	return nil
}

func parseRecord(raw json.RawMessage) (*DeviceKeyRecord, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var r DeviceKeyRecord
	if json.Unmarshal(raw, &r) != nil {
		return nil, false
	}
	return &r, true
}

func parsePolicy(raw json.RawMessage) *DeviceIdlePolicy {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var p DeviceIdlePolicy
	if json.Unmarshal(raw, &p) != nil {
		return nil
	}
	return &p
}

// PinnedChain is the pinned chain of an identity, nil for one never seen.
func (d *Devices) PinnedChain(identityID string) (*ControlChain, error) {
	if identityID != "" && identityID == d.OwnIdentity() {
		return d.OwnChain()
	}
	records, err := getJSON[[]ControlRecord](d.store(), "control/"+identityID)
	if err != nil || records == nil {
		return nil, err
	}
	return VerifyControlChain(identityID, *records)
}

// CheckChain checks a chain served for identityID (by servedBy, "" for the
// program's hub) against the pin and adopts it when it advances or wins a
// fork. It returns the chain to trust and emits IdentityChanged,
// ControlBehind and IdentityConflict. With no records it is the pinned chain,
// or *RecipientHasNoDevicesError for an identity never seen.
func (d *Devices) CheckChain(identityID string, records []ControlRecord, servedBy string) (*ControlChain, error) {
	if servedBy == "" {
		servedBy = d.ownHub()
	}
	pinned, err := d.PinnedChain(identityID)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		if pinned != nil {
			return pinned, nil
		}
		return nil, &RecipientHasNoDevicesError{PublicKey: identityID}
	}
	fetched, err := VerifyControlChain(identityID, records)
	if err != nil {
		return nil, err
	}
	if pinned == nil {
		return fetched, putJSON(d.store(), "control/"+identityID, fetched.records)
	}
	own := identityID == d.OwnIdentity()
	cmp, err := CompareChains(pinned, fetched, servedBy)
	var rollback *ControlRollbackError
	var conflict *IdentityConflictError
	switch {
	case errors.As(err, &rollback):
		d.emit(ControlBehind{IdentityID: identityID, HubURL: servedBy, PinnedSequence: pinned.Sequence(), ServedSequence: fetched.Sequence()})
		return pinned, nil
	case errors.As(err, &conflict):
		if perr := putJSON(d.store(), "conflict/"+identityID, storedConflict{Pinned: conflict.PinnedHead, Fetched: conflict.FetchedHead}); perr != nil {
			return nil, perr
		}
		d.emit(IdentityConflict{IdentityID: identityID, PinnedHead: conflict.PinnedHead, FetchedHead: conflict.FetchedHead})
		return nil, err
	case err != nil:
		return nil, err
	}
	switch cmp.Verdict {
	case ChainSame:
		return pinned, nil
	case ChainLoses:
		d.emit(ControlBehind{IdentityID: identityID, HubURL: servedBy, PinnedSequence: pinned.Sequence(), ServedSequence: fetched.Sequence()})
		return pinned, nil
	}
	from := pinned.Sequence() + 1
	if cmp.Verdict == ChainReplaced {
		from = cmp.At
	}
	if own {
		if _, err := d.c.Identity.AdoptChain(fetched.records, servedBy); err != nil {
			return nil, err
		}
		d.pubMu.Lock()
		d.published = nil
		d.pubMu.Unlock()
	} else if err := putJSON(d.store(), "control/"+identityID, fetched.records); err != nil {
		return nil, err
	}
	for _, r := range fetched.records[from:] {
		if r.Kind == ControlTransfer || r.Kind == ControlRecovery {
			ev := IdentityChanged{IdentityID: identityID, Own: own, Kind: r.Kind, Sequence: r.Sequence}
			if r.Kind == ControlRecovery && r.Evidence != nil {
				ev.VouchedBy = r.Evidence.Vouch.HubPubkey
			}
			d.emit(ev)
		}
	}
	return fetched, nil
}

type listSource struct {
	list wireList
	hub  string
}

func (d *Devices) ingest(ctx context.Context, pubkey string, primary wireList, hint string) (*DeviceList, error) {
	identityID := ""
	switch {
	case len(primary.Control) > 0:
		identityID = primary.Control[0].IdentityID
	default:
		for _, raw := range append(recordsOf(primary.Devices), detachedRecordsOf(primary.Detached)...) {
			if r, ok := parseRecord(raw); ok {
				identityID = r.IdentityID
				break
			}
		}
	}
	if identityID == "" {
		d.mu.Lock()
		identityID = d.identityOfKey[pubkey]
		d.mu.Unlock()
		if identityID == "" {
			identityID = pubkey
		}
	}
	if pubkey != identityID {
		d.mu.Lock()
		d.identityOfKey[pubkey] = identityID
		d.mu.Unlock()
	}
	chain, err := d.CheckChain(identityID, primary.Control, hint)
	if err != nil {
		return nil, err
	}
	sources := []listSource{{list: primary, hub: hint}}
	for _, hub := range d.otherHomeHubs(ctx, identityID, chain, hint) {
		var l wireList
		if d.c.hubCall(ctx, hub, http.MethodGet, path("/identity/", identityID, "/device-keys"), nil, &l, true) != nil {
			continue
		}
		c, err := d.CheckChain(identityID, l.Control, hub)
		var conflict *IdentityConflictError
		if errors.As(err, &conflict) {
			return nil, err
		}
		if err != nil {
			continue
		}
		chain = c
		sources = append(sources, listSource{list: l, hub: hub})
	}

	list := &DeviceList{IdentityID: identityID, Chain: chain}
	for _, s := range sources {
		if n := len(s.list.Control); n > 0 && uint64(n-1) < chain.Sequence() {
			hub := s.hub
			if hub == "" {
				hub = d.ownHub()
			}
			list.BehindHubs = append(list.BehindHubs, hub)
		}
	}
	now := unixNow()
	records := map[string]*DeviceKeyRecord{}
	for _, s := range sources {
		for _, dev := range s.list.Devices {
			r, ok := parseRecord(dev.Record)
			if !ok || r.IdentityID != identityID || !r.verifiedAt(chain, now) {
				continue
			}
			policy := parsePolicy(dev.IdlePolicy)
			if policy != nil && (policy.DeviceID != r.DeviceID || policy.Verify(chain) != nil) {
				policy = nil
			}
			records[r.DeviceID] = r
			i := slices.IndexFunc(list.Devices, func(l LiveDevice) bool { return l.Record.DeviceID == r.DeviceID })
			if i < 0 {
				list.Devices = append(list.Devices, LiveDevice{Record: *r, IdlePolicy: policy, LastSeenAt: dev.LastSeenAt, IsMaster: r.SignerPubkey == chain.MasterSubkey()})
				continue
			}
			prev := &list.Devices[i]
			if policy != nil && (prev.IdlePolicy == nil || policy.Sequence > prev.IdlePolicy.Sequence) {
				prev.IdlePolicy = policy
			}
			if dev.LastSeenAt != nil {
				at := *dev.LastSeenAt
				if prev.LastSeenAt != nil {
					at = max(at, *prev.LastSeenAt)
				}
				prev.LastSeenAt = &at
			}
		}
		for _, dev := range s.list.Detached {
			r, ok := parseRecord(dev.Record)
			if !ok || r.IdentityID != identityID || !r.verifiedAt(chain, 0) {
				continue
			}
			records[r.DeviceID] = r
			if !slices.ContainsFunc(list.Detached, func(x DetachedDevice) bool { return x.Record.DeviceID == r.DeviceID }) {
				list.Detached = append(list.Detached, DetachedDevice{Record: *r, IdlePolicy: parsePolicy(dev.IdlePolicy), DetachedAt: dev.DetachedAt})
			}
		}
	}
	for _, s := range sources {
		for _, raw := range s.list.Retirements {
			var r DeviceKeyRetirement
			if json.Unmarshal(raw, &r) != nil || r.IdentityID != identityID || slices.Contains(list.Retired, r.DeviceID) {
				continue
			}
			if r.Verify(chain, records[r.DeviceID]) == nil {
				list.Retired = append(list.Retired, r.DeviceID)
			}
		}
	}
	list.Devices = slices.DeleteFunc(list.Devices, func(l LiveDevice) bool {
		return slices.Contains(list.Retired, l.Record.DeviceID) ||
			slices.ContainsFunc(list.Detached, func(x DetachedDevice) bool { return x.Record.DeviceID == l.Record.DeviceID })
	})
	list.Detached = slices.DeleteFunc(list.Detached, func(x DetachedDevice) bool { return slices.Contains(list.Retired, x.Record.DeviceID) })

	if err := d.pinDevices(list); err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.cache[identityID] = cachedList{at: time.Now(), list: list.clone()}
	d.mu.Unlock()
	if identityID == d.OwnIdentity() {
		if err := d.ownHousekeeping(ctx, list); err != nil {
			return nil, err
		}
	}
	return list, nil
}

func recordsOf(devs []wireDevice) []json.RawMessage {
	out := make([]json.RawMessage, len(devs))
	for i, x := range devs {
		out[i] = x.Record
	}
	return out
}

func detachedRecordsOf(devs []wireDetached) []json.RawMessage {
	out := make([]json.RawMessage, len(devs))
	for i, x := range devs {
		out[i] = x.Record
	}
	return out
}

func (d *Devices) otherHomeHubs(ctx context.Context, identityID string, chain *ControlChain, hint string) []string {
	own := d.ownHub()
	var hubs []string
	if identityID == d.OwnIdentity() {
		hubs, _ = d.HomeHubs(ctx)
	} else {
		for _, hub := range []string{own, hint} {
			if hub == "" {
				continue
			}
			if l, err := d.designation(ctx, hub, identityID, chain, true); err == nil && l != nil {
				hubs = l.Hubs
				break
			}
		}
	}
	var out []string
	for _, h := range hubs {
		if h = trimURL(h); h != own && h != trimURL(hint) {
			out = append(out, h)
		}
	}
	return out
}

func (d *Devices) pins(identityID string) (pins, error) {
	p, err := getJSON[pins](d.store(), "devs/"+identityID)
	if err != nil || p == nil {
		return nil, err
	}
	return *p, nil
}

func (d *Devices) pinDevices(list *DeviceList) error {
	own := list.IdentityID == d.OwnIdentity()
	ownID := ""
	if own {
		k, err := getJSON[storedKey](d.store(), "device/self")
		if err != nil {
			return err
		}
		if k != nil {
			ownID = k.DeviceID
		}
	}
	d.pinMu.Lock()
	current, err := d.pins(list.IdentityID)
	if err != nil {
		d.pinMu.Unlock()
		return err
	}
	had := current != nil
	next := pins{}
	for k, v := range current {
		next[k] = v
	}
	var events []DeviceEvent
	for i := range list.Devices {
		dev := &list.Devices[i]
		id := dev.Record.DeviceID
		pin, ok := next[id]
		switch {
		case !ok:
			next[id] = PinnedDevice{DH: dev.Record.DHPubkeyHex, Label: dev.Record.Label, Signer: dev.Record.SignerPubkey}
			if had && id != ownID {
				events = append(events, DeviceAdded{IdentityID: list.IdentityID, Own: own, Record: dev.Record})
			}
		case pin.DH != dev.Record.DHPubkeyHex:
			dev.Blocked = true
			if pin.Blocked != dev.Record.DHPubkeyHex {
				events = append(events, DeviceKeyChanged{IdentityID: list.IdentityID, Own: own, DeviceID: id, Label: pin.Label, Pinned: pin.DH, Fetched: dev.Record.DHPubkeyHex})
				pin.Blocked = dev.Record.DHPubkeyHex
				next[id] = pin
			}
		case pin.Gone:
			// A device that came back under the same key is the same device.
			next[id] = PinnedDevice{DH: pin.DH, Label: dev.Record.Label, Signer: dev.Record.SignerPubkey}
		}
	}
	for id, pin := range next {
		if pin.Gone || slices.ContainsFunc(list.Devices, func(l LiveDevice) bool { return l.Record.DeviceID == id }) {
			continue
		}
		pin.Gone = true
		next[id] = pin
		reason := RemovedGone
		var idle *uint32
		det := slices.IndexFunc(list.Detached, func(x DetachedDevice) bool { return x.Record.DeviceID == id })
		switch {
		case slices.Contains(list.Retired, id):
			reason = RemovedRetired
		case det >= 0:
			reason = RemovedDetached
		}
		if det >= 0 && list.Detached[det].IdlePolicy != nil {
			days := list.Detached[det].IdlePolicy.MaxIdleDays
			idle = &days
		}
		if had && id != ownID {
			events = append(events, DeviceRemoved{IdentityID: list.IdentityID, Own: own, DeviceID: id, Label: pin.Label, Reason: reason, IdleDays: idle})
		}
	}
	err = putJSON(d.store(), "devs/"+list.IdentityID, next)
	d.pinMu.Unlock()
	for _, e := range events {
		d.emit(e)
	}
	return err
}

// ownHousekeeping reads the identity's own list: is this device still in it;
// on the master, revoke detached subkeys and sign the idle limit of linked
// devices that have none; warn about devices about to go.
func (d *Devices) ownHousekeeping(ctx context.Context, list *DeviceList) error {
	me, err := getJSON[storedKey](d.store(), "device/self")
	if err != nil {
		return err
	}
	cert, err := d.OwnCert()
	if err != nil {
		return err
	}
	if me != nil {
		det := slices.IndexFunc(list.Detached, func(x DetachedDevice) bool { return x.Record.DeviceID == me.DeviceID })
		if det >= 0 || slices.Contains(list.Retired, me.DeviceID) || list.Chain.VerifyCert(&cert) != nil {
			var record *DeviceKeyRecord
			var idle *uint32
			if det >= 0 {
				r := list.Detached[det].Record
				record = &r
				if p := list.Detached[det].IdlePolicy; p != nil {
					days := p.MaxIdleDays
					idle = &days
				}
			}
			d.pubMu.Lock()
			d.published = nil
			d.pubMu.Unlock()
			_ = d.detached(ctx, record, idle)
		}
	}
	if d.IsMaster() {
		self := d.c.Identity.PublicKey
		for _, x := range list.Detached {
			subkey := x.Record.SignerPubkey
			key := "revoked/" + subkey
			if subkey == self {
				continue
			}
			if b, err := d.store().Get(key); err != nil {
				return err
			} else if b != nil {
				continue
			}
			if err := tolerateHub(d.revokeSubkey(ctx, subkey)); err != nil {
				return err
			} else if err := d.store().Put(key, []byte("1")); err != nil {
				return err
			}
			d.emit(DeviceRevoked{DeviceID: x.Record.DeviceID, Label: x.Record.Label, SubkeyPubkey: subkey})
		}
		for i := range list.Devices {
			dev := &list.Devices[i]
			if dev.IsMaster || dev.IdlePolicy != nil || dev.Record.SignerPubkey == self {
				continue
			}
			ctrl, chain, err := d.c.Identity.master("set a device's idle limit")
			if err != nil {
				return err
			}
			p := buildDeviceIdlePolicy(ctrl, chain.IdentityID(), chain.Sequence(), dev.Record.DeviceID, DefaultIdleDays, 1, unixNow())
			err = d.toHomeHubs(ctx, http.MethodPut, path("/identity/", p.IdentityID, "/device-keys/", p.DeviceID, "/idle-policy"), p)
			if err = tolerateHub(err); err != nil {
				return err
			}
			dev.IdlePolicy = &p
			d.emit(IdleLimitSet{DeviceID: p.DeviceID, Days: p.MaxIdleDays})
		}
	}
	now := unixNow()
	for _, dev := range list.Devices {
		if dev.IsMaster || dev.IdlePolicy == nil || dev.IdlePolicy.MaxIdleDays == 0 || dev.LastSeenAt == nil {
			continue
		}
		if me != nil && me.DeviceID == dev.Record.DeviceID {
			continue
		}
		detachesAt := *dev.LastSeenAt + uint64(dev.IdlePolicy.MaxIdleDays)*86400
		tag := fmt.Sprintf("%s/%d", dev.Record.DeviceID, detachesAt)
		if detachesAt > now && detachesAt-now > warnBefore {
			continue
		}
		d.mu.Lock()
		fresh := !d.warned[tag]
		d.warned[tag] = true
		d.mu.Unlock()
		if fresh {
			d.emit(DeviceIdleWarning{DeviceID: dev.Record.DeviceID, Label: dev.Record.Label, DetachesAt: detachesAt})
		}
	}
	return nil
}

// tolerateHub turns a hub's refusal or absence into nil (housekeeping tries
// again on the next list) and keeps every other error.
func tolerateHub(err error) error {
	var he *HubError
	var hu *HubUnavailableError
	if errors.As(err, &he) || errors.As(err, &hu) || errors.Is(err, ErrNoHomeHub) {
		return nil
	}
	return err
}

// ---- decisions the user makes ----

// AcceptIdentityHead: after an identity conflict, the user checked with the
// peer out of band and accepts the chain the hubs serve now. The pin is
// replaced and the conversation unblocked.
func (d *Devices) AcceptIdentityHead(ctx context.Context, identityID string) error {
	if err := d.store().Delete("conflict/" + identityID); err != nil {
		return err
	}
	if err := d.store().Delete("control/" + identityID); err != nil {
		return err
	}
	d.Invalidate(identityID)
	_, err := d.List(ctx, identityID, ListOptions{Fresh: true})
	return err
}

// AcceptDeviceKey records that the user checked and accepts the new key of a
// known device of identityID.
func (d *Devices) AcceptDeviceKey(identityID, deviceID string) error {
	d.pinMu.Lock()
	p, err := d.pins(identityID)
	if err == nil {
		if p == nil {
			p = pins{}
		}
		if pin, ok := p[deviceID]; ok && pin.Blocked != "" {
			pin.DH, pin.Blocked, pin.Signer = pin.Blocked, "", ""
			p[deviceID] = pin
		}
		err = putJSON(d.store(), "devs/"+identityID, p)
	}
	d.pinMu.Unlock()
	d.Invalidate(identityID)
	return err
}

// RememberPeer records where an identity on another hub is reached.
func (d *Devices) RememberPeer(identityID, hubURL string) error {
	if hubURL == "" {
		return nil
	}
	return d.store().Put("hub/"+identityID, []byte(trimURL(hubURL)))
}

// PinnedDevice is the pinned key of a known device, for reading what it sent
// after it left the list; nil when the device was never seen.
func (d *Devices) PinnedDevice(identityID, deviceID string) (*PinnedDevice, error) {
	p, err := d.pins(identityID)
	if err != nil {
		return nil, err
	}
	pin, ok := p[deviceID]
	if !ok {
		return nil, nil
	}
	return &pin, nil
}

// CheckPresented checks a record a peer presented inline (a voice roster)
// with the chain it presented beside it (nil: the pinned chain). The chain is
// checked against the pin, the record against the chain, and the device
// against its pin. It returns true to use it, false when the device's key
// changed since it was pinned.
func (d *Devices) CheckPresented(record DeviceKeyRecord, chain []ControlRecord) (bool, error) {
	if conflict, err := d.conflictOf(record.IdentityID); err != nil || conflict != nil {
		if err != nil {
			return false, err
		}
		return false, conflict
	}
	c, err := d.CheckChain(record.IdentityID, chain, "")
	if err != nil {
		return false, err
	}
	if !record.verifiedAt(c, unixNow()) {
		return false, ErrDeviceRecordInvalid
	}
	d.pinMu.Lock()
	defer d.pinMu.Unlock()
	p, err := d.pins(record.IdentityID)
	if err != nil {
		return false, err
	}
	if pin, ok := p[record.DeviceID]; ok {
		return pin.DH == record.DHPubkeyHex, nil
	}
	if p == nil {
		p = pins{}
	}
	p[record.DeviceID] = PinnedDevice{DH: record.DHPubkeyHex, Label: record.Label, Signer: record.SignerPubkey}
	return true, putJSON(d.store(), "devs/"+record.IdentityID, p)
}
