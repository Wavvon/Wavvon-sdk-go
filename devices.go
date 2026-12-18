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

// Multi-device DM keys (multi-device-dms.md): this install's own random X25519
// device key, its publication on every home hub, use reports, the idle
// setting, and everyone's device lists, verified here so a hub can hide a
// device but never add one. The pins and the notices they raise live here
// too; Dms and voice seal to what this hands them.

// ErrDeviceRecordInvalid: a device record presented inline does not verify
// (its chain, its signature or its cert's expiry).
var ErrDeviceRecordInvalid = errors.New("wavvon: the device record does not verify")

// IdleDayChoices are the idle settings a user picks from, in days; 0 is never.
var IdleDayChoices = []uint32{7, 30, 90, 180, 365, 0}

// DefaultIdleDays is the idle setting a newly published device carries.
const DefaultIdleDays uint32 = 90

const (
	deviceCacheFor = 10 * time.Minute
	seenEvery      = 24 * time.Hour
	warnBefore     = 7 * 86400
)

// DeviceOptions name this device and its first idle setting
// (ClientOptions.Device).
type DeviceOptions struct {
	// Label is this device's name in the user's other devices' lists.
	Label string
	// IdleDays is the idle setting a newly published device carries, in days
	// (0 = never); nil is DefaultIdleDays.
	IdleDays *uint32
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
	// LastSeenAt is shown only to the user's own devices.
	LastSeenAt *uint64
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

// DeviceList is a verified device list.
type DeviceList struct {
	Master   string
	Devices  []LiveDevice
	Detached []DetachedDevice
	// Retired holds the ids of retired devices.
	Retired []string
}

func (l *DeviceList) clone() *DeviceList {
	c := *l
	c.Devices = slices.Clone(l.Devices)
	c.Detached = slices.Clone(l.Detached)
	c.Retired = slices.Clone(l.Retired)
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

// DeviceAdded: a device appeared under a master already pinned. A notice,
// not a block.
type DeviceAdded struct {
	Master string
	Own    bool
	Record DeviceKeyRecord
}

// DeviceRemoved: a device stopped being live.
type DeviceRemoved struct {
	Master   string
	Own      bool
	DeviceID string
	Label    string
	Reason   RemovedReason
	IdleDays *uint32
}

// DeviceKeyChanged: a known device id now carries another key. Only that
// device is left out until Devices.AcceptDeviceKey.
type DeviceKeyChanged struct {
	Master   string
	Own      bool
	DeviceID string
	Label    string
	Pinned   string
	Fetched  string
}

// MasterChanged: the devices of PublicKey belong to another master. The
// conversation is blocked until Devices.AcceptMaster.
type MasterChanged struct {
	PublicKey string
	Pinned    string
	Fetched   string
}

// DeviceDetached: this device was unlinked; its DM key is deleted.
type DeviceDetached struct {
	DeviceID   string
	MustRelink bool
	IdleDays   *uint32
}

// DeviceIdleWarning: one of the user's own devices will be detached at
// DetachesAt (unix seconds) unless it is used.
type DeviceIdleWarning struct {
	DeviceID   string
	Label      string
	DetachesAt uint64
}

// DeviceRevoked: this program, which holds the phrase, revoked the subkey of
// a detached paired device.
type DeviceRevoked struct {
	DeviceID     string
	Label        string
	SubkeyPubkey string
}

// DevicesChanged: a list changed (dm_devices_changed, or a send the hub
// refused).
type DevicesChanged struct{ Master string }

func (DeviceAdded) deviceEvent()       {}
func (DeviceRemoved) deviceEvent()     {}
func (DeviceKeyChanged) deviceEvent()  {}
func (MasterChanged) deviceEvent()     {}
func (DeviceDetached) deviceEvent()    {}
func (DeviceIdleWarning) deviceEvent() {}
func (DeviceRevoked) deviceEvent()     {}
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
}

type storedIdle struct {
	Days      uint32 `json:"days"`
	Sequence  uint64 `json:"sequence"`
	Published bool   `json:"published,omitempty"`
}

type wireList struct {
	Devices     []wireDevice      `json:"devices"`
	Retirements []json.RawMessage `json:"retirements"`
	Detached    []wireDetached    `json:"detached"`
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

// ListOptions say how Devices.List reads a list.
type ListOptions struct {
	// Hub is where a member of another hub lives (default: what
	// Devices.RememberPeer stored).
	Hub string
	// Fresh skips the ten-minute cache.
	Fresh bool
}

// Devices is a program's device layer. Obtain it with Client.Devices.
type Devices struct {
	c *Client

	hmu      sync.Mutex
	handlers map[int]func(DeviceEvent)
	nextH    int

	mu          sync.Mutex
	cache       map[string]cachedList
	masterOfKey map[string]string
	warned      map[string]bool
	stopSeen    context.CancelFunc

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
			cache: map[string]cachedList{}, masterOfKey: map[string]string{}, warned: map[string]bool{},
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

func unixNow() uint64 { return uint64(time.Now().Unix()) }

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

// OwnMaster is the master this program belongs to.
func (d *Devices) OwnMaster() string { return d.c.Identity.MasterPublicKey() }

// OwnCert is the cert that chains the signing key to the master: the
// self-cert of subkey 0, made and registered once.
func (d *Devices) OwnCert(ctx context.Context) (SubkeyCert, error) {
	id := d.c.Identity
	stored, err := getJSON[SubkeyCert](d.store(), "device/cert")
	if err != nil {
		return SubkeyCert{}, err
	}
	if stored != nil && stored.SubkeyPubkey == id.PublicKey && stored.MasterPubkey == d.OwnMaster() {
		return *stored, nil
	}
	cert := buildSubkeyCert(id.master, id.PublicKey, d.c.opts.Device.Label, unixNow(), []string{d.ownHub()})
	// The hub accepts a cert only from a session of its subkey.
	if err := d.c.jsonCall(ctx, http.MethodPost, path("/identity/", cert.MasterPubkey, "/devices"), nil, cert, nil); err != nil {
		return SubkeyCert{}, err
	}
	if err := putJSON(d.store(), "device/cert", cert); err != nil {
		return SubkeyCert{}, err
	}
	return cert, nil
}

// designation is the home hub list hub holds for master, or nil when it holds
// none. A list not signed by that master is an error: the hub is not trusted
// with it.
func (d *Devices) designation(ctx context.Context, hub, master string, quick bool) (*HomeHubList, error) {
	var l HomeHubList
	err := d.c.hubCall(ctx, hub, http.MethodGet, path("/identity/", master, "/designation"), nil, &l, quick)
	if hubStatus(err) == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if l.MasterPubkey != master || l.Verify() != nil {
		return nil, &HubError{Status: http.StatusOK, Body: "the designation is not signed by the master it was asked for"}
	}
	return &l, nil
}

// HomeHubs are the hubs the master designated. The program's own hub becomes
// the first one when none is designated yet.
func (d *Devices) HomeHubs(ctx context.Context) ([]string, error) {
	master, own := d.OwnMaster(), d.ownHub()
	l, err := d.designation(ctx, own, master, false)
	if err != nil {
		return nil, err
	}
	if l != nil && len(l.Hubs) > 0 {
		out := make([]string, len(l.Hubs))
		for i, h := range l.Hubs {
			out[i] = trimURL(h)
		}
		return out, nil
	}
	if l == nil {
		fresh := buildHomeHubList(d.c.Identity.master, []string{own}, unixNow(), 1)
		if err := d.c.hubCall(ctx, own, http.MethodPost, path("/identity/", master, "/designation"), fresh, nil, false); err != nil {
			return nil, err
		}
	}
	return []string{own}, nil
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
	k, err := getJSON[storedKey](d.store(), "device/self")
	if err != nil || k != nil {
		return k, err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	secret := randomKey()
	k = &storedKey{DeviceID: hex.EncodeToString(id[:]), SecretHex: hex.EncodeToString(secret[:]), Label: d.c.opts.Device.Label, IssuedAt: unixNow()}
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

// OwnKey is this install's device id and DM public key, made on first use.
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
func (d *Devices) OwnRecord(ctx context.Context) (DeviceKeyRecord, error) {
	k, err := d.storedKey()
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	s, err := k.secret()
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	cert, err := d.OwnCert(ctx)
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	pub := x25519Pub(s)
	return buildDeviceKeyRecord(d.c.Identity.key, cert, k.DeviceID, hex.EncodeToString(pub[:]), k.Label, k.IssuedAt), nil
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

// EnsurePublished makes sure the device can seal and be sealed to: the
// self-cert and the home hub designation, the record (with the default idle
// setting the first time) on every home hub, and a use report. Done once;
// Start forces it again. Fails with *DeviceDetachedError when the hubs say
// this device was unlinked.
func (d *Devices) EnsurePublished(ctx context.Context) (DeviceKeyRecord, error) {
	return d.publish(ctx, false)
}

func (d *Devices) publish(ctx context.Context, refresh bool) (DeviceKeyRecord, error) {
	d.pubMu.Lock()
	defer d.pubMu.Unlock()
	if !refresh && d.published != nil {
		return *d.published, nil
	}
	if err := d.c.RequireCapability(ctx, "dms.devices"); err != nil {
		return DeviceKeyRecord{}, err
	}
	record, err := d.OwnRecord(ctx)
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	homes, err := d.HomeHubs(ctx)
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	idle, err := getJSON[storedIdle](d.store(), "device/idle")
	if err != nil {
		return DeviceKeyRecord{}, err
	}
	var policy *DeviceIdlePolicy
	if idle == nil || !idle.Published {
		days, seq := DefaultIdleDays, uint64(1)
		if d.c.opts.Device.IdleDays != nil {
			days = *d.c.opts.Device.IdleDays
		}
		if idle != nil {
			days, seq = idle.Days, max(idle.Sequence, 1)
		}
		p := buildDeviceIdlePolicy(d.c.Identity.key, record.MasterPubkey, record.DeviceID, days, seq, unixNow())
		policy = &p
	}
	body := map[string]any{"record": record}
	if policy != nil {
		body["idle_policy"] = policy
	}
	own := d.ownHub()
	p := path("/identity/", record.MasterPubkey, "/device-keys")
	for _, hub := range d.withOwnHub(homes) {
		err := d.c.hubCall(ctx, hub, http.MethodPut, p, body, nil, false)
		if isConflict(err, "device_detached") || isConflict(err, "device_retired") {
			d.published = nil
			return DeviceKeyRecord{}, d.detached(ctx, record, nil)
		}
		if err != nil && hub == own {
			return DeviceKeyRecord{}, err
		}
	}
	if policy != nil {
		if err := putJSON(d.store(), "device/idle", storedIdle{Days: policy.MaxIdleDays, Sequence: policy.Sequence, Published: true}); err != nil {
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
	err := d.c.jsonCall(ctx, http.MethodPost, path("/identity/", record.MasterPubkey, "/device-keys/", record.DeviceID, "/seen"), nil, nil, nil)
	if isConflict(err, "device_detached") {
		return d.detached(ctx, record, nil)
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

// HandleEvent follows a dm_devices_changed frame: the list is fetched again
// and its notices emitted. Other events are ignored.
func (d *Devices) HandleEvent(ctx context.Context, ev Event) {
	e, ok := ev.(*DMDevicesChanged)
	if !ok {
		return
	}
	d.Invalidate(e.Master)
	d.emit(DevicesChanged{Master: e.Master})
	_, _ = d.List(ctx, e.Master, ListOptions{})
}

// Invalidate forgets the cached list of master, so the next use fetches it.
func (d *Devices) Invalidate(master string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.cache, master)
}

// detached runs when this device was unlinked: it gives itself up with its own
// signature, deletes its DM key and says so. It returns the error to hand
// back. The caller holds pubMu or has cleared published itself.
func (d *Devices) detached(ctx context.Context, record DeviceKeyRecord, idleDays *uint32) error {
	ret := buildDeviceRetirement(d.c.Identity.key, record.MasterPubkey, record.DeviceID, unixNow())
	homes, _ := d.HomeHubs(ctx)
	p := path("/identity/", ret.MasterPubkey, "/device-keys/", ret.DeviceID, "/retire")
	for _, hub := range d.withOwnHub(homes) {
		_ = d.c.hubCall(ctx, hub, http.MethodPost, p, ret, nil, true)
	}
	_ = d.store().Delete("device/self")
	_ = d.store().Delete("device/idle")
	d.emit(DeviceDetached{DeviceID: record.DeviceID, IdleDays: idleDays})
	return &DeviceDetachedError{DeviceID: record.DeviceID, IdleDays: idleDays}
}

// ---- settings of the user's own devices ----

// SetIdleDays sets how long a device may go unused before its home hubs
// detach it (0 = never; see IdleDayChoices). deviceID "" is this device; this
// program holds the phrase, so it may set another device's too.
func (d *Devices) SetIdleDays(ctx context.Context, days uint32, deviceID string) (*DeviceIdlePolicy, error) {
	own, err := d.OwnKey()
	if err != nil {
		return nil, err
	}
	target := deviceID
	if target == "" {
		target = own.DeviceID
	}
	master := d.OwnMaster()
	list, err := d.List(ctx, master, ListOptions{Fresh: true})
	if err != nil {
		return nil, err
	}
	var current uint64
	for _, dev := range list.Devices {
		if dev.Record.DeviceID == target && dev.IdlePolicy != nil {
			current = dev.IdlePolicy.Sequence
		}
	}
	isOwn := target == own.DeviceID
	signer := d.c.Identity.master
	if isOwn {
		signer = d.c.Identity.key
		if idle, err := getJSON[storedIdle](d.store(), "device/idle"); err != nil {
			return nil, err
		} else if idle != nil {
			current = max(current, idle.Sequence)
		}
	}
	policy := buildDeviceIdlePolicy(signer, master, target, days, current+1, unixNow())
	homes, err := d.HomeHubs(ctx)
	if err != nil {
		return nil, err
	}
	own0 := d.ownHub()
	p := path("/identity/", master, "/device-keys/", target, "/idle-policy")
	for _, hub := range d.withOwnHub(homes) {
		if err := d.c.hubCall(ctx, hub, http.MethodPut, p, policy, nil, false); err != nil && hub == own0 {
			return nil, err
		}
	}
	if isOwn {
		if err := putJSON(d.store(), "device/idle", storedIdle{Days: days, Sequence: policy.Sequence, Published: true}); err != nil {
			return nil, err
		}
	}
	d.Invalidate(master)
	return &policy, nil
}

// IdleDays is the idle setting of a device in days (0 = never: a device
// without a policy is never detached). deviceID "" is this device.
func (d *Devices) IdleDays(ctx context.Context, deviceID string) (uint32, error) {
	own, err := d.OwnKey()
	if err != nil {
		return 0, err
	}
	if deviceID == "" {
		deviceID = own.DeviceID
	}
	list, err := d.List(ctx, d.OwnMaster(), ListOptions{})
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

// Retire retires a device for good. deviceID "" is this device, whose DM key
// is then deleted; this program holds the phrase, so it may retire another
// device of its master too.
func (d *Devices) Retire(ctx context.Context, deviceID string) (*DeviceKeyRetirement, error) {
	own, err := d.OwnKey()
	if err != nil {
		return nil, err
	}
	target := deviceID
	if target == "" {
		target = own.DeviceID
	}
	isOwn := target == own.DeviceID
	signer := d.c.Identity.master
	if isOwn {
		signer = d.c.Identity.key
	}
	master := d.OwnMaster()
	ret := buildDeviceRetirement(signer, master, target, unixNow())
	homes, err := d.HomeHubs(ctx)
	if err != nil {
		return nil, err
	}
	own0 := d.ownHub()
	p := path("/identity/", master, "/device-keys/", target, "/retire")
	for _, hub := range d.withOwnHub(homes) {
		if err := d.c.hubCall(ctx, hub, http.MethodPost, p, ret, nil, false); err != nil && hub == own0 {
			return nil, err
		}
	}
	if isOwn {
		if err := d.store().Delete("device/self"); err != nil {
			return nil, err
		}
		if err := d.store().Delete("device/idle"); err != nil {
			return nil, err
		}
		d.pubMu.Lock()
		d.published = nil
		d.pubMu.Unlock()
	}
	d.Invalidate(master)
	return &ret, nil
}

func (d *Devices) revokeSubkey(ctx context.Context, subkey string) error {
	entry := buildRevocation(d.c.Identity.master, subkey, unixNow())
	homes, err := d.HomeHubs(ctx)
	if err != nil {
		return err
	}
	own := d.ownHub()
	p := path("/identity/", entry.MasterPubkey, "/revocations")
	for _, hub := range d.withOwnHub(homes) {
		if err := d.c.hubCall(ctx, hub, http.MethodPost, p, entry, nil, false); err != nil && hub == own {
			return err
		}
	}
	return nil
}

// ---- lists ----

// List is the verified device list of pubkey: a master, or a member's roster
// key, which the hub resolves to its master. Every record chain is checked
// here, so a hub can hide a device but never add one; retirements and
// detachments are the union of every home hub that answers. Fails with
// *RecipientHasNoDevicesError when the hub knows no device for it, and
// *MasterChangedError when the master differs from the one pinned for pubkey.
func (d *Devices) List(ctx context.Context, pubkey string, opts ListOptions) (*DeviceList, error) {
	d.mu.Lock()
	known := pubkey
	if m, ok := d.masterOfKey[pubkey]; ok {
		known = m
	}
	hit, ok := d.cache[known]
	d.mu.Unlock()
	if ok && !opts.Fresh && time.Since(hit.at) < deviceCacheFor {
		if err := d.checkMasterPin(pubkey, hit.list.Master); err != nil {
			return nil, err
		}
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
// keyed by master.
func (d *Devices) ingestFromConflict(ctx context.Context, masters map[string]json.RawMessage) error {
	for master, raw := range masters {
		d.Invalidate(master)
		d.emit(DevicesChanged{Master: master})
		var wire wireList
		_ = json.Unmarshal(raw, &wire)
		if _, err := d.ingest(ctx, master, wire, ""); err != nil {
			return err
		}
	}
	return nil
}

func (d *Devices) isMasterKey(pubkey string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.cache[pubkey]; ok {
		return true
	}
	for _, m := range d.masterOfKey {
		if m == pubkey {
			return true
		}
	}
	return false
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

func (d *Devices) ingest(ctx context.Context, pubkey string, primary wireList, hint string) (*DeviceList, error) {
	own := d.OwnMaster()
	var fetched string
	for _, raw := range append(recordsOf(primary.Devices), detachedRecordsOf(primary.Detached)...) {
		if r, ok := parseRecord(raw); ok && r.verifiedAt(0) {
			fetched = r.MasterPubkey
			break
		}
	}
	var master string
	switch {
	case pubkey == own:
		master = pubkey
	case fetched != "":
		master = fetched
	default:
		b, err := d.store().Get("master/" + pubkey)
		if err != nil {
			return nil, err
		}
		switch {
		case b != nil:
			master = string(b)
		case d.isMasterKey(pubkey):
			master = pubkey
		default:
			return nil, &RecipientHasNoDevicesError{PublicKey: pubkey}
		}
	}
	if pubkey != master {
		if err := d.checkMasterPin(pubkey, master); err != nil {
			return nil, err
		}
	}

	sources := []wireList{primary}
	for _, hub := range d.otherHomeHubs(ctx, master, hint) {
		var l wireList
		if d.c.hubCall(ctx, hub, http.MethodGet, path("/identity/", master, "/device-keys"), nil, &l, true) == nil {
			sources = append(sources, l)
		}
	}

	now := unixNow()
	records := map[string]*DeviceKeyRecord{}
	list := &DeviceList{Master: master}
	for _, src := range sources {
		for _, dev := range src.Devices {
			r, ok := parseRecord(dev.Record)
			if !ok || r.MasterPubkey != master || !r.verifiedAt(now) {
				continue
			}
			policy := parsePolicy(dev.IdlePolicy)
			if policy != nil && policy.Verify(r) != nil {
				policy = nil
			}
			records[r.DeviceID] = r
			i := slices.IndexFunc(list.Devices, func(l LiveDevice) bool { return l.Record.DeviceID == r.DeviceID })
			if i < 0 {
				list.Devices = append(list.Devices, LiveDevice{Record: *r, IdlePolicy: policy, LastSeenAt: dev.LastSeenAt})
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
		for _, dev := range src.Detached {
			r, ok := parseRecord(dev.Record)
			if !ok || r.MasterPubkey != master || !r.verifiedAt(0) {
				continue
			}
			records[r.DeviceID] = r
			if !slices.ContainsFunc(list.Detached, func(x DetachedDevice) bool { return x.Record.DeviceID == r.DeviceID }) {
				list.Detached = append(list.Detached, DetachedDevice{Record: *r, IdlePolicy: parsePolicy(dev.IdlePolicy), DetachedAt: dev.DetachedAt})
			}
		}
	}
	for _, src := range sources {
		for _, raw := range src.Retirements {
			var r DeviceKeyRetirement
			if json.Unmarshal(raw, &r) != nil || r.MasterPubkey != master || slices.Contains(list.Retired, r.DeviceID) {
				continue
			}
			if r.Verify(records[r.DeviceID]) == nil {
				list.Retired = append(list.Retired, r.DeviceID)
			}
		}
	}
	list.Devices = slices.DeleteFunc(list.Devices, func(l LiveDevice) bool {
		return slices.Contains(list.Retired, l.Record.DeviceID) ||
			slices.ContainsFunc(list.Detached, func(x DetachedDevice) bool { return x.Record.DeviceID == l.Record.DeviceID })
	})
	list.Detached = slices.DeleteFunc(list.Detached, func(x DetachedDevice) bool { return slices.Contains(list.Retired, x.Record.DeviceID) })

	if pubkey != master {
		d.mu.Lock()
		d.masterOfKey[pubkey] = master
		d.mu.Unlock()
	}
	if err := d.pinDevices(list); err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.cache[master] = cachedList{at: time.Now(), list: list.clone()}
	d.mu.Unlock()
	if master == own {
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

func (d *Devices) otherHomeHubs(ctx context.Context, master, hint string) []string {
	own := d.ownHub()
	var hubs []string
	if master == d.OwnMaster() {
		hubs, _ = d.HomeHubs(ctx)
	} else {
		for _, hub := range []string{own, hint} {
			if hub == "" {
				continue
			}
			if l, err := d.designation(ctx, hub, master, true); err == nil && l != nil {
				hubs = l.Hubs
				break
			}
		}
	}
	var out []string
	for _, h := range hubs {
		if h = trimURL(h); h != own {
			out = append(out, h)
		}
	}
	return out
}

func (d *Devices) checkMasterPin(pubkey, master string) error {
	own := d.OwnMaster()
	if pubkey == master || pubkey == own {
		return nil
	}
	if pubkey == d.c.Identity.PublicKey || pubkey == d.c.CanonicalPubkey() {
		if master != own {
			return &MasterChangedError{PublicKey: pubkey, Pinned: own, Fetched: master}
		}
		return nil
	}
	key := "master/" + pubkey
	d.pinMu.Lock()
	b, err := d.store().Get(key)
	if err == nil && b == nil {
		err = d.store().Put(key, []byte(master))
	}
	d.pinMu.Unlock()
	if err != nil || b == nil || string(b) == master {
		return err
	}
	d.emit(MasterChanged{PublicKey: pubkey, Pinned: string(b), Fetched: master})
	return &MasterChangedError{PublicKey: pubkey, Pinned: string(b), Fetched: master}
}

func (d *Devices) pins(master string) (pins, error) {
	p, err := getJSON[pins](d.store(), "devs/"+master)
	if err != nil || p == nil {
		return nil, err
	}
	return *p, nil
}

func (d *Devices) pinDevices(list *DeviceList) error {
	own := list.Master == d.OwnMaster()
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
	current, err := d.pins(list.Master)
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
				events = append(events, DeviceAdded{Master: list.Master, Own: own, Record: dev.Record})
			}
		case pin.DH != dev.Record.DHPubkeyHex:
			dev.Blocked = true
			if pin.Blocked != dev.Record.DHPubkeyHex {
				events = append(events, DeviceKeyChanged{Master: list.Master, Own: own, DeviceID: id, Label: pin.Label, Pinned: pin.DH, Fetched: dev.Record.DHPubkeyHex})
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
			events = append(events, DeviceRemoved{Master: list.Master, Own: own, DeviceID: id, Label: pin.Label, Reason: reason, IdleDays: idle})
		}
	}
	err = putJSON(d.store(), "devs/"+list.Master, next)
	d.pinMu.Unlock()
	for _, e := range events {
		d.emit(e)
	}
	return err
}

// ownHousekeeping reads the program's own list: is this device still in it,
// should a detached paired subkey be revoked, is any device about to go.
func (d *Devices) ownHousekeeping(ctx context.Context, list *DeviceList) error {
	me, err := getJSON[storedKey](d.store(), "device/self")
	if err != nil {
		return err
	}
	if me != nil {
		det := slices.IndexFunc(list.Detached, func(x DetachedDevice) bool { return x.Record.DeviceID == me.DeviceID })
		if det >= 0 || slices.Contains(list.Retired, me.DeviceID) {
			var record DeviceKeyRecord
			var idle *uint32
			if det >= 0 {
				record = list.Detached[det].Record
				if p := list.Detached[det].IdlePolicy; p != nil {
					days := p.MaxIdleDays
					idle = &days
				}
			} else if record, err = d.OwnRecord(ctx); err != nil {
				return err
			}
			d.pubMu.Lock()
			d.published = nil
			d.pubMu.Unlock()
			_ = d.detached(ctx, record, idle)
		}
	}
	for _, x := range list.Detached {
		subkey := x.Record.SignerPubkey
		key := "revoked/" + subkey
		if subkey == d.c.Identity.PublicKey {
			continue
		}
		if b, err := d.store().Get(key); err != nil {
			return err
		} else if b != nil {
			continue
		}
		err := d.revokeSubkey(ctx, subkey)
		var he *HubError
		var hu *HubUnavailableError
		switch {
		case err == nil:
			if err := d.store().Put(key, []byte("1")); err != nil {
				return err
			}
			d.emit(DeviceRevoked{DeviceID: x.Record.DeviceID, Label: x.Record.Label, SubkeyPubkey: subkey})
		case errors.As(err, &he), errors.As(err, &hu):
		default:
			return err
		}
	}
	now := unixNow()
	for _, dev := range list.Devices {
		if dev.IdlePolicy == nil || dev.IdlePolicy.MaxIdleDays == 0 || dev.LastSeenAt == nil {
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

// ---- decisions the user makes ----

// AcceptMaster records that the user checked and accepts the master now
// served for pubkey.
func (d *Devices) AcceptMaster(ctx context.Context, pubkey string) error {
	if err := d.store().Delete("master/" + pubkey); err != nil {
		return err
	}
	d.mu.Lock()
	delete(d.masterOfKey, pubkey)
	d.mu.Unlock()
	_, err := d.List(ctx, pubkey, ListOptions{Fresh: true})
	return err
}

// AcceptDeviceKey records that the user checked and accepts the new key of a
// known device of master.
func (d *Devices) AcceptDeviceKey(master, deviceID string) error {
	d.pinMu.Lock()
	p, err := d.pins(master)
	if err == nil {
		if p == nil {
			p = pins{}
		}
		if pin, ok := p[deviceID]; ok && pin.Blocked != "" {
			pin.DH, pin.Blocked, pin.Signer = pin.Blocked, "", ""
			p[deviceID] = pin
		}
		err = putJSON(d.store(), "devs/"+master, p)
	}
	d.pinMu.Unlock()
	d.Invalidate(master)
	return err
}

// RememberPeer records where a member of another hub is reached and, when the
// program knows it, the master it belongs to ("" leaves either unset).
func (d *Devices) RememberPeer(pubkey, hubURL, masterPubkey string) error {
	if hubURL != "" {
		if err := d.store().Put("hub/"+pubkey, []byte(trimURL(hubURL))); err != nil {
			return err
		}
	}
	if masterPubkey != "" {
		d.pinMu.Lock()
		defer d.pinMu.Unlock()
		b, err := d.store().Get("master/" + pubkey)
		if err != nil || b != nil {
			return err
		}
		return d.store().Put("master/"+pubkey, []byte(masterPubkey))
	}
	return nil
}

// PinnedDevice is the pinned key of a known device, for reading what it sent
// after it left the list; nil when the device was never seen.
func (d *Devices) PinnedDevice(master, deviceID string) (*PinnedDevice, error) {
	p, err := d.pins(master)
	if err != nil {
		return nil, err
	}
	pin, ok := p[deviceID]
	if !ok {
		return nil, nil
	}
	return &pin, nil
}

// CheckPresented checks a record a peer presented inline (a voice roster):
// verified, and checked against the pins. It returns true to use it, false
// when the device's key changed since it was pinned.
func (d *Devices) CheckPresented(pubkey string, record DeviceKeyRecord) (bool, error) {
	if !record.verifiedAt(unixNow()) {
		return false, ErrDeviceRecordInvalid
	}
	if err := d.checkMasterPin(pubkey, record.MasterPubkey); err != nil {
		return false, err
	}
	d.pinMu.Lock()
	defer d.pinMu.Unlock()
	p, err := d.pins(record.MasterPubkey)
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
	return true, putJSON(d.store(), "devs/"+record.MasterPubkey, p)
}
