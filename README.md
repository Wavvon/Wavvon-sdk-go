# Wavvon SDK for Go

[![Go Reference](https://pkg.go.dev/badge/github.com/Wavvon/Wavvon-sdk-go.svg)](https://pkg.go.dev/github.com/Wavvon/Wavvon-sdk-go)
[![Release](https://img.shields.io/github/v/release/Wavvon/Wavvon-sdk-go?sort=semver)](https://github.com/Wavvon/Wavvon-sdk-go/releases/latest)
[![CI](https://github.com/Wavvon/Wavvon-sdk-go/actions/workflows/ci.yml/badge.svg)](https://github.com/Wavvon/Wavvon-sdk-go/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.25%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status: community](https://img.shields.io/badge/status-community%20%2F%20experimental-orange)](#)

> **Community / experimental.** This SDK is maintained in-house only on a
> best-effort basis until an outside maintainer volunteers to own it. It still
> runs the shared conformance suite in CI, so every signed byte it produces is
> checked against the hub's own vectors, but expect its API to change and its
> releases to lag the [TypeScript](https://github.com/Wavvon/Wavvon-sdk-js) and
> [Rust](https://github.com/Wavvon/Wavvon-sdk-rust) SDKs. Want to maintain it?
> Open an issue.

Write programs that talk to a [Wavvon](https://github.com/Wavvon) hub: bots,
apps with slash commands and buttons, event consumers, mini-app hosts, and
receivers for outgoing webhooks.

A program on Wavvon is a client like any other: an Ed25519 keypair, the same
challenge-response login, the same permissions. There is no bot account. What
makes a program an *app* is a role carrying `apps.register`. The design this
module implements is
[sdk.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk.md) (tier 1).

- Go 1.25 or later. `context.Context` on every call, errors as values.
- Depends on `github.com/coder/websocket`, `github.com/oapi-codegen/runtime`
  and, for voice, `github.com/pion/webrtc/v4`. Ed25519, X25519, AES-GCM, HMAC
  and SHA-256 come from the standard library.
- Apache-2.0, so a closed-source program can use it.

## Install

```sh
go get github.com/Wavvon/Wavvon-sdk-go
```

## Quick start

```go
client, err := wavvon.NewClient(wavvon.ClientOptions{
	HubURL:     "https://hub.example",
	Seed:       seed,                        // a bare 32-byte Ed25519 key, never sent anywhere; DMs and voice need a program identity
	InviteCode: os.Getenv("WAVVON_INVITE"), // only needed the first time, on an invite-only hub
})
info, err := client.Info(ctx, false)

go http.ListenAndServe(":8080", &wavvon.DispatchHandler{
	HubPublicKey: *info.PublicKey,
	OnSlashCommand: func(ctx context.Context, inv *wavvon.SlashInvocation) (*wavvon.AppResponse, error) {
		return &wavvon.AppResponse{Reply: &wavvon.Reply{Body: "you said: " + inv.ArgsRaw}}, nil
	},
})

hook := "https://bot.example/hook"
err = client.SetAppProfile(ctx, wavvon.AppProfile{
	Name:       "Echo",
	WebhookUrl: &hook,
	// What the program needs to run, so an admin sees what is missing. Grants nothing.
	Needs: &[]wavvon.AppNeed{{Permission: "messages.send"}},
})
err = client.SetAppCommands(ctx, []wavvon.AppCommand{{Name: "echo", Description: "Repeat after me"}})

events := client.Connect(wavvon.EventStreamOptions{}) // after SetAppProfile
defer events.Close()
for {
	ev, err := events.Next(ctx)
	if err != nil {
		break
	}
	switch e := ev.(type) {
	case *wavvon.MessageEvent:
		fmt.Println(*e.Message.Sender, *e.Message.Content)
	case *wavvon.UnknownEvent:
		fmt.Println("new frame type:", e.RawType)
	}
}
```

A fuller one is [examples/echobot](examples/echobot/main.go).

## What is in it

| Piece | Entry point |
|---|---|
| Login (challenge, sign, verify) that renews itself | `NewClient`, `Client.Login`, `Authenticate`, `IdentityFromSeed` |
| A program identity: a stable id under a control chain, one device, its key file | `CreateProgramIdentity`, `LoadIdentity`, `Identity.KeyFile`, `Identity.AdoptChain` |
| The home hub, named by the program and never chosen for it | `Devices.PublishHomeHubs`, `Devices.HomeHubs` |
| Control chains: verify, compare, pin, refuse a rollback | `VerifyControlChain`, `CompareChains`, `ControlPin`, `Devices.CheckChain` |
| Every REST route, typed from `openapi.yaml` | `client.Rest.<OperationId>WithResponse`, `Check` |
| Retry with backoff on 429, 5xx, timeouts | built into `client.Rest`; `DoWithRetry` |
| Capability checks | `Client.HasCapability`, `Client.RequireCapability` |
| Keyset paging to the end of a list | `Paginate` (an `iter.Seq2`) |
| WebSocket events with resume after reconnect | `Client.Connect` -> `*EventStream`, `Next` |
| HTTP polling instead of a socket | `Client.PollEvents` (cursor = last `Seq`) |
| App registration | `SetAppProfile`, `SetAppCommands`, `SetAppSubscriptions`, `AppRegistration` |
| Declared permission needs, read back with `Held` per entry | `AppProfile.Needs` (nil keeps, `&[]AppNeed{}` clears), `Client.AppRegistration` |
| Slash command and button webhooks | `DispatchHandler` (an `http.Handler`), `VerifyDispatch` |
| Outgoing webhook receiver | `VerifyOutgoingWebhook` |
| Mini-app host | `EventStream.AnnounceApp`, `DismissApp`, `SendMiniAppMessage` |
| E2E encrypted DMs (1:1 only, every device reads and writes) | `Client.DMs()` -> `*Dms` |
| This install's device key, its idle setting, everyone's verified device lists | `Client.Devices()` -> `*Devices`: `Start`, `HandleEvent`, `List`, `SetIdleDays`, `Unlink`, `Retire`, `OnEvent` |
| Identity heads and device keys, pinned on first use | `Devices.AcceptIdentityHead`, `AcceptDeviceKey`; state in `ClientOptions.Store` |
| A voice room (E2E Opus, proximity) | `voice.Join` -> `*voice.Voice`: `Events`, `SendOpus`, `SendPCM` |

Errors are typed: `*HubError` (a definitive 4xx), `*HubUnavailableError` (the
retry budget ran out; not an answer), `*UnsupportedByHubError` (also matches
`errors.Is(err, wavvon.ErrUnsupportedByHub)`), `*AuthSchemeError`,
`*WebhookVerificationError`, and for DMs `*RecipientHasNoDevicesError`,
`*IdentityConflictError`, `*ControlRollbackError`, `*DeviceDetachedError` and
the per-message `*DMError`; for identity control `*ControlChainError`,
`*NotMasterError`, `ErrNoIdentityControl` and `ErrNoHomeHub`.
Use `errors.As`.

## Program identity

DMs and voice keys need an identity behind the key that signs in
([identity-control.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/identity-control.md)).
A program's is a stable **identity id** (the public half of a genesis key
that signs record 0 of its control chain and is then destroyed), a
**controller key** that signs everything the identity says, and this device's
**subkey**, certified by the controller. A program is a one-device identity:
it is its own master, it links no other device and it has no recovery. The
key file holds the controller key: losing it loses the identity for good, so
keep it private and back it up.

```go
id, _ := wavvon.CreateProgramIdentity(wavvon.ProgramIdentityOptions{DeviceLabel: "echo bot"})
raw, _ := id.KeyFile()                // persist this; wavvon.LoadIdentity(raw) reads it back
client, _ := wavvon.NewClient(wavvon.ClientOptions{HubURL: hub, Identity: id, InviteCode: code})
client.Devices().PublishHomeHubs(ctx, []string{hub}) // the program's choice, made once
```

Every login presents the cert and the control chain; the hub seats the
identity id, which is what peers see and pin. An invite bound to the program
names its identity id. **Nothing names a home hub by itself**: until the
program calls `PublishHomeHubs` (with the hub its operator configured), DMs
fail with `ErrNoHomeHub`. Voice needs no home hub: the device record travels
in the join. Each hub in the list must have met the identity (the program
signed in there once). A bare key from `IdentityFromSeed` still signs in, as
itself, for everything but DMs and voice.

## E2E DMs

Every linked device reads and writes every conversation
([multi-device-dms.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/multi-device-dms.md),
[sdk-dm.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk-dm.md)).
Each install has its own random X25519 device key, published on every home
hub in a record signed by its subkey. As the master, the program can set the
idle limit of a linked device (`SetIdleDays`; choices in `IdleDayChoices`,
0 = never) and unlink one (`Unlink`), for example one its home hubs
detached (`DeviceList.Detached`); the SDK signs nothing on its own. A
message is sealed once (envelope v3) and its key wrapped for every device of
the peer and every other device of the program. The SDK never sends in the
clear because encryption was impossible: that is the separate, explicit
`SendPlaintext`, signed by the device subkey with its cert beside it.

```go
devices := client.Devices()
devices.Start(ctx)                  // publish, report use now and every 24 hours
dms := client.DMs()
conv, _ := dms.CreateConversation(ctx, peerIdentityID)
dms.SendText(ctx, conv.ID, "hello") // to every device of both sides
// SendWithID takes a UUID you keep: sending again after a lost answer stores nothing twice.
msgs, _ := dms.Poll(ctx, conv.ID)   // after a *DMEvent; msg.Err is per message
devices.HandleEvent(ctx, ev)        // every socket event: dm_devices_changed, identity_control_changed
```

Device lists are verified here against the identity's control chain, so a hub
can hide a device but never add one. Each peer's chain is pinned (id,
sequence, head) and never goes back: a hub that serves an older one is
`ControlBehind` and the pin holds; a transfer or recovery past the pin is an
`IdentityChanged` notice; two transfers off the same head are an
`*IdentityConflictError` for the whole conversation until
`AcceptIdentityHead`. A new device of a known identity is a `DeviceAdded`
notice (`Devices.OnEvent`), and a known device whose key changed is left out
alone until `AcceptDeviceKey`. A hub that answers `devices_changed` gets the
message sealed again. A device its home hubs detached returns
`*DeviceDetachedError` and keeps its key until the program calls
`Retire`; after that, on the master, the next `Start` publishes a new
device.

The device key, pins, ratchet sessions and the plaintext of what was already
read live in a `StateStore` (default: in memory). A ratchet spends a message
key on its first read, so the SDK keeps read and sent plaintext in the store
(`dmkept.go`). Losing the store makes a new device and leaves older messages
unreadable, so a program that must survive restarts passes its own in
`ClientOptions.Store`. [examples/dmecho](examples/dmecho/main.go) is a
complete echo program.

## Voice

`voice.Join` puts a program in a voice channel the way both clients do
([sdk-voice.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk-voice.md)):
it publishes the device key, joins over a socket of its own with its device
record and its identity's control chain, opens a WebRTC data channel to the hub (which must advertise
`voice.webrtc` and `voice.devicekeys`) and wraps a sender key to the device
each participant joined with, after checking that record against the chain
presented beside it (and the chain against the pin), rotating it when someone
leaves.

```go
room, _ := voice.Join(ctx, client, channelID)
room.SendOpus(ctx, packet)               // one 20 ms Opus packet, paced to real time
room.SetPosition(zoneID, []float64{40, 60})
for ev := range room.Events() {          // read them, or they pile up
	switch e := ev.(type) {
	case voice.Audio:           // e.Frame.From, .Opus, .PCM (with -tags opus)
	case voice.PositionRefused: // the hub refused a position update: e.Reason
	case voice.KeySkipped:      // a peer whose device key changed, or whose chain does not check, cannot hear you
	}
}
room.Leave(ctx)
```

The package decides nothing for the program: mute, deafen, AFK moves
(`MoveRequested`) and a changed device key are events and calls. Only a real
interop constraint refuses input: an Opus packet that is not exactly 20 ms.
`SendOpus` and `Audio.Opus` are pure Go. PCM (`SendPCM`, `Audio.PCM`) needs cgo
and libopus: build with `-tags opus`.
[examples/voiceogg](examples/voiceogg/main.go) plays an Ogg Opus file into a
channel.

## Capabilities each feature needs

Hubs say what they support in `GET /info` `capabilities`. The SDK checks those
strings and never compares version numbers. A feature the hub does not
advertise returns `*UnsupportedByHubError`.

| Feature | Capability |
|---|---|
| `SetAppProfile`, `SetAppCommands`, `SetAppSubscriptions`, `AppRegistration`, embeds, game cards | `apps.register` |
| `Needs` in `SetAppProfile` (left out, not refused, on a hub without it) | `apps.needs` |
| `VerifyDispatch` / `VerifyOutgoingWebhook` (they require `X-Wavvon-Signature-V1`) | `webhooks.signedtimestamp` |
| Paging `GET /users`, `/conversations/{id}/messages`, `/admin/reports` | `list.cursor` |
| Paging bans, mutes, invites, pending, conversations, pins, polls | `list.cursor.lists` |
| `ping` / `pong` over the socket | `ws.ping` |
| `Devices.Start`, `EnsurePublished`, `Dms.Send` | `identity.control`, `dms.devices` |
| `Dms.SendPlaintext` | `dms.plaintext.v2`, and `dms.plaintext.signercert` for an identity |
| `voice.Join` | `channels.voice`, `voice.webrtc`, `voice.devicekeys`, `identity.control` |

Login, REST, the socket and polling need no capability.

## Behaviour you can rely on

- **A transient failure is never an answer.** 429, 5xx, timeouts and dropped
  connections are retried with capped exponential backoff and jitter. If the
  budget runs out you get `*HubUnavailableError`, not an empty list or a 404.
  Set `RetryOptions.MaxAttempts` negative to wait until the context ends.
- **Sessions renew themselves.** A 401 triggers one fresh login and a retry.
  `Client.OnStateChange` and `EventStream.OnStateChange` show when it happens.
- **Unknown is delivered.** A socket frame or dispatch type this version does
  not model reaches you as `*UnknownEvent` / `*UnknownDispatch` with the raw
  bytes.
- **Missed events are replayed.** The event stream remembers the last
  `hub_event` seq and asks the hub to resume from it after every reconnect.
  If the gap is older than the hub keeps (72 hours) you get
  `*ReplayUnavailable`. Register the app profile before `Connect`: the hub
  only pushes and replays events on a socket opened by a registered app.
- **Polling reads the same events.** `PollEvents` returns the envelopes the
  socket replays; pass the last `Seq` as the cursor. A cursor older than 72
  hours is `*ReplayUnavailableError`.
- **The keys stay with you.** No call sends a seed, the key file or any
  private key anywhere.

## Conformance

Every signed byte sequence is checked against the shared wire vectors in
Wavvon-server (`crates/identity/wire-vectors.json`): the auth challenge, the
Ed25519 dispatch signature, the outgoing-webhook HKDF + HMAC, the device and
DM records, the control chain (genesis, transfer, recovery with its
evidence), the recovery records and the WebAuthn assertions. CI reads them
from Wavvon-server at commit `48515bd9caf5e8c8004719c4bba6d8015bedab33`.

The REST client was generated from Wavvon-docs at the commit in
[rest/SPEC_COMMIT](rest/SPEC_COMMIT).

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
