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
	Seed:       seed,                        // 32-byte Ed25519 seed. Never sent anywhere.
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
| E2E encrypted DMs (1:1 double ratchet, group sender keys) | `Client.PublishDHKey`, `Client.DMs()` -> `*Dms` |
| A voice room (E2E Opus, proximity) | `voice.Join` -> `*voice.Voice`: `Events`, `SendOpus`, `SendPCM` |
| Peer DH keys, pinned on first use | `Client.PeerDHKey`, `AcceptDHKey`; state in `ClientOptions.Store` |

Errors are typed: `*HubError` (a definitive 4xx), `*HubUnavailableError` (the
retry budget ran out; not an answer), `*UnsupportedByHubError` (also matches
`errors.Is(err, wavvon.ErrUnsupportedByHub)`), `*AuthSchemeError`,
`*WebhookVerificationError`, and for DMs `*RecipientHasNoKeyError`,
`*DHKeyChangedError`, `*DHKeyUnsignedError` and the per-message `*DMError`.
Use `errors.As`.

## E2E DMs

A program with a published DH key gets encrypted DMs, the way both clients do
([sdk-dm.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk-dm.md)).
The SDK never sends in the clear because encryption was impossible: that is
the separate, explicit `SendPlaintext`.

```go
client.PublishDHKey(ctx)            // once per hub; without it nobody can encrypt to you
dms := client.DMs()
conv, _ := dms.CreateConversation(ctx, []string{peer})
dms.SendText(ctx, conv.ID, "hello") // double ratchet in a 1:1, sender keys in a group
msgs, _ := dms.Poll(ctx, conv.ID)   // after a *DMEvent; msg.Err is per message
```

DH pins, ratchet sessions and group chains live in a `StateStore` (default: in
memory). Losing the ratchet leaves the conversations it belongs to unreadable,
so a program that must survive restarts passes its own in `ClientOptions.Store`.
A changed peer key is `*DHKeyChangedError` until the program calls
`AcceptDHKey`. A ratchet cannot read the program's own messages.
[examples/dmecho](examples/dmecho/main.go) is a complete echo program.

## Voice

`voice.Join` puts a program in a voice channel the way both clients do
([sdk-voice.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk-voice.md)):
it publishes the DH key, joins over a socket of its own, opens a WebRTC data
channel to the hub (which must advertise `voice.webrtc`) and distributes a sender key to everyone in the room, rotating it
when someone leaves.

```go
room, _ := voice.Join(ctx, client, channelID)
room.SendOpus(ctx, packet)               // one 20 ms Opus packet, paced to real time
room.SetPosition(zoneID, []float64{40, 60})
for ev := range room.Events() {          // read them, or they pile up
	switch e := ev.(type) {
	case voice.Audio:           // e.Frame.From, .Opus, .PCM (with -tags opus)
	case voice.PositionRefused: // the hub refused a position update: e.Reason
	case voice.KeySkipped:      // a peer without a usable DH key cannot hear you
	}
}
room.Leave(ctx)
```

The package decides nothing for the program: mute, deafen, AFK moves
(`MoveRequested`) and a changed DH key are events and calls. Only a real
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
- **The seed stays with you.** No call sends a seed or private key anywhere.

## Conformance

Every signed byte sequence is checked against the shared wire vectors in
Wavvon-server (`crates/identity/wire-vectors.json`): the auth challenge, the
Ed25519 dispatch signature, and the outgoing-webhook HKDF + HMAC. CI reads
them from Wavvon-server at commit `78ff4aab3ba905ef4480d02d47f24d63762cc697`.

The REST client was generated from Wavvon-docs at the commit in
[rest/SPEC_COMMIT](rest/SPEC_COMMIT).

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
