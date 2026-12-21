# CLAUDE.md

Guidance for working in this repo: `github.com/Wavvon/Wavvon-sdk-go`, the Go
SDK for programs (bots and apps) that talk to a Wavvon hub. It ships as
**community / experimental** (best-effort in-house maintenance). The design is
[sdk.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk.md); this is
its tier 1. Hub code lives in
[Wavvon-server](https://github.com/Wavvon/Wavvon-server), the REST spec and
protocol docs in [Wavvon-docs](https://github.com/Wavvon/Wavvon-docs). The
[TypeScript SDK](https://github.com/Wavvon/Wavvon-sdk-js) is the reference
this one mirrors.

## Commands

```sh
scripts/check                 # gofmt -l, go vet, staticcheck, go test. Must pass before a commit.
go test ./...
scripts/generate.sh [docs-path] [git-ref]   # regenerate rest/ (default ../../docs at HEAD)
go run ./cmd/smoke            # real hub binary, see below
```

`go.mod` targets Go 1.25. HKDF is written out in
`dmcrypto.go` rather than imported. `-tags opus` (cgo, libopus,
`gopkg.in/hraban/opus.v2`) is the only cgo path; CI has a job for it and the
default build stays pure Go.

Code comments in English, only where the why is not obvious. Doc comments on
every exported identifier. No comments in GitHub Actions workflow files:
explain choices in the commit message.

## Layers

1. **Generated REST** - `rest/rest.gen.go`, from Wavvon-docs `openapi.yaml` by
   `scripts/generate.sh` (oapi-codegen, pinned in the script; config
   `rest/oapi-codegen.yaml`). Committed. The spec is read from a git commit,
   never the working tree, unpatched: a spec oapi-codegen rejects is a
   Wavvon-docs bug, fixed there. Never edit the generated file by hand.
2. **Hand-written core** - package `wavvon` at the root: `auth.go` challenge
   rules and login; `retry.go` backoff (`DoWithRetry`); `client.go` `Client`
   (the generated client's transport adds the bearer, retries and
   re-authenticates on 401), capabilities, app registration, polling, `Check`;
   `pager.go`; `events.go` the WebSocket stream and frame types; `webhooks.go`
   dispatch and outgoing-webhook verification, reply types, `DispatchHandler`.
   Identity control (identity-control.md): `identity.go` (`Identity`: a bare
   key, or a program identity made by `CreateProgramIdentity` / read by
   `LoadIdentity` from the key file the TypeScript SDK also reads, holding the
   controller key and this device's subkey; `AdoptChain`), `control.go` (the
   control chain: verify, era rule, fork rule, `CompareChains`, pins),
   `recovery.go` and `webauthn.go` (verifying the evidence of a recovery
   record a peer's chain carries, ES256/RS256/EdDSA with the standard
   library; a program never runs a recovery, so there are no recovery calls).
   E2E DMs (multi-device-dms.md): `devices.go` (`Client.Devices()`: this
   install's random device key, the explicit home hub list
   (`PublishHomeHubs`), publication, use reports, the master's idle limits
   and unlinks, device lists verified against the control chain, chain and
   device pins and their notices), `dm.go` (`Client.DMs()`, envelope v3
   sealed once and wrapped per device, the 409 `devices_changed` retry),
   `ratchet.go` (one double ratchet per pair of devices), `dmkept.go` (the
   only place read and sent plaintext is stored), `dmcrypto.go` (pure
   derivations and AEADs, the voice key wrap and packet seal), `wire.go` and
   `devicewire.go` (signing bytes and the signed records), `hubcall.go`
   (authenticated calls to this hub, unauthenticated ones to any home hub),
   `store.go` (`StateStore`, in-memory default). A program identity is
   one device and its own master; a bare key (`IdentityFromSeed`) signs in as
   itself and has no devices. Every login with a cert also sends
   `control_chain`; the hub then seats the identity id. The crypto is a port
   of Wavvon-server
   `crates/identity/src/{control,recovery,webauthn,device,dm,voice}.rs`; the
   TypeScript SDK is the API reference. There is no pairing, so no history
   transfer. Voice: package `voice/` (`voice.go` the room, `transport.go` the
   WebRTC data channel over pion (voice-transport-v3.md), `opus.go` the 20 ms
   check, `pcm_*.go` the optional codec). Voice keys are wrapped to the
   device each participant joined with (`device_record` and `device_chain` on
   `voice_join` and in the roster; the record's identity must be the
   participant's key and its cert live under that chain); a bundle or key
   request that arrives before that record is held until the participant's
   join is seen. Events that
   arrive while `voice_rtc_answer` is awaited are replayed after the join: a
   dropped `voice_key_received` there leaves a listener deaf to that speaker.
3. **Conformance** - `conformance_test.go` reads Wavvon-server
   `crates/identity/wire-vectors.json` (default `../../server/...`, or
   `WAVVON_WIRE_VECTORS`). Strings starting with `@` refer to `fixtures`. It
   is never copied into this repo. Missing file: loud skip locally (shown by
   `scripts/check`), failure when `CI` is set.

## Rules the SDK must keep (sdk.md §5, §6)

- **Capabilities, never versions.** Gate features on `GET /info`
  `capabilities` and return `*UnsupportedByHubError`. Never compare `version`.
- **429 is "not now", never "no".** Retry 429/5xx/timeouts/network errors with
  capped exponential backoff and jitter. On exhaustion return
  `*HubUnavailableError`; never turn a transient failure into an empty list,
  "not found", or any other definitive answer. A pager page that fails is
  yielded as an error, never the end of the list.
- **Unknown is loud.** Unknown socket frames and dispatch types are delivered
  as `*UnknownEvent` / `*UnknownDispatch` with the raw bytes, never dropped.
  A known type whose fields do not decode is delivered as unknown too.
- **Re-auth on its own**, with the state observable (`OnStateChange`).
- **Auth challenge**: the challenge is hex, exactly 32 bytes.
  `scheme: "tagged-v2"` -> sign
  `"wavvon/auth-challenge/v2\0" || u32le(len) || server_pubkey || challenge`,
  where `server_pubkey` is the hub's own `GET /info` `public_key`, never a key
  from the challenge response (Wavvon-server#294). `"tagged-v1"` (older hubs)
  -> sign `"wavvon/auth-challenge/v1\0" || challenge`. No scheme or any other
  scheme (including "") -> `*AuthSchemeError`, not retried. Never sign the
  raw challenge (Wavvon-server#199).
- **Never send the seed** or any private key anywhere. Never invent a wire
  format: signed bytes come from wire-format.md and the vectors; a new one is
  a server-side change first. Never model a bot as an account or send
  `is_bot`. Tier 1 is community-axis plus E2E DMs and voice (sdk-dm.md,
  sdk-voice.md); no pairing, no recovery calls. **Nothing designates a home
  hub automatically**: the program calls `Devices.PublishHomeHubs` with the
  hub its operator configured, and until then DMs fail with
  `ErrNoHomeHub` (identity-control-rollout.md section 2). Voice never needs a home
  hub: the device record travels inline in `voice_join` (`Devices.VoiceRecord`). Every peer chain
  is pinned and never allowed to go back. The SDK offers mechanisms, never
  program policy: only a real interop constraint (a non-20 ms Opus packet)
  refuses input.

Code is authoritative over docs. When they disagree, follow the hub code and
report the doc bug to Wavvon-docs.

## Facts verified against the hub that the docs get wrong or omit

- The hub drops a pending challenge as soon as verify reads it, so a transient
  verify failure restarts from a fresh challenge.
- `resume` and `hub_event` push only work on a socket whose identity had an
  app profile **when it connected**. Register first, then `Connect`.
- Replay can re-deliver: live events that arrive during a replay are flushed
  after it. The stream drops any `hub_event` with seq <= the last seen.
- The app side of a mini-app sends `app_announce` / `app_dismiss` and talks to
  players with `mini_app_message` + `to_pubkey`; players arrive with
  `from_pubkey`. `app_join` is answered by the hub, not the app.
- Paging: a bare array plus `limit` (default 100, max 500) and `cursor` = key
  of the previous page's last row; the key differs per endpoint (`code`,
  `public_key`, `id`), hence `Paginate`'s key func. A hub without the
  capability ignores the cursor: `Paginate` returns `ErrCursorIgnored`.
- Outgoing-webhook secret as shown is base64url without padding; HKDF input
  is the **decoded** bytes; the HMAC key is the 32 HKDF bytes, not hex.
- `GET /me/events` reads the audit log (Wavvon-server#183): `hub_event`
  envelopes after a `seq` cursor, 410 outside the 72-hour window, no ack.
- A fresh hub has no channel; the smoke creates one.
- `POST /identity/{id}/control` and `/designation` are unauthenticated but
  answer 403 for an identity the hub has never met (no `users` row): sign in
  first. `/designation` also needs the chain stored (409 otherwise).
- The 409 `devices_changed` body still names its map `masters` and
  `dm_devices_changed` its field `master`; both are keyed by identity id.
- A plaintext DM must be v2 (`message_id` + `created_at`); from a device
  subkey it carries `plaintext_signer_cert`.

## Smoke test

`cmd/smoke` runs against a real hub. With `WAVVON_SMOKE_HUB` and
`WAVVON_SMOKE_INVITE` (an invite whose role grants `apps.register`) it uses
that hub. Without them it copies a hub binary (`WAVVON_HUB_BIN`, default a
sibling Wavvon-server checkout's `target/debug/wavvon-hub`) to a temp dir,
boots it on a fresh database `wavvon_sdk_go_smoke` in a PostgreSQL docker
container (`WAVVON_PG_CONTAINER`, default `wavvon-pg`), sets up a role, invite
and channel as owner, runs the smoke, kills only the process it started and
drops the database. In-process tests have missed every cross-process bug this
project has had: run it when touching auth, the socket or webhooks.

`cmd/smoke-dm` (and `cmd/smoke-voice`) run against ONE already running hub:
`WAVVON_SMOKE_HUB`, and an owner seed in `WAVVON_SMOKE_SEED` (default `5a`
repeated) whose public key the hub was started with as `WAVVON_OWNER_PUBKEY`,
so it can mint invites bound to the fresh program identities they use (a
bare owner key administers only). Each program identity names the hub as its
home hub explicitly, except one in smoke-dm, which must publish nothing, and B
in smoke-voice, which joins voice with no home hub.

## Git

Work on `develop`; `main` is for releases. Commit in logical steps.

## Releasing

Bump `Version` in `version.go` on `develop`, open a PR from `develop` to
`main`; a maintainer merges it with a merge commit. `.github/workflows/release.yml`
then runs on `main`: if tag `v<Version>` does not exist it runs the check, tags
the commit, creates the GitHub release and asks proxy.golang.org for the new
version so pkg.go.dev lists it. There is no registry account: for Go the tag
is the release.
