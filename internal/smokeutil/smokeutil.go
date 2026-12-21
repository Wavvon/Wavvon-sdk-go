// Package smokeutil is what the DM and voice smoke commands share: the hub
// owner and fresh program identities admitted by invites the owner mints.
package smokeutil

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"strings"

	wavvon "github.com/Wavvon/Wavvon-sdk-go"
	"github.com/Wavvon/Wavvon-sdk-go/rest"
)

// Hub is the hub the smoke runs against (WAVVON_SMOKE_HUB).
func Hub() (string, error) {
	hub := os.Getenv("WAVVON_SMOKE_HUB")
	if hub == "" {
		return "", errors.New("set WAVVON_SMOKE_HUB")
	}
	return hub, nil
}

// Owner connects as the hub owner, a bare key whose seed is
// WAVVON_SMOKE_SEED (64 hex, default 5a repeated). Start the hub with
// WAVVON_OWNER_PUBKEY set to its public key so it can mint the invites the
// others join with. A bare key has no devices: the owner only administers.
func Owner(ctx context.Context, hub string) (*wavvon.Client, error) {
	seed := os.Getenv("WAVVON_SMOKE_SEED")
	if seed == "" {
		seed = strings.Repeat("5a", 32)
	}
	id, err := wavvon.IdentityFromHexSeed(seed)
	if err != nil {
		return nil, err
	}
	c, err := wavvon.NewClient(wavvon.ClientOptions{HubURL: hub, Identity: id})
	if err != nil {
		return nil, err
	}
	_, err = c.Login(ctx)
	return c, err
}

// Join admits a fresh program identity with an invite bound to its identity
// id. With homeHub it then names this hub as its home hub, as a program does
// before its first DM or voice join; nothing names one otherwise.
func Join(ctx context.Context, hub string, owner *wavvon.Client, label string, homeHub bool) (*wavvon.Client, error) {
	return JoinWithRole(ctx, hub, owner, label, homeHub, "")
}

// JoinWithRole is Join with the invite granting role (when not empty).
func JoinWithRole(ctx context.Context, hub string, owner *wavvon.Client, label string, homeHub bool, role string) (*wavvon.Client, error) {
	id, err := wavvon.CreateProgramIdentity(wavvon.ProgramIdentityOptions{DeviceLabel: label})
	if err != nil {
		return nil, err
	}
	pub := id.IdentityID()
	body := rest.CreateInviteJSONRequestBody{BoundPubkey: &pub}
	if role != "" {
		body.GrantRoleId = &role
	}
	inv, err := wavvon.Check(owner.Rest.CreateInviteWithResponse(ctx, body))
	if err != nil || inv.JSON201 == nil || inv.JSON201.Code == "" {
		return nil, fmt.Errorf("create invite: %v", err)
	}
	c, err := wavvon.NewClient(wavvon.ClientOptions{HubURL: hub, Identity: id, InviteCode: inv.JSON201.Code})
	if err != nil {
		return nil, err
	}
	if s, err := c.Login(ctx); err != nil {
		return nil, err
	} else if s.CanonicalPubkey != id.IdentityID() {
		return nil, fmt.Errorf("the hub seated %s, not the identity id %s", s.CanonicalPubkey, id.IdentityID())
	}
	if homeHub {
		if _, _, err := c.Devices().PublishHomeHubs(ctx, []string{hub}); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// Role creates a role holding permissions as the owner and returns its id.
func Role(ctx context.Context, owner *wavvon.Client, permissions ...string) (string, error) {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	res, err := wavvon.Check(owner.Rest.CreateRoleWithResponse(ctx, rest.CreateRoleJSONRequestBody{
		Name: fmt.Sprintf("smoke-%x", b), Priority: 10, Permissions: permissions,
	}))
	if err != nil || res.JSON201 == nil || res.JSON201.Id == "" {
		return "", fmt.Errorf("create role: %v", err)
	}
	return res.JSON201.Id, nil
}

// VoiceChannel creates a fresh voice channel as the owner and returns its id.
func VoiceChannel(ctx context.Context, owner *wavvon.Client) (string, error) {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	typ := "voice"
	res, err := wavvon.Check(owner.Rest.CreateChannelWithResponse(ctx, rest.CreateChannelJSONRequestBody{
		Name: fmt.Sprintf("voice-smoke-%x", b), ChannelType: &typ,
	}))
	if err != nil || res.JSON201 == nil || res.JSON201.Id == "" {
		return "", fmt.Errorf("create voice channel: %v", err)
	}
	return res.JSON201.Id, nil
}
