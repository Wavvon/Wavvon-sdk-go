// Command dmecho is an echo program over end-to-end encrypted DMs: whoever
// writes to it gets their own text back, encrypted. It shows the three things
// a DM program does: publish its device key (and keep the device lists
// fresh), learn of new messages from dm events, read them with Poll. Its
// identity is a program identity kept in a key file; it names the hub it
// connects to as its home hub the first time.
//
//	WAVVON_HUB=http://localhost:3000 WAVVON_KEY_FILE=dmecho.keys.json [WAVVON_INVITE=code] go run ./examples/dmecho
package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"

	wavvon "github.com/Wavvon/Wavvon-sdk-go"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	id, err := identity(os.Getenv("WAVVON_KEY_FILE"))
	if err != nil {
		log.Fatal(err)
	}
	client, err := wavvon.NewClient(wavvon.ClientOptions{
		HubURL: os.Getenv("WAVVON_HUB"), Identity: id, InviteCode: os.Getenv("WAVVON_INVITE"),
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := ensureHomeHub(ctx, client); err != nil {
		log.Fatal(err)
	}
	// Without a published device key nobody can encrypt to this program.
	// Start also reports the device in use now and every 24 hours.
	devices := client.Devices()
	if _, err := devices.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer devices.Stop()
	dms := client.DMs()
	log.Println("echoing DMs as", id.IdentityID())

	// Start from now: whatever is already there is not echoed.
	convs, err := dms.Conversations(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, c := range convs {
		if err := dms.SkipExisting(ctx, c.ID); err != nil {
			log.Fatal(err)
		}
	}

	events := client.Connect(wavvon.EventStreamOptions{})
	defer events.Close()
	for {
		ev, err := events.Next(ctx)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				log.Println(err)
			}
			return
		}
		// dm_devices_changed and identity_control_changed refresh that
		// identity's device list and check its control chain.
		devices.HandleEvent(ctx, ev)
		dm, ok := ev.(*wavvon.DMEvent)
		if !ok {
			continue
		}
		msgs, err := dms.Poll(ctx, dm.ConversationID)
		if err != nil {
			log.Println("reading", dm.ConversationID, err)
			continue
		}
		for _, m := range msgs {
			if m.Sender == id.IdentityID() {
				continue
			}
			if m.Err != nil {
				log.Printf("cannot read %s: %v", m.ID, m.Err)
				continue
			}
			if _, err := dms.SendText(ctx, dm.ConversationID, "echo: "+m.Content.Content); err != nil {
				log.Println("echoing:", err)
			}
		}
	}
}

// identity loads the program identity from its key file, or creates one and
// writes the file. The file holds the keys: keep it private, back it up.
func identity(path string) (*wavvon.Identity, error) {
	if raw, err := os.ReadFile(path); err == nil {
		return wavvon.LoadIdentity(raw)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	id, err := wavvon.CreateProgramIdentity(wavvon.ProgramIdentityOptions{DeviceLabel: "dmecho"})
	if err != nil {
		return nil, err
	}
	raw, err := id.KeyFile()
	if err != nil {
		return nil, err
	}
	return id, os.WriteFile(path, raw, 0o600)
}

// ensureHomeHub names the hub this program connects to as its home hub, the
// first time. This is the program's own choice: the SDK never names one.
func ensureHomeHub(ctx context.Context, client *wavvon.Client) error {
	if _, err := client.Devices().HomeHubs(ctx); !errors.Is(err, wavvon.ErrNoHomeHub) {
		return err
	}
	_, _, err := client.Devices().PublishHomeHubs(ctx, []string{client.HubURL})
	return err
}
