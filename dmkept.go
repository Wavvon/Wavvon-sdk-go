package wavvon

// The plaintext of DMs this device has already read or sent, kept in the
// StateStore. This is the one place that writes or reads it.
//
// It is kept because a double ratchet spends a message key on its first read,
// so a message read once cannot be decrypted again, and a ratchet cannot read
// its own output at all. Whether read plaintext should rest in the store is a
// decision still open with the project owner (the reference SDKs keep it too);
// changing it means changing only this file.

const (
	keptSentPrefix     = "own/"
	keptReceivedPrefix = "rx/"
)

// keepSent stores what this device sent as message id. It reports whether
// the copy was stored.
func keepSent(s StateStore, id string, p DMPlaintext) bool {
	return putJSON(s, keptSentPrefix+id, p) == nil
}

// hasSent reports whether what this device sent as message id is kept; a
// store that cannot say counts as yes.
func hasSent(s StateStore, id string) bool {
	p, err := getJSON[DMPlaintext](s, keptSentPrefix+id)
	return err != nil || p != nil
}

func forgetSent(s StateStore, id string) {
	_ = s.Delete(keptSentPrefix + id)
}

// keepReceived stores a message this device decrypted. A failure is ignored:
// the message was read, and only a later re-read would miss it.
func keepReceived(s StateStore, id string, p DMPlaintext) {
	_ = putJSON(s, keptReceivedPrefix+id, p)
}

// keptPlaintext is the kept copy of message id, sent or received, or nil.
func keptPlaintext(s StateStore, id string) (*DMPlaintext, error) {
	if p, err := getJSON[DMPlaintext](s, keptSentPrefix+id); err != nil || p != nil {
		return p, err
	}
	return getJSON[DMPlaintext](s, keptReceivedPrefix+id)
}
