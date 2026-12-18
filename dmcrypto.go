package wavvon

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

// The key derivations and AEADs behind E2E DMs and voice, byte for byte as in
// Wavvon-server crates/identity/src/{dm,voice}.rs and pinned by the
// dr_session_v3, dm_envelope_v3, voice_key_wrap_v2 and voice_packet_* vectors. Secrets and public keys are raw 32-byte X25519 values; every
// ciphertext is AES-256-GCM with the tag appended. The functions are pure:
// nonces and ephemeral scalars are arguments.

type key32 = [32]byte

func x25519(secret, pub key32) (key32, error) {
	priv, err := ecdh.X25519().NewPrivateKey(secret[:])
	if err != nil {
		return key32{}, err
	}
	peer, err := ecdh.X25519().NewPublicKey(pub[:])
	if err != nil {
		return key32{}, err
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return key32{}, err
	}
	return key32(shared), nil
}

func x25519Pub(secret key32) key32 {
	priv, err := ecdh.X25519().NewPrivateKey(secret[:])
	if err != nil {
		panic(err) // a 32-byte scalar is always valid
	}
	return key32(priv.PublicKey().Bytes())
}

func randomKey() key32 {
	var k key32
	if _, err := io.ReadFull(rand.Reader, k[:]); err != nil {
		panic(err)
	}
	return k
}

// hkdfBytes is RFC 5869 HKDF-SHA256, written out because crypto/hkdf needs Go
// 1.24 and x/crypto/hkdf a newer one than this module supports. A nil salt is
// HashLen zero bytes, as the RFC says.
func hkdfBytes(ikm, salt []byte, info string, n int) []byte {
	if salt == nil {
		salt = make([]byte, sha256.Size)
	}
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	prk := extract.Sum(nil)
	var out, prev []byte
	for i := byte(1); len(out) < n; i++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write([]byte(info))
		mac.Write([]byte{i})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func hkdf32(ikm, salt []byte, info string) key32 { return key32(hkdfBytes(ikm, salt, info, 32)) }

func hkdf64(ikm, salt []byte, info string) (key32, key32) {
	out := hkdfBytes(ikm, salt, info, 64)
	return key32(out[:32]), key32(out[32:])
}

func gcm(key key32) cipher.AEAD {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func aeadSeal(key key32, nonce [12]byte, plaintext, aad []byte) []byte {
	return gcm(key).Seal(nil, nonce[:], plaintext, aad)
}

var errDecrypt = errors.New("decryption failed")

func aeadOpen(key key32, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(nonce) != 12 {
		return nil, errors.New("nonce must be 12 bytes")
	}
	out, err := gcm(key).Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errDecrypt
	}
	return out, nil
}

// ---- pairwise double ratchet between two device keys ----

func drRootKey(myStatic, theirStatic key32, convID string) (key32, error) {
	shared, err := x25519(myStatic, theirStatic)
	if err != nil {
		return key32{}, err
	}
	return hkdf32(shared[:], []byte(convID), "wavvon/dr-init/v3"), nil
}

func drKDFRK(rk, dhOut key32) (newRK, ck key32) {
	return hkdf64(dhOut[:], rk[:], "wavvon/dr-rk/v2")
}

func drKDFCK(ck key32) (msgKey, nextCK key32) {
	return hkdf64(ck[:], nil, "wavvon/dr-ck-step/v2")
}

func drNonce(msgKey key32) [12]byte {
	return [12]byte(hkdfBytes(msgKey[:], nil, "wavvon/dr-nonce/v2", 12))
}

func drMessageSeal(msgKey key32, plaintext []byte) []byte {
	return aeadSeal(msgKey, drNonce(msgKey), plaintext, nil)
}

func drMessageOpen(msgKey key32, ciphertext []byte) ([]byte, error) {
	n := drNonce(msgKey)
	return aeadOpen(msgKey, n[:], ciphertext, nil)
}

type drInit struct {
	rk, cks, ckr, ephPub key32
}

func drInitiatorInit(myStatic, theirStatic key32, convID string, eph key32) (drInit, error) {
	rk0, err := drRootKey(myStatic, theirStatic, convID)
	if err != nil {
		return drInit{}, err
	}
	d, err := x25519(eph, theirStatic)
	if err != nil {
		return drInit{}, err
	}
	rk, cks := drKDFRK(rk0, d)
	return drInit{rk: rk, cks: cks, ephPub: x25519Pub(eph)}, nil
}

func drResponderInit(myStatic, theirStatic key32, convID string, incomingDHR, eph key32) (drInit, error) {
	rk0, err := drRootKey(myStatic, theirStatic, convID)
	if err != nil {
		return drInit{}, err
	}
	d1, err := x25519(myStatic, incomingDHR)
	if err != nil {
		return drInit{}, err
	}
	rk1, ckr := drKDFRK(rk0, d1)
	d2, err := x25519(eph, incomingDHR)
	if err != nil {
		return drInit{}, err
	}
	rk, cks := drKDFRK(rk1, d2)
	return drInit{rk: rk, cks: cks, ckr: ckr, ephPub: x25519Pub(eph)}, nil
}

// ---- envelope v3: the body once, the message key K once per device ----

// dmBodyAAD is conv_id || message_id, plain UTF-8 concatenation.
func dmBodyAAD(convID, messageID string) []byte {
	return append([]byte(convID), messageID...)
}

func dmV3BodySeal(k key32, nonce [12]byte, convID, messageID string, plaintext []byte) []byte {
	return aeadSeal(k, nonce, plaintext, dmBodyAAD(convID, messageID))
}

func dmV3BodyOpen(k key32, nonce []byte, convID, messageID string, ciphertext []byte) ([]byte, error) {
	return aeadOpen(k, nonce, ciphertext, dmBodyAAD(convID, messageID))
}

// ---- voice ----

func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func voiceWrapKey(mySecret, peerPub key32, channelID string) (key32, error) {
	shared, err := x25519(mySecret, peerPub)
	if err != nil {
		return key32{}, err
	}
	return hkdf32(shared[:], []byte(channelID), "wavvon/voice-key/v2"), nil
}

const voiceHeaderLen = 16

// voiceKeyWrapWithNonce wraps a voice sender key (key, salt, keyID) from this
// device to a recipient device: X25519 between the two device keys, HKDF with
// the channel id as salt, AES-256-GCM.
func voiceKeyWrapWithNonce(deviceSecret, recipientPub key32, channelID string, senderKey key32, salt [4]byte, keyID uint32, nonce [12]byte) ([]byte, error) {
	k, err := voiceWrapKey(deviceSecret, recipientPub, channelID)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, 0, 40)
	plain = append(plain, senderKey[:]...)
	plain = append(plain, salt[:]...)
	plain = append(plain, be32(keyID)...)
	return aeadSeal(k, nonce, plain, nil), nil
}

func voiceKeyUnwrap(deviceSecret, senderPub key32, channelID string, ciphertext, nonce []byte) (senderKey [32]byte, salt [4]byte, keyID uint32, err error) {
	k, err := voiceWrapKey(deviceSecret, senderPub, channelID)
	if err != nil {
		return
	}
	plain, err := aeadOpen(k, nonce, ciphertext, nil)
	if err != nil {
		return
	}
	if len(plain) != 40 {
		err = errors.New("wrapped voice key must be 40 bytes")
		return
	}
	copy(senderKey[:], plain[:32])
	copy(salt[:], plain[32:36])
	keyID = binary.BigEndian.Uint32(plain[36:])
	return
}

func voiceNonce(salt [4]byte, ctr uint64) [12]byte {
	var n [12]byte
	copy(n[:4], salt[:])
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n
}

// VoicePacketSeal seals an uplink voice datagram: the cleartext header
// key_id(4) || ctr(8) || ts(4), big-endian, which is also the AEAD's
// associated data, then the ciphertext of the Opus packet.
func VoicePacketSeal(senderKey [32]byte, salt [4]byte, keyID uint32, ctr uint64, ts uint32, opus []byte) []byte {
	header := make([]byte, 0, voiceHeaderLen)
	header = binary.BigEndian.AppendUint32(header, keyID)
	header = binary.BigEndian.AppendUint64(header, ctr)
	header = binary.BigEndian.AppendUint32(header, ts)
	return append(header, aeadSeal(senderKey, voiceNonce(salt, ctr), opus, header)...)
}

// VoicePacketOpen opens a sealed voice datagram and returns its header fields
// and the Opus packet.
func VoicePacketOpen(senderKey [32]byte, salt [4]byte, packet []byte) (keyID uint32, ctr uint64, ts uint32, opus []byte, err error) {
	if len(packet) < voiceHeaderLen+16 {
		err = errors.New("voice packet too short")
		return
	}
	header := packet[:voiceHeaderLen]
	keyID = binary.BigEndian.Uint32(header[0:4])
	ctr = binary.BigEndian.Uint64(header[4:12])
	ts = binary.BigEndian.Uint32(header[12:16])
	n := voiceNonce(salt, ctr)
	opus, err = aeadOpen(senderKey, n[:], packet[voiceHeaderLen:], header)
	return
}
