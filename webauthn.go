package wavvon

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
)

// WebAuthn assertion verification with the standard library
// (identity-recovery-guardians.md section 2): ES256, RS256 and EdDSA over
// the public key a browser reports as a SubjectPublicKeyInfo DER. A passkey
// guardian's proof is re-checked by every peer that walks a recovery. A port
// of Wavvon-server crates/identity/src/webauthn.rs, pinned by the
// webauthn_es256, webauthn_rs256 and webauthn_eddsa vectors.

// COSE algorithms a passkey credential may use.
const (
	CoseES256 = -7
	CoseEdDSA = -8
	CoseRS256 = -257
)

// PasskeyCredential is one passkey registered at one home hub.
type PasskeyCredential struct {
	HubPubkey       string
	RPID            string
	CredentialIDHex string
	// Alg is the COSE algorithm: CoseES256, CoseEdDSA or CoseRS256.
	Alg int
	// PublicKeyHex is the SubjectPublicKeyInfo DER, hex.
	PublicKeyHex string
}

// Datum is the policy's public_data entry for the credential:
// hub_pubkey|rp_id|credential_id_hex|alg|public_key_hex.
func (c PasskeyCredential) Datum() string {
	return strings.Join([]string{c.HubPubkey, c.RPID, c.CredentialIDHex, strconv.Itoa(c.Alg), c.PublicKeyHex}, "|")
}

// ParsePasskeyDatum is the inverse of PasskeyCredential.Datum.
func ParsePasskeyDatum(datum string) (PasskeyCredential, error) {
	parts := strings.Split(datum, "|")
	if len(parts) != 5 {
		return PasskeyCredential{}, chainErr("a passkey datum has five parts")
	}
	alg, err := strconv.ParseInt(parts[3], 10, 32)
	if err != nil {
		return PasskeyCredential{}, chainErr("alg is not an integer")
	}
	return PasskeyCredential{HubPubkey: parts[0], RPID: parts[1], CredentialIDHex: parts[2], Alg: int(alg), PublicKeyHex: parts[4]}, nil
}

// WebAuthnAssertion is a WebAuthn get() response, as the browser returns it.
type WebAuthnAssertion struct {
	CredentialIDHex      string `json:"credential_id_hex"`
	AuthenticatorDataHex string `json:"authenticator_data_hex"`
	// ClientDataJSON is clientDataJSON exactly as returned: its bytes are
	// hashed.
	ClientDataJSON string `json:"client_data_json"`
	SignatureHex   string `json:"signature_hex"`
}

// VerifyWebAuthnAssertion checks an assertion against one registered
// credential: the client data names this challenge and a page served from
// the relying party, the authenticator data is for the relying party and
// says the user was present, and the signature over authenticatorData ||
// SHA-256(clientDataJSON) verifies under the credential's key.
func VerifyWebAuthnAssertion(cred PasskeyCredential, challenge [32]byte, a *WebAuthnAssertion) error {
	if a == nil || a.CredentialIDHex != cred.CredentialIDHex {
		return chainErr("assertion is for another credential")
	}
	var client struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if json.Unmarshal([]byte(a.ClientDataJSON), &client) != nil {
		return chainErr("clientDataJSON is not valid JSON")
	}
	if client.Type != "webauthn.get" {
		return chainErr("clientData type is not webauthn.get")
	}
	got, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(client.Challenge, "="))
	if err != nil {
		return chainErr("challenge is not base64url")
	}
	if !bytes.Equal(got, challenge[:]) {
		return chainErr("challenge does not match the request")
	}
	if !originMatchesRP(client.Origin, cred.RPID) {
		return chainErr("origin is not the relying party")
	}
	authData, err := hex.DecodeString(a.AuthenticatorDataHex)
	if err != nil {
		return chainErr("authenticator data is not hex")
	}
	if len(authData) < 37 {
		return chainErr("authenticator data is too short")
	}
	rp := sha256.Sum256([]byte(cred.RPID))
	if !bytes.Equal(authData[:32], rp[:]) {
		return chainErr("rpIdHash is not the relying party's")
	}
	if authData[32]&0x01 == 0 {
		return chainErr("user presence flag not set")
	}
	cd := sha256.Sum256([]byte(a.ClientDataJSON))
	signed := append(append([]byte(nil), authData...), cd[:]...)
	sig, err := hex.DecodeString(a.SignatureHex)
	if err != nil {
		return chainErr("signature is not hex")
	}
	spki, err := hex.DecodeString(cred.PublicKeyHex)
	if err != nil {
		return chainErr("public key is not hex")
	}
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return chainErr("public key is not a SubjectPublicKeyInfo")
	}
	switch cred.Alg {
	case CoseES256:
		k, ok := pub.(*ecdsa.PublicKey)
		digest := sha256.Sum256(signed)
		if !ok || k.Curve.Params().Name != "P-256" || !ecdsa.VerifyASN1(k, digest[:], sig) {
			return chainErr("ES256 signature does not verify")
		}
	case CoseRS256:
		k, ok := pub.(*rsa.PublicKey)
		digest := sha256.Sum256(signed)
		if !ok || rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) != nil {
			return chainErr("RS256 signature does not verify")
		}
	case CoseEdDSA:
		k, ok := pub.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(k, signed, sig) {
			return chainErr("EdDSA signature does not verify")
		}
	default:
		return chainErr("unsupported algorithm %d", cred.Alg)
	}
	return nil
}

// originMatchesRP: the page that ran the ceremony was served from rpID or one
// of its subdomains, over https (or plain http on localhost).
func originMatchesRP(origin, rpID string) bool {
	scheme, rest, ok := strings.Cut(origin, "://")
	if !ok {
		return false
	}
	authority, _, _ := strings.Cut(rest, "/")
	host, _, _ := strings.Cut(authority, ":")
	schemeOK := scheme == "https" || (scheme == "http" && host == "localhost")
	return schemeOK && rpID != "" && (host == rpID || strings.HasSuffix(host, "."+rpID))
}
