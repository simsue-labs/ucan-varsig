package main

// The WebAuthn half of the interop suite: a passkey assertion signs
// `authenticatorData || SHA-256(clientDataJSON)`, and the only thing tying that signature to a
// UCAN is the `challenge` field, which must be the base64url of the envelope's EIP-712 digest.
// This file checks the four WebAuthn vectors with Go's standard library only, so the passkey
// path is verified by a second implementation exactly like the EIP-712 path is.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strings"
)

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type webauthnVector struct {
	Name              string `json:"name"`
	Expect            string `json:"expect"`
	Digest            string `json:"digest"`
	Origin            string `json:"origin"`
	AuthenticatorData string `json:"authenticatorData"`
	ClientData        string `json:"clientData"`
	Signature         string `json:"signature"`
}

type webauthnFile struct {
	Description  string           `json:"description"`
	PublicKeyJwk jwk              `json:"publicKeyJwk"`
	Vectors      []webauthnVector `json:"vectors"`
}

func b64url(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func publicKey(k jwk) (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, fmt.Errorf("this consumer only knows EC P-256, got %s/%s", k.Kty, k.Crv)
	}
	xb, err := b64url(k.X)
	if err != nil {
		return nil, err
	}
	yb, err := b64url(k.Y)
	if err != nil {
		return nil, err
	}
	curve := elliptic.P256()
	x, y := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb)
	if !curve.IsOnCurve(x, y) {
		return nil, fmt.Errorf("public key is not on P-256")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

// checkAssertion mirrors the reference implementation's decisions and its reason strings,
// because two implementations agree only when they reject for the same stated reason.
func checkAssertion(pub *ecdsa.PublicKey, v webauthnVector) (bool, string) {
	var parsed struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal([]byte(v.ClientData), &parsed); err != nil {
		return false, "clientDataJSON is not JSON"
	}
	if parsed.Type != "webauthn.get" {
		return false, "unexpected ceremony " + parsed.Type
	}
	challenge, err := b64url(parsed.Challenge)
	if err != nil || len(challenge) != 32 {
		return false, "challenge is not a 256-bit digest"
	}
	auth, err := b64url(v.AuthenticatorData)
	if err != nil {
		return false, "authenticatorData is not base64url"
	}
	sig, err := b64url(v.Signature)
	if err != nil {
		return false, "signature is not base64url"
	}
	clientHash := sha256.Sum256([]byte(v.ClientData))
	signed := append(append([]byte{}, auth...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return false, "signature does not verify"
	}
	want, err := hexBytes(v.Digest)
	if err != nil || len(want) != 32 {
		return false, "digest is not a 32-byte hex value"
	}
	if string(want) != string(challenge) {
		return false, "challenge does not match this delegation"
	}
	return true, ""
}

func checkWebauthn(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var data webauthnFile
	if err := json.Unmarshal(raw, &data); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	pub, err := publicKey(data.PublicKeyJwk)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	failed := 0
	for _, v := range data.Vectors {
		ok, reason := checkAssertion(pub, v)
		want := v.Expect == "ok"
		if ok == want && (want || reason == v.Expect) {
			if want {
				fmt.Printf("ok   %-36s passkey assertion verifies against the envelope's digest\n", v.Name)
			} else {
				fmt.Printf("ok   %-36s rejected: %s\n", v.Name, reason)
			}
			continue
		}
		failed++
		if want {
			fmt.Printf("FAIL %-36s expected acceptance, got: %s\n", v.Name, reason)
		} else {
			fmt.Printf("FAIL %-36s expected %q, got ok=%v reason=%q\n", v.Name, v.Expect, ok, reason)
		}
	}
	if failed > 0 {
		fmt.Printf("%d of %d WebAuthn vectors failed\n", failed, len(data.Vectors))
		return 1
	}
	fmt.Printf("all %d WebAuthn vectors ok (P-256 assertion checked with Go's standard library)\n", len(data.Vectors))
	return 0
}
