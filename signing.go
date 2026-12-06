package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
)

// newEphemeralSigner generates the process-local ES384 key. Nothing is written
// to disk: a restart means a new key and a new kid, so clients re-fetch the JWKS.
func newEphemeralSigner() (*signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}

	suffix, err := randomID(6)
	if err != nil {
		return nil, err
	}

	return newSigner(key, "adapter-"+suffix)
}

// signer is only used by OIDC-facing mappings: OAuth2 -> OIDC needs a new
// envelope (id_token + JWKS), which is wrapping, not translating.
type signer struct {
	alg string
	kid string
	key crypto.Signer
}

func newSigner(key any, kid string) (*signer, error) {
	switch typed := key.(type) {
	case *rsa.PrivateKey:
		return &signer{alg: "RS256", kid: kid, key: typed}, nil
	case *ecdsa.PrivateKey:
		switch typed.Curve {
		case elliptic.P256():
			return &signer{alg: "ES256", kid: kid, key: typed}, nil
		case elliptic.P384():
			return &signer{alg: "ES384", kid: kid, key: typed}, nil
		default:
			return nil, fmt.Errorf("unsupported curve %q (want P-256 or P-384)", typed.Curve.Params().Name)
		}
	default:
		return nil, fmt.Errorf("unsupported key type %T", key)
	}
}

func (s *signer) Algorithm() string { return s.alg }

func (s *signer) sign(claims map[string]any) (string, error) {
	header := map[string]any{"alg": s.alg, "typ": "JWT", "kid": s.kid}

	head, err := json.Marshal(header)
	if err != nil {
		return "", err
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	input := base64.RawURLEncoding.EncodeToString(head) + "." + base64.RawURLEncoding.EncodeToString(payload)

	// The digest must match the JWS alg: ES384 is SHA-384 (48 bytes), ES256/RS256
	// are SHA-256 (32 bytes). Mixing them produces tokens every verifier rejects.
	var (
		digest []byte
		hashID crypto.Hash
	)

	switch s.alg {
	case "ES384":
		sum := sha512.Sum384([]byte(input))
		digest, hashID = sum[:], crypto.SHA384
	default:
		sum := sha256.Sum256([]byte(input))
		digest, hashID = sum[:], crypto.SHA256
	}

	var signature []byte

	switch key := s.key.(type) {
	case *rsa.PrivateKey:
		signature, err = rsa.SignPKCS1v15(rand.Reader, key, hashID, digest)
	case *ecdsa.PrivateKey:
		var r, sv *big.Int
		r, sv, err = ecdsa.Sign(rand.Reader, key, digest)
		if err == nil {
			size := (key.Curve.Params().BitSize + 7) / 8 // 32 for P-256, 48 for P-384
			signature = make([]byte, size*2)
			r.FillBytes(signature[:size])
			sv.FillBytes(signature[size:])
		}
	}
	if err != nil {
		return "", err
	}

	return input + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (s *signer) jwks() map[string]any {
	jwk := map[string]any{"use": "sig", "alg": s.alg, "kid": s.kid}

	switch key := s.key.(type) {
	case *rsa.PrivateKey:
		jwk["kty"] = "RSA"
		jwk["n"] = base64.RawURLEncoding.EncodeToString(key.N.Bytes())
		jwk["e"] = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())
	case *ecdsa.PrivateKey:
		size := (key.Curve.Params().BitSize + 7) / 8
		x := make([]byte, size)
		y := make([]byte, size)
		key.X.FillBytes(x)
		key.Y.FillBytes(y)

		jwk["kty"] = "EC"
		if key.Curve == elliptic.P384() {
			jwk["crv"] = "P-384"
		} else {
			jwk["crv"] = "P-256"
		}
		jwk["x"] = base64.RawURLEncoding.EncodeToString(x)
		jwk["y"] = base64.RawURLEncoding.EncodeToString(y)
	}

	return map[string]any{"keys": []map[string]any{jwk}}
}
