package main

import (
	"crypto/sha256"
	"encoding/base64"
)

// pkceS256 is the RFC 7636 S256 transformation.
func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}
