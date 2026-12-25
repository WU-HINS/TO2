package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// pkceS256 is the RFC 7636 S256 transformation.
func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// generateCodeVerifier returns a 43-character base64url verifier (RFC 7636).
func generateCodeVerifier() (string, error) {
	var buffer [32]byte

	if _, err := rand.Read(buffer[:]); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(buffer[:]), nil
}
