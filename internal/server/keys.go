// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
)

// Device keys (SRS R11.8b, R12.4c). A device derives a 32-byte key and sends it as
// `Authorization: Bearer <base64url>`. The server only ever stores SHA-256 of it. The key is 256 bits of
// derived key material, so a fast hash is enough. The same holds for the login and recovery keys of an
// account: the slow, password-style hashing (PBKDF2) happens on the device (docs/cloud-api.md).
const keyBytes = 32

// sum256 is SHA-256 of b, as a slice.
func sum256(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// encode is unpadded base64url, the form every id, key and message body takes in the API.
func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// decode parses unpadded base64url of exactly n bytes. Anything else, including padding, is refused. So is a last
// character with bits set that the bytes don't use: each value has one spelling, as the rate limits count a key or
// token by its text.
func decode(text string, n int) ([]byte, bool) {
	if text == "" || len(text) > 64 {
		return nil, false
	}
	for _, c := range text {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	b, err := decodeAny(text)
	if err != nil || len(b) != n {
		return nil, false
	}
	return b, true
}

// decodeAny parses unpadded base64url of any length (encrypted blobs inside JSON).
func decodeAny(text string) ([]byte, error) { return base64.RawURLEncoding.Strict().DecodeString(text) }

// bearerText is the raw token from the Authorization header, used for rate limiting before any other work.
func bearerText(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return "", false
	}
	return strings.TrimSpace(h[7:]), true
}
