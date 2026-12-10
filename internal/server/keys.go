// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
)

// Access keys (SRS R11.8b). A phone derives a 32-byte key and sends it as `Authorization: Bearer <base64url>`.
// The server only ever stores SHA-256 of it. The key is 256 bits of derived key material, so a fast
// hash is enough; slow, password-style hashing of the recovery code happens on the phone.
const keyBytes = 32

// sum256 is SHA-256 of b, as a slice.
func sum256(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// encode is unpadded base64url, the form every id, key and message body takes in the API.
func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// decode parses unpadded base64url of exactly n bytes. Anything else, including padding, is refused.
func decode(text string, n int) ([]byte, bool) {
	if text == "" || len(text) > 64 {
		return nil, false
	}
	for _, c := range text {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	b, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(b) != n {
		return nil, false
	}
	return b, true
}

// bearerText is the raw token from the Authorization header, used for rate limiting before any other work.
func bearerText(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return "", false
	}
	return strings.TrimSpace(h[7:]), true
}
