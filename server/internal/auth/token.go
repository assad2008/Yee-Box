// Package auth implements device token generation/verification and the
// per-IP authentication failure limiter.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
)

const (
	// TokenRawBytes is the entropy of a device token (32 bytes).
	TokenRawBytes = 32
	// TokenRawLen is the unpadded base64url length of a device token.
	TokenRawLen = 43
	// TokenHashHexLen is the lowercase SHA-256 hex digest length.
	TokenHashHexLen = 64
)

// GenerateToken creates a new 32-byte random device token, returning the
// 43-character unpadded base64url raw value and its 64-character lowercase
// SHA-256 hex digest.
func GenerateToken() (raw string, hash string, err error) {
	b := make([]byte, TokenRawBytes)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, HashToken(raw), nil
}

// HashToken returns the lowercase SHA-256 hex digest of the token's ASCII
// bytes.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// VerifyToken hashes the presented token and constant-time compares it against
// every configured hash. All hashes are examined to avoid early-exit timing
// differences.
func VerifyToken(raw string, hashes []string) bool {
	computed := []byte(HashToken(raw))
	matched := 0
	for _, h := range hashes {
		hb := []byte(h)
		if len(hb) != len(computed) {
			continue
		}
		matched |= subtle.ConstantTimeCompare(computed, hb)
	}
	return matched == 1
}
