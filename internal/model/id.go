package model

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return hex.EncodeToString([]byte(time.Now().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(b)
}

// NewShortID returns a 12-character random identifier with a prefix.
func NewShortID(prefix string) string {
	return prefix + "_" + randomHex(6)
}

func RandomToken(n int) string { return randomHex(n) }
