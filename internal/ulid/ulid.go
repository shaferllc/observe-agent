// Package ulid makes ULIDs: 26 characters of Crockford base32, a 48-bit millisecond timestamp then 80 random bits,
// so ids sort by creation time. The private agent gives every result one, which Observe uses to ignore a replayed
// result it has already stored.
package ulid

import (
	"crypto/rand"
	"time"
)

const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// New is a ULID for the given time.
func New(now time.Time) string {
	var entropy [10]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		panic("ulid: no randomness: " + err.Error())
	}
	return encode(uint64(now.UnixMilli()), entropy)
}

func encode(ms uint64, entropy [10]byte) string {
	var out [26]byte
	for i := 9; i >= 0; i-- {
		out[i] = alphabet[ms&31]
		ms >>= 5
	}
	// 80 random bits as 16 groups of 5 bits.
	var bits uint64
	var have uint
	pos := 10
	for _, b := range entropy {
		bits = bits<<8 | uint64(b)
		have += 8
		for have >= 5 {
			have -= 5
			out[pos] = alphabet[(bits>>have)&31]
			pos++
		}
	}
	return string(out[:])
}

// Valid reports whether s looks like a ULID.
func Valid(s string) bool {
	if len(s) != 26 || s[0] > '7' {
		return false
	}
	for i := 0; i < len(s); i++ {
		found := false
		for j := 0; j < len(alphabet); j++ {
			if s[i] == alphabet[j] {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
