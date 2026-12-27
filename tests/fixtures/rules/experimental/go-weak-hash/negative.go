package fixtures

import (
	"crypto/sha256"
	"hash"
)

func secureHasher() hash.Hash {
	return sha256.New()
}
