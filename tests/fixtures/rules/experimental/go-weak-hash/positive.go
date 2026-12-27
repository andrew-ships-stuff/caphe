package fixtures

import (
	"crypto/md5"
	"hash"
)

func hasher() hash.Hash {
	return md5.New()
}
