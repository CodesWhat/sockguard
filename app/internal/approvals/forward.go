package approvals

import "crypto/sha256"

// forwardDigestVersion is the first field of every forward digest, for the
// same reason fingerprintVersion exists.
const forwardDigestVersion = 1

// ForwardDigest is the digest of what the filter stage is about to forward:
// the method, the normalized path, the raw query and the body after every
// admission mutation ran. It is a plain SHA-256, unkeyed, because it is never
// shown to anyone and is only compared with the value recorded at ask time.
func ForwardDigest(method, path, rawQuery string, body []byte) Digest {
	h := sha256.New()
	writeUint64(h, forwardDigestVersion)
	writeString(h, method)
	writeString(h, path)
	writeString(h, rawQuery)
	writeBytes(h, body)
	var d Digest
	copy(d[:], h.Sum(nil))
	return d
}
