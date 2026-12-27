package approvals

import "crypto/sha256"

// The first field of every forward digest names what kind of request it is for,
// for the same reason fingerprintVersion exists. An ordinary held request and
// one held because it is over a limit can never hash the same input, so an
// approval given for one can't be consumed by the other.
const (
	forwardDigestVersion   = 1
	forwardDigestOverLimit = 2
)

// ForwardDigest is the digest of what the filter stage is about to forward:
// the method, the normalized path, the raw query and the body after every
// admission mutation ran. It is a plain SHA-256, unkeyed, because it is never
// shown to anyone and is only compared with the value recorded at ask time.
func ForwardDigest(method, path, rawQuery string, body []byte) Digest {
	return forwardDigest(forwardDigestVersion, method, path, rawQuery, body)
}

// OverLimitForwardDigest is ForwardDigest for a request the profile's limits
// refused and the rule's over_limit block passed.
func OverLimitForwardDigest(method, path, rawQuery string, body []byte) Digest {
	return forwardDigest(forwardDigestOverLimit, method, path, rawQuery, body)
}

func forwardDigest(domain uint64, method, path, rawQuery string, body []byte) Digest {
	h := sha256.New()
	writeUint64(h, domain)
	writeString(h, method)
	writeString(h, path)
	writeString(h, rawQuery)
	writeBytes(h, body)
	var d Digest
	copy(d[:], h.Sum(nil))
	return d
}
