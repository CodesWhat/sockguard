package approvals

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// fingerprintVersion is the first field of every fingerprint. Change it
// whenever the encoding below changes, so an old and a new binary can never
// agree on a fingerprint by accident.
const fingerprintVersion = 1

// Digest is a 32-byte SHA-256 or HMAC-SHA-256 value.
type Digest [sha256.Size]byte

// String returns the lowercase hex form used in logs and audit records.
func (d Digest) String() string { return hex.EncodeToString(d[:]) }

// Fingerprint identifies a request for approval purposes. Epoch is the policy
// epoch of the chain that built it and is also folded into Digest.
type Fingerprint struct {
	Epoch  uint64
	Digest Digest
}

// Binding is everything an approval is bound to (design note, section 8).
// Changing any one field changes the fingerprint.
type Binding struct {
	// Epoch is the policy epoch of the chain handling the request.
	Epoch uint64
	// Listener is the listener name and UpstreamIndex the pinned upstream
	// endpoint index.
	Listener      string
	UpstreamIndex int
	// Profile is the resolved client profile name.
	Profile string
	// Principal is the client principal without the pid:
	// mtls:sha256:<cert>, unix:uid;gid or remote:<host>.
	Principal string
	// Method is the HTTP method, Path the escaped path as received (API
	// version prefix included) and RawQuery the raw query string.
	Method   string
	Path     string
	RawQuery string
	// Header is the request header. Volatile and hop-by-hop headers are
	// ignored, every other header is bound.
	Header http.Header
	// Body is the request body as received.
	Body []byte
}

// volatileHeaders are lowercase header names that change between two
// otherwise identical retries, or that are derived from the body bytes (which
// are bound on their own), or that are hop-by-hop.
var volatileHeaders = map[string]struct{}{
	"x-request-id":        {},
	"x-correlation-id":    {},
	"traceparent":         {},
	"tracestate":          {},
	"baggage":             {},
	"accept-encoding":     {},
	"content-length":      {},
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"proxy-connection":    {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

// Fingerprint computes the keyed fingerprint of b. The key is the
// registry's, never leaves it, and is never logged, so a reader of an audit
// record cannot confirm a guess about a request's content.
func (r *Registry) Fingerprint(b Binding) Fingerprint {
	mac := hmac.New(sha256.New, r.key)
	writeUint64(mac, fingerprintVersion)
	writeUint64(mac, b.Epoch)
	writeString(mac, b.Listener)
	writeString(mac, strconv.Itoa(b.UpstreamIndex))
	writeString(mac, b.Profile)
	writeString(mac, b.Principal)
	writeString(mac, b.Method)
	writeString(mac, b.Path)
	writeString(mac, b.RawQuery)

	headers := boundHeaders(b.Header)
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	writeUint64(mac, uint64(len(names)))
	for _, name := range names {
		writeString(mac, name)
		values := headers[name]
		writeUint64(mac, uint64(len(values)))
		for _, v := range values {
			writeString(mac, v)
		}
	}

	writeBytes(mac, b.Body)

	var fp Fingerprint
	fp.Epoch = b.Epoch
	copy(fp.Digest[:], mac.Sum(nil))
	return fp
}

// standardHopByHop are the Connection tokens a request may carry and still be
// held. Any other token names a header the proxy's ReverseProxy strips before
// forwarding, so an approval could not say what the daemon actually receives.
var standardHopByHop = map[string]struct{}{
	"keep-alive":        {},
	"close":             {},
	"upgrade":           {},
	"te":                {},
	"trailers":          {},
	"proxy-connection":  {},
	"transfer-encoding": {},
}

// ConnectionHoldable reports whether the Connection header of h names only
// the standard hop-by-hop tokens. Tokens are split on commas and trimmed with
// the same ASCII-only trim ReverseProxy uses. A token with any non-ASCII byte,
// or one outside the standard set, makes the request not holdable.
func ConnectionHoldable(h http.Header) bool {
	for name, values := range h {
		if !strings.EqualFold(name, "Connection") {
			continue
		}
		for _, v := range values {
			for _, token := range strings.Split(v, ",") {
				token = strings.Trim(token, " \t\r\n")
				if token == "" {
					continue
				}
				for i := 0; i < len(token); i++ {
					if token[i] >= 0x80 {
						return false
					}
				}
				if _, ok := standardHopByHop[strings.ToLower(token)]; !ok {
					return false
				}
			}
		}
	}
	return true
}

// boundHeaders returns the headers an approval binds, keyed by lowercase name.
// Names that differ only by case are merged in sorted order of their original
// spelling so the result does not depend on map iteration order.
func boundHeaders(h http.Header) map[string][]string {
	if len(h) == 0 {
		return nil
	}
	originals := make([]string, 0, len(h))
	var nominated map[string]struct{}
	for name, values := range h {
		originals = append(originals, name)
		if !strings.EqualFold(name, "Connection") {
			continue
		}
		if nominated == nil {
			nominated = make(map[string]struct{})
		}
		for _, value := range values {
			for token := range strings.SplitSeq(value, ",") {
				nominated[strings.ToLower(strings.Trim(token, " \t\r\n"))] = struct{}{}
			}
		}
	}
	sort.Strings(originals)

	out := make(map[string][]string, len(h))
	for _, name := range originals {
		lower := strings.ToLower(name)
		if _, ok := volatileHeaders[lower]; ok {
			continue
		}
		if _, ok := nominated[lower]; ok {
			continue
		}
		out[lower] = append(out[lower], h[name]...)
	}
	return out
}

type hashWriter interface {
	Write(p []byte) (int, error)
}

func writeUint64(w hashWriter, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = w.Write(buf[:])
}

// writeBytes writes p behind an 8-byte length, so moving a byte from one
// field into the next changes the digest.
func writeBytes(w hashWriter, p []byte) {
	writeUint64(w, uint64(len(p)))
	_, _ = w.Write(p)
}

func writeString(w hashWriter, s string) {
	writeUint64(w, uint64(len(s)))
	_, _ = w.Write([]byte(s))
}
