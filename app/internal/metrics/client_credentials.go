package metrics

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"
)

// clientCredentialLabels identifies one configured header credential. Both
// values come from config, never from a request, so the series set is bounded
// by the number of credentials ever configured.
type clientCredentialLabels struct {
	profile      string
	credentialID string
}

// ClientCredentialExpiry is one credential's expiry for the
// sockguard_client_credential_expiry_timestamp_seconds gauge.
type ClientCredentialExpiry struct {
	Profile      string
	CredentialID string
	Expires      time.Time
}

// ObserveClientCredentialAuthentication counts one request authenticated by a
// header credential. Only a verified credential reaches it, so the id label is
// a configured value. Nil-safe.
func (r *Registry) ObserveClientCredentialAuthentication(profile, credentialID string) {
	if r == nil {
		return
	}
	addCounter(&r.clientCredentialAuths, clientCredentialLabels{profile: profile, credentialID: credentialID})
}

// ObserveClientCredentialStreamEnded counts one open stream ended because the
// credential that admitted it expired. Nil-safe.
func (r *Registry) ObserveClientCredentialStreamEnded(profile, credentialID string) {
	if r == nil {
		return
	}
	addCounter(&r.clientCredentialStreamsEnded, clientCredentialLabels{profile: profile, credentialID: credentialID})
}

// SetClientCredentialExpiry replaces the whole expiry gauge series set. It is
// called at startup and after each successful reload, so a credential removed
// from the config stops being exported. A credential without an expiry has no
// series. Nil-safe.
func (r *Registry) SetClientCredentialExpiry(entries []ClientCredentialExpiry) {
	if r == nil {
		return
	}
	cp := slices.Clone(entries)
	r.clientCredentialExpiry.Store(&cp)
}

func sortedClientCredentialLabels(counts map[clientCredentialLabels]uint64) []clientCredentialLabels {
	keys := make([]clientCredentialLabels, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b clientCredentialLabels) int {
		return cmp.Or(cmp.Compare(a.profile, b.profile), cmp.Compare(a.credentialID, b.credentialID))
	})
	return keys
}

func (r *Registry) writeClientCredentialMetrics(w io.Writer) {
	auths := collectCounters[clientCredentialLabels](&r.clientCredentialAuths)
	keys := sortedClientCredentialLabels(auths)

	fmt.Fprintln(w, "# HELP sockguard_client_credential_authentications_total Requests authenticated by a client header credential. The labels are the configured profile and credential id; a credential that was never presented has no series.")
	fmt.Fprintln(w, "# TYPE sockguard_client_credential_authentications_total counter")
	for _, key := range keys {
		fmt.Fprintf(w, "sockguard_client_credential_authentications_total{credential_id=%s,profile=%s} %d\n",
			labelValue(key.credentialID), labelValue(key.profile), auths[key])
	}

	ended := collectCounters[clientCredentialLabels](&r.clientCredentialStreamsEnded)
	fmt.Fprintln(w, "# HELP sockguard_client_credential_expired_streams_total Open streams ended because the client header credential that admitted them expired. Only with clients.end_streams_on_credential_expiry.")
	fmt.Fprintln(w, "# TYPE sockguard_client_credential_expired_streams_total counter")
	for _, key := range sortedClientCredentialLabels(ended) {
		fmt.Fprintf(w, "sockguard_client_credential_expired_streams_total{credential_id=%s,profile=%s} %d\n",
			labelValue(key.credentialID), labelValue(key.profile), ended[key])
	}

	fmt.Fprintln(w, "# HELP sockguard_client_credential_expiry_timestamp_seconds Unix time at which a configured client header credential expires. Absent for a credential with no expiry.")
	fmt.Fprintln(w, "# TYPE sockguard_client_credential_expiry_timestamp_seconds gauge")
	if src := r.clientCredentialExpiry.Load(); src != nil {
		entries := slices.Clone(*src)
		slices.SortFunc(entries, func(a, b ClientCredentialExpiry) int {
			return cmp.Or(cmp.Compare(a.Profile, b.Profile), cmp.Compare(a.CredentialID, b.CredentialID))
		})
		for _, e := range entries {
			fmt.Fprintf(w, "sockguard_client_credential_expiry_timestamp_seconds{credential_id=%s,profile=%s} %s\n",
				labelValue(e.CredentialID), labelValue(e.Profile), strconv.FormatInt(e.Expires.Unix(), 10))
		}
	}
}
