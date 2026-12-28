package metrics

import (
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClientCredentialAuthenticationsCountByConfiguredLabels(t *testing.T) {
	t.Parallel()
	registry := NewRegistry()
	registry.ObserveClientCredentialAuthentication("ci", "team-a")
	registry.ObserveClientCredentialAuthentication("ci", "team-a")
	registry.ObserveClientCredentialAuthentication("ci", "team-b")
	registry.ObserveClientCredentialAuthentication("ops", "team-a")

	out := renderMetrics(t, registry)
	assertContains(t, out, "# TYPE sockguard_client_credential_authentications_total counter")
	assertContains(t, out, `sockguard_client_credential_authentications_total{credential_id="team-a",profile="ci"} 2`)
	assertContains(t, out, `sockguard_client_credential_authentications_total{credential_id="team-b",profile="ci"} 1`)
	assertContains(t, out, `sockguard_client_credential_authentications_total{credential_id="team-a",profile="ops"} 1`)
}

func TestClientCredentialSeriesAreAbsentUntilUsed(t *testing.T) {
	t.Parallel()
	out := renderMetrics(t, NewRegistry())
	assertContains(t, out, "# TYPE sockguard_client_credential_authentications_total counter")
	assertContains(t, out, "# TYPE sockguard_client_credential_expiry_timestamp_seconds gauge")
	if strings.Contains(out, "sockguard_client_credential_authentications_total{") {
		t.Fatalf("an unused registry exported an authentication series:\n%s", out)
	}
	if strings.Contains(out, "sockguard_client_credential_expiry_timestamp_seconds{") {
		t.Fatalf("an unused registry exported an expiry series:\n%s", out)
	}
}

func TestClientCredentialExpiryGaugeIsReplacedWholesale(t *testing.T) {
	t.Parallel()
	registry := NewRegistry()
	first := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	registry.SetClientCredentialExpiry([]ClientCredentialExpiry{
		{Profile: "ci", CredentialID: "team-a", Expires: first},
		{Profile: "ci", CredentialID: "team-b", Expires: first.Add(time.Hour)},
	})

	out := renderMetrics(t, registry)
	assertContains(t, out, `sockguard_client_credential_expiry_timestamp_seconds{credential_id="team-a",profile="ci"} 1803859200`)
	assertContains(t, out, `sockguard_client_credential_expiry_timestamp_seconds{credential_id="team-b",profile="ci"} 1803862800`)

	// A reload that drops team-b removes its series.
	registry.SetClientCredentialExpiry([]ClientCredentialExpiry{{Profile: "ci", CredentialID: "team-a", Expires: first}})
	out = renderMetrics(t, registry)
	assertContains(t, out, `sockguard_client_credential_expiry_timestamp_seconds{credential_id="team-a",profile="ci"}`)
	if strings.Contains(out, `sockguard_client_credential_expiry_timestamp_seconds{credential_id="team-b"`) {
		t.Fatalf("a removed credential kept its expiry series:\n%s", out)
	}

	registry.SetClientCredentialExpiry(nil)
	out = renderMetrics(t, registry)
	if strings.Contains(out, "sockguard_client_credential_expiry_timestamp_seconds{") {
		t.Fatalf("an emptied set kept series:\n%s", out)
	}
}

func TestClientCredentialExpiryCopiesItsInput(t *testing.T) {
	t.Parallel()
	registry := NewRegistry()
	entries := []ClientCredentialExpiry{{Profile: "ci", CredentialID: "team-a", Expires: time.Unix(1000, 0)}}
	registry.SetClientCredentialExpiry(entries)
	entries[0].CredentialID = "mutated"
	assertContains(t, renderMetrics(t, registry), `credential_id="team-a"`)
}

func TestClientCredentialMetricsNilRegistryIsSafe(t *testing.T) {
	t.Parallel()
	var registry *Registry
	registry.ObserveClientCredentialAuthentication("ci", "team-a")
	registry.SetClientCredentialExpiry([]ClientCredentialExpiry{{Profile: "ci", CredentialID: "team-a"}})
}

func TestClientCredentialLabelsAreEscaped(t *testing.T) {
	t.Parallel()
	registry := NewRegistry()
	registry.ObserveClientCredentialAuthentication(`p"1`, "id")
	assertContains(t, renderMetrics(t, registry), `profile="p\"1"`)
}

func TestClientCredentialMetricsConcurrent(t *testing.T) {
	t.Parallel()
	registry := NewRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				registry.ObserveClientCredentialAuthentication("ci", "team-a")
				registry.SetClientCredentialExpiry([]ClientCredentialExpiry{{Profile: "ci", CredentialID: "team-a", Expires: time.Unix(1000, 0)}})
				_ = renderMetrics(t, registry)
			}
		}()
	}
	wg.Wait()
	assertContains(t, renderMetrics(t, registry), `sockguard_client_credential_authentications_total{credential_id="team-a",profile="ci"} 1600`)
}

func TestClientCredentialEndedStreamsCountByLabelsAndReason(t *testing.T) {
	t.Parallel()
	registry := NewRegistry()
	registry.ObserveClientCredentialStreamEnded("ci", "team-a", "removed")
	registry.ObserveClientCredentialStreamEnded("ci", "team-a", "expired")
	registry.ObserveClientCredentialStreamEnded("ci", "team-a", "expired")

	out := renderMetrics(t, registry)
	assertContains(t, out, "# TYPE sockguard_client_credential_ended_streams_total counter")
	assertContains(t, out, `sockguard_client_credential_ended_streams_total{credential_id="team-a",profile="ci",reason="expired"} 2`+"\n"+
		`sockguard_client_credential_ended_streams_total{credential_id="team-a",profile="ci",reason="removed"} 1`)

	var nilRegistry *Registry
	nilRegistry.ObserveClientCredentialStreamEnded("ci", "team-a", "removed")
}
