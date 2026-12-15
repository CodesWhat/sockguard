package compliance

import (
	"bytes"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/config"
)

func notesContain(c ControlResult, sub string) bool {
	return strings.Contains(strings.Join(c.Notes, "\n"), sub)
}

func TestMutationSurvivors1211PartialNotesOnlyWhenPartial(t *testing.T) {
	tcp := func(ca string) config.ListenConfig {
		return config.ListenConfig{Address: "0.0.0.0:2376", TLS: config.ListenTLSConfig{ClientCAFile: ca}}
	}
	denyAll := config.RuleConfig{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"}
	allowSwarm := config.RuleConfig{Match: config.MatchConfig{Method: "*", Path: "/swarm/**"}, Action: "allow"}
	tests := []struct {
		name    string
		id      string
		mutate  func(*config.Config)
		want    Status
		wantSub string
	}{
		{
			name: "request body control partial", id: "5.4",
			mutate: func(c *config.Config) {
				body := c.RequestBody
				body.ContainerCreate.AllowPrivileged = true
				c.Clients.Profiles = append(c.Clients.Profiles, config.ClientProfileConfig{Name: "p", RequestBody: body})
			},
			want:    StatusPartial,
			wantSub: "Satisfied in 1 of 2 request-body scopes",
		},
		{
			name: "request body control configured", id: "5.4",
			mutate: func(*config.Config) {},
			want:   StatusConfigured,
		},
		{
			name: "request body control not configured", id: "5.4",
			mutate: func(c *config.Config) { c.RequestBody.ContainerCreate.AllowPrivileged = true },
			want:   StatusNotConfigured,
		},
		{
			name: "tls listeners partial", id: "2.6",
			mutate: func(c *config.Config) {
				c.Listeners = []config.ListenerConfig{
					{Name: "a", ListenConfig: tcp("/x/ca.pem")},
					{Name: "b", ListenConfig: tcp("")},
				}
			},
			want:    StatusPartial,
			wantSub: "1 of 2 TCP listeners require client certificates.",
		},
		{
			name: "tls listeners configured", id: "2.6",
			mutate: func(c *config.Config) {
				c.Listeners = []config.ListenerConfig{{Name: "a", ListenConfig: tcp("/x/ca.pem")}}
			},
			want: StatusConfigured,
		},
		{
			name: "tls listeners not configured", id: "2.6",
			mutate: func(c *config.Config) { c.Listeners = []config.ListenerConfig{{Name: "a", ListenConfig: tcp("")}} },
			want:   StatusNotConfigured,
		},
		{
			name: "swarm partial", id: "7.x",
			mutate: func(c *config.Config) {
				c.Rules = []config.RuleConfig{allowSwarm}
				c.Clients.Profiles = []config.ClientProfileConfig{{Name: "p", Rules: []config.RuleConfig{denyAll}}}
			},
			want:    StatusPartial,
			wantSub: "Swarm surface denied in 1 of 2 rule scopes",
		},
		{
			name: "swarm configured", id: "7.x",
			mutate: func(*config.Config) {},
			want:   StatusConfigured,
		},
		{
			name: "swarm not configured", id: "7.x",
			mutate: func(c *config.Config) { c.Rules = []config.RuleConfig{allowSwarm} },
			want:   StatusNotConfigured,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, data := loadPreset(t)
			tt.mutate(cfg)
			c := control(t, Generate(cfg, data), tt.id)
			if c.Status != tt.want {
				t.Fatalf("%s = %s, want %s", tt.id, c.Status, tt.want)
			}
			partialNote := notesContain(c, "Satisfied in ") || notesContain(c, " TCP listeners require client certificates.") || notesContain(c, "Swarm surface denied in ")
			if tt.wantSub == "" {
				if partialNote {
					t.Fatalf("notes = %v, want no partial-scope note", c.Notes)
				}
				return
			}
			if !notesContain(c, tt.wantSub) {
				t.Fatalf("notes = %v, want %q", c.Notes, tt.wantSub)
			}
		})
	}
}

func TestMutationSurvivors1211SwarmProbeCountsInEvidence(t *testing.T) {
	cfg, data := loadPreset(t)
	c := control(t, Generate(cfg, data), "7.x")
	want := map[string]bool{}
	for _, prefix := range []string{"/swarm/**", "/services/**", "/nodes/**", "/configs/**", "/secrets/**"} {
		want["0 of 4 GET/POST probes allowed for "+prefix] = false
	}
	for _, e := range c.Evidence {
		if _, ok := want[e.Expected]; ok {
			want[e.Expected] = true
			if e.Observed != "0 of 4 probes allowed" {
				t.Errorf("%q observed %q", e.Expected, e.Observed)
			}
		}
	}
	for exp, seen := range want {
		if !seen {
			t.Errorf("evidence missing expected %q; got %+v", exp, c.Evidence)
		}
	}
}

func TestMutationSurvivors1211SwarmProbeAllowedCount(t *testing.T) {
	cfg, data := loadPreset(t)
	cfg.Rules = []config.RuleConfig{
		{Match: config.MatchConfig{Method: "GET", Path: "/secrets"}, Action: "allow"},
		{Match: config.MatchConfig{Method: "*", Path: "/**"}, Action: "deny"},
	}
	c := control(t, Generate(cfg, data), "7.x")
	if c.Status != StatusNotConfigured {
		t.Fatalf("7.x = %s, want %s", c.Status, StatusNotConfigured)
	}
	got := map[string]string{}
	for _, e := range c.Evidence {
		got[e.Expected] = e.Observed
	}
	if o := got["0 of 4 GET/POST probes allowed for /secrets/**"]; o != "1 of 4 probes allowed" {
		t.Errorf("secrets observed %q, want %q", o, "1 of 4 probes allowed")
	}
	if o := got["0 of 4 GET/POST probes allowed for /swarm/**"]; o != "0 of 4 probes allowed" {
		t.Errorf("swarm observed %q, want %q", o, "0 of 4 probes allowed")
	}
}

func TestMutationSurvivors1211SummaryCountsPartial(t *testing.T) {
	cfg, data := loadPreset(t)
	body := cfg.RequestBody
	body.ContainerCreate.AllowPrivileged = true
	cfg.Clients.Profiles = append(cfg.Clients.Profiles, config.ClientProfileConfig{Name: "p", RequestBody: body})
	r := Generate(cfg, data)
	counts := map[Status]int{}
	for _, c := range r.Controls {
		counts[c.Status]++
	}
	if counts[StatusPartial] == 0 {
		t.Fatal("setup should produce a partial control")
	}
	got := map[Status]int{
		StatusConfigured:    r.Summary.Configured,
		StatusNotConfigured: r.Summary.NotConfigured,
		StatusPartial:       r.Summary.Partial,
		StatusAlwaysOn:      r.Summary.AlwaysOn,
		StatusNeedsEvidence: r.Summary.NeedsEvidence,
		StatusOutsideScope:  r.Summary.OutsideScope,
	}
	for status, want := range counts {
		if got[status] != want {
			t.Errorf("summary %s = %d, want %d", status, got[status], want)
		}
	}
}

func TestMutationSurvivors1211MarkdownEvidenceSections(t *testing.T) {
	base := Report{
		Benchmark: "b", Disclaimer: "d",
		Controls: []ControlResult{
			{ID: "A1", Title: "empty", Status: StatusConfigured, Evidence: []Evidence{}, Notes: []string{}},
			{ID: "B1", Title: "evidence only", Status: StatusConfigured, Evidence: []Evidence{{Path: "p.b", Expected: "e", Observed: "o"}}, Notes: []string{}},
			{ID: "C1", Title: "notes only", Status: StatusPartial, Evidence: []Evidence{}, Notes: []string{"a note"}},
		},
	}
	tests := []struct {
		name       string
		notes      []string
		contains   []string
		notContain []string
	}{
		{
			name: "no report notes",
			contains: []string{
				"### B1 evidence only (configured)", "| `p.b` | e | o |",
				"### C1 notes only (partial)", "- a note\n",
			},
			notContain: []string{"### A1", "## Report notes"},
		},
		{
			name:     "report notes present",
			notes:    []string{"top note"},
			contains: []string{"## Report notes\n\n- top note\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := base
			r.Notes = tt.notes
			var buf bytes.Buffer
			if err := WriteMarkdown(&buf, r); err != nil {
				t.Fatal(err)
			}
			md := buf.String()
			for _, s := range tt.contains {
				if !strings.Contains(md, s) {
					t.Errorf("markdown missing %q in:\n%s", s, md)
				}
			}
			for _, s := range tt.notContain {
				if strings.Contains(md, s) {
					t.Errorf("markdown should not contain %q in:\n%s", s, md)
				}
			}
			if strings.Count(md, "| Config path | Expected | Observed |") != 1 {
				t.Errorf("want exactly one evidence table (only B1 has evidence):\n%s", md)
			}
		})
	}
}

func TestTallyBoundaries(t *testing.T) {
	tests := []struct {
		name             string
		satisfied, total int
		want             Status
	}{
		{"no scopes is not configured", 0, 0, StatusNotConfigured},
		{"none satisfied", 0, 2, StatusNotConfigured},
		{"some satisfied", 1, 2, StatusPartial},
		{"all but one satisfied", 2, 3, StatusPartial},
		{"all satisfied", 2, 2, StatusConfigured},
		{"single scope satisfied", 1, 1, StatusConfigured},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tally(tt.satisfied, tt.total); got != tt.want {
				t.Fatalf("tally(%d, %d) = %q, want %q", tt.satisfied, tt.total, got, tt.want)
			}
		})
	}
}
