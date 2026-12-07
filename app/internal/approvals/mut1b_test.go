package approvals

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"
)

// MUT-1b: tests that pin the remaining approvals mutation survivors.

func refusalReason(t *testing.T, err error) string {
	t.Helper()
	var re *RenderError
	if !errors.As(err, &re) {
		t.Fatalf("error = %v, want a *RenderError", err)
	}
	return re.Reason
}

// A Connection token that only lowercases to a standard name (Kelvin sign for
// k) must not pass as keep-alive. The explicit non-ASCII scan is what refuses
// it, because the set lookup folds case with Unicode rules.
func TestConnectionHoldableRefusesNonASCIIFoldingToAStandardName(t *testing.T) {
	t.Parallel()
	if strings.ToLower("Keep-alive") != "keep-alive" {
		t.Skip("this Go version does not fold the Kelvin sign")
	}
	if ConnectionHoldable(http.Header{"Connection": {"Keep-alive"}}) {
		t.Fatal("a Connection token that only folds to keep-alive was holdable")
	}
	if !ConnectionHoldable(http.Header{"Connection": {"keep-alive"}}) {
		t.Fatal("plain keep-alive was not holdable")
	}
}

func TestNewRefusesZeroGrantTTL(t *testing.T) {
	t.Parallel()
	cfg := testConfig(newFakeClock(), nil)
	cfg.GrantTTL = 0
	r, err := New(cfg)
	if err == nil {
		r.Close()
		t.Fatal("New() accepted a zero GrantTTL")
	}
	if !strings.Contains(err.Error(), "GrantTTL") {
		t.Fatalf("New() error = %v, want one naming GrantTTL", err)
	}
}

func TestDispositionZeroValueIsNeitherOutcome(t *testing.T) {
	t.Parallel()
	var zero Disposition
	if zero == Created || zero == Deduplicated {
		t.Fatalf("the zero Disposition equals a real outcome (Created=%d Deduplicated=%d)", Created, Deduplicated)
	}
	if Created == Deduplicated {
		t.Fatal("Created and Deduplicated are equal")
	}
}

// A zero JanitorInterval means the default, so the janitor runs and expires
// entries on its own. A negative one turns the janitor off.
func TestJanitorIntervalZeroUsesDefaultAndNegativeDisables(t *testing.T) {
	t.Parallel()

	t.Run("zero runs the default janitor", func(t *testing.T) {
		t.Parallel()
		r, clock, rec := newTestRegistry(t, func(c *Config) { c.JanitorInterval = 0 })
		ask(t, r, "ci", "1")
		clock.Advance(time.Hour)
		deadline := time.Now().Add(10 * time.Second)
		for rec.count(EventExpired) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the default janitor never expired the entry")
			}
			time.Sleep(20 * time.Millisecond)
		}
	})

	t.Run("negative runs none", func(t *testing.T) {
		t.Parallel()
		r, clock, rec := newTestRegistry(t, func(c *Config) { c.JanitorInterval = -1 })
		ask(t, r, "ci", "1")
		clock.Advance(time.Hour)
		time.Sleep(2*defaultJanitor + 200*time.Millisecond)
		if got := rec.count(EventExpired); got != 0 {
			t.Fatalf("a disabled janitor expired %d entries", got)
		}
	})
}

// Insert draws exactly idAttempts ids before it gives up.
func TestInsertDrawsExactlyIDAttempts(t *testing.T) {
	t.Parallel()
	src := &fixedThenRandom{repeats: 1000}
	r, _, _ := newTestRegistry(t, func(c *Config) { c.Rand = src })
	ask(t, r, "ci", "1")
	before := src.reads
	_, _, err := r.Insert(NewAsk{Fingerprint: r.Fingerprint(withBody(baseBinding(), "2")), Profile: "ci", Render: []byte("x")})
	if err == nil {
		t.Fatal("Insert() succeeded with every draw colliding")
	}
	if got := src.reads - before; got != idAttempts {
		t.Fatalf("Insert drew %d ids, want %d", got, idAttempts)
	}
}

// Entries created at the same instant list in ascending id order.
func TestListBreaksCreationTiesByAscendingID(t *testing.T) {
	t.Parallel()
	r, _, _ := newTestRegistry(t, func(c *Config) { c.MaxPendingPerProfile = 32 })
	for i := 0; i < 12; i++ {
		ask(t, r, "ci", fmt.Sprintf("body-%d", i))
	}
	got := r.List()
	if len(got) != 12 {
		t.Fatalf("List() = %d entries, want 12", len(got))
	}
	ids := make([]string, len(got))
	for i, e := range got {
		ids[i] = e.ID
	}
	if !sort.StringsAreSorted(ids) {
		t.Fatalf("entries created together are not in ascending id order: %v", ids)
	}
}

func TestSummaryKeepsTheEnvelopeUpToTheMarker(t *testing.T) {
	t.Parallel()
	text := []byte("path: /x\nflags: none\n" + leavesMarker + "\n  a = 1\n")
	if got := string(Summary(text)); got != "path: /x\nflags: none\n" {
		t.Fatalf("Summary() = %q", got)
	}
	// The marker as the very first line leaves just the newline before it.
	got := Summary([]byte("\n" + leavesMarker + "\n  a = 1\n"))
	if got == nil || string(got) != "\n" {
		t.Fatalf("Summary() with the marker first = %q, want a single newline", got)
	}
}

// queryOfLen builds a query of exactly n bytes from at most MaxRenderLeaves
// pairs whose values stay under the value cap.
func queryOfLen(t *testing.T, n int) string {
	t.Helper()
	const base = 500
	// Each pair is "kNNN=" plus its value, joined by "&".
	count := (n + 1) / (5 + base + 1)
	lens := make([]int, count)
	total := count*(5+base) + count - 1
	for i := range lens {
		lens[i] = base
	}
	extra := n - total
	for i := 0; extra > 0 && i < count; i++ {
		add := min(extra, MaxRenderValueBytes-base)
		lens[i] += add
		extra -= add
	}
	if extra != 0 || count > MaxRenderLeaves {
		t.Fatalf("cannot build a %d byte query (extra %d, %d pairs)", n, extra, count)
	}
	pairs := make([]string, count)
	for i := range pairs {
		pairs[i] = fmt.Sprintf("k%03d=%s", i, strings.Repeat("v", lens[i]))
	}
	q := strings.Join(pairs, "&")
	if len(q) != n {
		t.Fatalf("built %d bytes, want %d", len(q), n)
	}
	return q
}

// A query of exactly MaxRenderBytes is not cut off by the query cap. It goes
// on to the rendering cap, which refuses it as too large; one byte more is
// refused up front as a long value.
func TestRenderQueryCapIsInclusive(t *testing.T) {
	t.Parallel()
	_, err := Render(renderInput("/containers/create", queryOfLen(t, MaxRenderBytes), ""))
	if got := refusalReason(t, err); got != ReasonTooLarge {
		t.Fatalf("query at the cap refused with %s, want %s", got, ReasonTooLarge)
	}
	_, err = Render(renderInput("/containers/create", queryOfLen(t, MaxRenderBytes+1), ""))
	if got := refusalReason(t, err); got != ReasonValueTooLong {
		t.Fatalf("query over the cap refused with %s, want %s", got, ReasonValueTooLong)
	}
}

// A rendering of exactly MaxRenderBytes is accepted and one byte more is not.
func TestRenderTotalSizeCapIsInclusive(t *testing.T) {
	t.Parallel()
	body := func(leaves int, last int) string {
		var b strings.Builder
		b.WriteString("{")
		for i := 0; i < leaves; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `"k%03d":"%s"`, i, strings.Repeat("x", 400))
		}
		fmt.Fprintf(&b, `,"zlast":"%s"}`, strings.Repeat("y", last))
		return b.String()
	}
	leaves := 0
	for {
		if _, err := Render(renderInput("/containers/create", "", body(leaves+1, 1))); err != nil {
			break
		}
		leaves++
		if leaves > MaxRenderLeaves-2 {
			t.Fatal("did not reach the rendering cap before the leaf cap")
		}
	}
	exact := -1
	for last := 1; last <= MaxRenderValueBytes; last++ {
		got, err := Render(renderInput("/containers/create", "", body(leaves, last)))
		if err != nil {
			break
		}
		if len(got.Text) == MaxRenderBytes {
			exact = last
			break
		}
	}
	if exact < 0 {
		t.Fatal("could not build a rendering of exactly MaxRenderBytes")
	}
	_, err := Render(renderInput("/containers/create", "", body(leaves, exact+1)))
	if got := refusalReason(t, err); got != ReasonTooLarge {
		t.Fatalf("one byte over the cap refused with %s, want %s", got, ReasonTooLarge)
	}
}

func TestRenderUnusualHeaderCapIsInclusive(t *testing.T) {
	t.Parallel()
	withHeaders := func(n int) RenderInput {
		in := renderInput("/containers/create", "", "")
		in.Header = http.Header{}
		for i := 0; i < n; i++ {
			in.Header.Set(fmt.Sprintf("X-H%03d", i), "v")
		}
		return in
	}
	if _, err := Render(withHeaders(MaxRenderLeaves)); err != nil {
		t.Fatalf("%d unusual headers refused: %v", MaxRenderLeaves, err)
	}
	_, err := Render(withHeaders(MaxRenderLeaves + 1))
	if got := refusalReason(t, err); got != ReasonTooManyLeaves {
		t.Fatalf("one header over the cap refused with %s, want %s", got, ReasonTooManyLeaves)
	}
}

func TestRenderBodyByteCapIsInclusive(t *testing.T) {
	t.Parallel()
	pad := func(n int) string { return "{}" + strings.Repeat(" ", n-2) }
	if _, err := Render(renderInput("/containers/create", "", pad(maxRenderBodyBytes))); err != nil {
		t.Fatalf("a body of exactly %d bytes was refused: %v", maxRenderBodyBytes, err)
	}
	_, err := Render(renderInput("/containers/create", "", pad(maxRenderBodyBytes+1)))
	if got := refusalReason(t, err); got != ReasonBodyTooLarge {
		t.Fatalf("a body one byte over refused with %s, want %s", got, ReasonBodyTooLarge)
	}
}

// Nested objects count toward the depth cap the same as nested arrays.
func TestRenderObjectDepthCap(t *testing.T) {
	t.Parallel()
	nest := func(n int) string {
		return strings.Repeat(`{"a":`, n) + "1" + strings.Repeat("}", n)
	}
	if _, err := Render(renderInput("/containers/create", "", nest(maxRenderDepth))); err != nil {
		t.Fatalf("objects nested %d deep refused: %v", maxRenderDepth, err)
	}
	_, err := Render(renderInput("/containers/create", "", nest(maxRenderDepth+1)))
	if got := refusalReason(t, err); got != ReasonTooDeep {
		t.Fatalf("objects nested %d deep refused with %s, want %s", maxRenderDepth+1, got, ReasonTooDeep)
	}
}

// An env map hides every string value, and the zero-valued count follows the
// original value: an empty one counts as zero, a set one does not.
func TestRenderEnvMapZeroFollowsTheOriginalValue(t *testing.T) {
	t.Parallel()
	_, text := renderText(t, "/containers/create", `{"Env":{"SET":"hunter2"}}`)
	if strings.Contains(text, "hunter2") {
		t.Fatalf("env value leaked:\n%s", text)
	}
	if !strings.Contains(text, "leaves: 1 listed, 0 zero-valued") {
		t.Fatalf("a set env value counted as zero-valued:\n%s", text)
	}
	_, text = renderText(t, "/containers/create", `{"Env":{"EMPTY":""}}`)
	if !strings.Contains(text, "leaves: 1 listed, 1 zero-valued") {
		t.Fatalf("an empty env value was not counted as zero-valued:\n%s", text)
	}
}

func TestIsPlainKeyBoundaries(t *testing.T) {
	t.Parallel()
	for _, k := range []string{"a", "z", "A", "Z", "0", "9", "_", "aZ09_"} {
		if !isPlainKey(k) {
			t.Errorf("isPlainKey(%q) = false, want true", k)
		}
	}
	for _, k := range []string{"", "`", "{", "@", "[", "/", ":", "-", " ", "é"} {
		if isPlainKey(k) {
			t.Errorf("isPlainKey(%q) = true, want false", k)
		}
	}
}

func TestNumberIsZeroNineIsNotZero(t *testing.T) {
	t.Parallel()
	for lit, want := range map[string]bool{"9": false, "0.9": false, "-9": false, "9e0": false, "0": true} {
		if got := numberIsZero(lit); got != want {
			t.Errorf("numberIsZero(%q) = %v, want %v", lit, got, want)
		}
	}
}

func flagDetail(flags []Flag, code string) (string, bool) {
	for _, f := range flags {
		if f.Code == code {
			return f.Detail, true
		}
	}
	return "", false
}

// A limit of exactly zero is no limit.
func TestContainerCreateZeroLimitsAreUnlimited(t *testing.T) {
	t.Parallel()
	got, _ := renderText(t, "/v1.45/containers/create", `{"HostConfig":{"Memory":0,"PidsLimit":0}}`)
	if !hasFlag(got.Flags, FlagMemoryUnlimited) {
		t.Error("Memory 0 was not flagged as unlimited")
	}
	if !hasFlag(got.Flags, FlagPidsUnlimited) {
		t.Error("PidsLimit 0 was not flagged as unlimited")
	}
	got, _ = renderText(t, "/v1.45/containers/create", `{"HostConfig":{"Memory":1,"PidsLimit":1}}`)
	if hasFlag(got.Flags, FlagMemoryUnlimited) || hasFlag(got.Flags, FlagPidsUnlimited) {
		t.Error("a limit of 1 was flagged as unlimited")
	}
}

// A local-driver volume turns into a host bind only through o=bind/rbind or a
// device option; other options leave it a plain volume.
func TestLocalDriverVolumeBindOptions(t *testing.T) {
	t.Parallel()
	mount := func(opts string) string {
		return `{"HostConfig":{"Memory":1,"PidsLimit":5,"Mounts":[{"Type":"volume","Source":"v","Target":"/t","VolumeOptions":{"DriverConfig":{"Name":"local","Options":` + opts + `}}}]}}`
	}
	tests := []struct {
		name     string
		opts     string
		wantBind bool
	}{
		{"bind", `{"o":"bind"}`, true},
		{"rbind", `{"o":"rbind"}`, true},
		{"bind among others", `{"o":"ro, bind"}`, true},
		{"unrelated option", `{"o":"size=1m"}`, false},
		{"no option", `{}`, false},
		{"device only", `{"device":"/srv/data"}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, _ := renderText(t, "/v1.45/containers/create", mount(tt.opts))
			if bind := hasFlag(got.Flags, FlagBindMount); bind != tt.wantBind {
				t.Fatalf("bind flag = %v, want %v (flags %v)", bind, tt.wantBind, got.Flags)
			}
			if vol := hasFlag(got.Flags, FlagVolumeMount); vol == tt.wantBind {
				t.Fatalf("volume flag = %v with bind flag %v", vol, tt.wantBind)
			}
		})
	}
}

// A port with no host bindings lists as the bare port.
func TestPublishedPortWithoutBindingsHasNoVia(t *testing.T) {
	t.Parallel()
	got, _ := renderText(t, "/v1.45/containers/create", `{"HostConfig":{"Memory":1,"PidsLimit":5,"PortBindings":{"80/tcp":[]}}}`)
	detail, ok := flagDetail(got.Flags, FlagPublishedPorts)
	if !ok {
		t.Fatal("no published ports flag")
	}
	if detail != `"80/tcp"` {
		t.Fatalf("detail = %q, want the bare port", detail)
	}
}

func TestNumberFieldHandling(t *testing.T) {
	t.Parallel()
	obj := func(n string) *jsonObject {
		return &jsonObject{keys: []string{"N"}, vals: []any{json.Number(n)}}
	}
	if got := numberField(obj("0"), "N"); got != 0 {
		t.Errorf("numberField(0) = %v, want 0", got)
	}
	if got := numberField(obj("7"), "N"); got != 7 {
		t.Errorf("numberField(7) = %v, want 7", got)
	}
	// A literal that does not parse is treated as large and positive.
	if got := numberField(obj("not-a-number"), "N"); got <= 0 {
		t.Errorf("numberField(unparseable) = %v, want positive", got)
	}
	if got := numberField(obj("1e999"), "N"); got <= 0 {
		t.Errorf("numberField(1e999) = %v, want positive", got)
	}
}
