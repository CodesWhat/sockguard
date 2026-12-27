package approvals

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestOverLimitForwardDigestIsItsOwnDomain(t *testing.T) {
	body := []byte(`{"Image":"x"}`)
	over := OverLimitForwardDigest("POST", "/containers/create", "name=a", body)
	if over == ForwardDigest("POST", "/containers/create", "name=a", body) {
		t.Fatal("an over-limit request hashes like an ordinary one")
	}
	if over != OverLimitForwardDigest("POST", "/containers/create", "name=a", body) {
		t.Fatal("the digest is not stable")
	}
	if over == OverLimitForwardDigest("POST", "/containers/create", "name=a", []byte(`{"Image":"y"}`)) {
		t.Fatal("the digest does not bind the body")
	}
}

func TestRenderOverLimit(t *testing.T) {
	input := func(over *OverLimit) RenderInput {
		return RenderInput{Rule: 1, Method: "POST", Path: "/containers/create", Body: []byte(`{"Image":"x"}`), OverLimit: over}
	}
	over := &OverLimit{
		Refusal: "denied: \x1b[31m\n--- leaves ---",
		Limits: []Limit{
			{Key: "allowed_capabilities", Entries: []string{"NET_ADMIN", "SYS_\u202eNICE"}},
			{Key: "max_memory_swap_bytes", Requested: 3000, Normal: 2000, Allowed: 8000, DefaultSwap: true},
			{Key: "max_pids", Requested: 900, Normal: 100, Allowed: 1000},
		},
	}
	got, err := Render(input(over))
	if err != nil {
		t.Fatal(err)
	}
	summary := string(Summary(got.Text))
	for _, want := range []string{
		"over limit: the normal limits refuse this request\n",
		"  refused: \"denied: \\x1b[31m\\n--- leaves ---\"\n",
		"  past the normal limits:\n",
		"    allowed_capabilities: requests \"NET_ADMIN\", \"SYS_\\u202eNICE\", not in the normal list\n",
		"    max_memory_swap_bytes: requests no swap value, so memory plus swap is twice the memory limit, 3000, normal limit 2000, this rule allows 8000\n",
		"    max_pids: requests 900, normal limit 100, this rule allows 1000\n",
		"  - over_limit: ",
	} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary is missing %q:\n%s", want, summary)
		}
	}
	if !slices.ContainsFunc(got.Flags, func(f Flag) bool { return f.Code == FlagOverLimit }) {
		t.Errorf("flags = %+v", got.Flags)
	}

	plain, err := Render(input(nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain.Text), "over limit") || plain.Digest() == got.Digest() {
		t.Error("an ordinary rendering carries the over_limit section")
	}

	// The section is held to the same bounds as the rest.
	long := strings.Repeat("x", MaxRenderValueBytes+1)
	for name, over := range map[string]*OverLimit{
		"refusal": {Refusal: long},
		"entry":   {Limits: []Limit{{Key: "allowed_images", Entries: []string{long}}}},
		"total":   {Limits: []Limit{{Key: "allowed_images", Entries: slices.Repeat([]string{strings.Repeat("x", 500)}, 80)}}},
	} {
		if _, err := Render(input(over)); !errors.Is(err, ErrNotRenderable) {
			t.Errorf("%s: Render() = %v, want ErrNotRenderable", name, err)
		}
	}
}
