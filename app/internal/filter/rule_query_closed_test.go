package filter

import (
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestRuleQueryKeysMatching(t *testing.T) {
	t.Parallel()

	compile := func(t *testing.T, rules ...Rule) []*CompiledRule {
		t.Helper()
		compiled := make([]*CompiledRule, 0, len(rules))
		for i, rule := range rules {
			rule.Index = i
			cr, err := CompileRule(rule)
			if err != nil {
				t.Fatalf("CompileRule(%d): %v", i, err)
			}
			compiled = append(compiled, cr)
		}
		return compiled
	}
	allow := func(query map[string][]string, keys []string) Rule {
		return Rule{Methods: []string{"POST"}, Pattern: "/x", Action: ActionAllow, Query: query, QueryKeys: keys}
	}
	signal := map[string][]string{"signal": {"USR1"}}

	tests := []struct {
		name  string
		query map[string][]string
		keys  []string
		raw   string
		match bool
	}{
		{name: "unset ignores unlisted", raw: "a=1&b=2", match: true},
		{name: "unset ignores an unparseable query", raw: "%zz", match: true},
		{name: "unset with query ignores unlisted", query: signal, raw: "signal=USR1&all=1", match: true},
		{name: "empty list, no query", keys: []string{}, match: true},
		{name: "empty list, trailing ampersand", keys: []string{}, raw: "&", match: true},
		{name: "empty list refuses any key", keys: []string{}, raw: "a=1"},
		{name: "empty list refuses a bare key", keys: []string{}, raw: "a"},
		{name: "empty list refuses an empty key", keys: []string{}, raw: "=x"},
		{name: "listed key", keys: []string{"all", "limit"}, raw: "all=1", match: true},
		{name: "listed keys need not be present", keys: []string{"all", "limit"}, match: true},
		{name: "one unlisted key among listed", keys: []string{"all"}, raw: "all=1&size=1"},
		{name: "repeats of a listed key", keys: []string{"all"}, raw: "all=1&all=0", match: true},
		{name: "names are case sensitive", keys: []string{"all"}, raw: "All=1"},
		{name: "names compare after decoding", keys: []string{"all"}, raw: "%61ll=1", match: true},
		{name: "decoded name that is unlisted", keys: []string{"all"}, raw: "all%20=1"},
		{name: "plus decodes to a space", keys: []string{"a b"}, raw: "a+b=1", match: true},
		{name: "bad percent encoding", keys: []string{"all"}, raw: "all=%zz"},
		{name: "semicolon separator", keys: []string{"all"}, raw: "all=1;x=2"},
		{name: "empty list with an unparseable query", keys: []string{}, raw: "%zz"},
		{name: "query key counts as listed", query: signal, keys: []string{}, raw: "signal=USR1", match: true},
		{name: "query still requires its key", query: signal, keys: []string{}},
		{name: "query still checks the value", query: signal, keys: []string{}, raw: "signal=KILL"},
		{name: "query plus an unlisted key", query: signal, keys: []string{}, raw: "signal=USR1&all=1"},
		{name: "query plus a listed key", query: signal, keys: []string{"all"}, raw: "signal=USR1&all=1", match: true},
		{name: "other spelling of a query key is unlisted", query: signal, keys: []string{}, raw: "signal=USR1&Signal=USR1"},
		{name: "name in both", query: signal, keys: []string{"signal"}, raw: "signal=USR1", match: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rules := compile(t, allow(tt.query, tt.keys))
			_, index, _ := Evaluate(rules, &http.Request{Method: "POST", URL: &url.URL{Path: "/x", RawQuery: tt.raw}})
			if got := index == 0; got != tt.match {
				t.Fatalf("query %q: matched = %v, want %v", tt.raw, got, tt.match)
			}
		})
	}

	t.Run("falls through to a later rule", func(t *testing.T) {
		t.Parallel()
		rules := compile(t,
			allow(nil, []string{}),
			allow(nil, []string{"all"}),
			Rule{Methods: []string{"*"}, Pattern: "/**", Action: ActionDeny},
		)
		for raw, want := range map[string]int{"": 0, "all=1": 1, "size=1": 2} {
			_, index, _ := Evaluate(rules, &http.Request{Method: "POST", URL: &url.URL{Path: "/x", RawQuery: raw}})
			if index != want {
				t.Errorf("query %q: rule %d, want %d", raw, index, want)
			}
		}
	})

	t.Run("static analyses read it as reachable", func(t *testing.T) {
		t.Parallel()
		rules := compile(t, allow(nil, []string{}))
		action, index, _ := EvaluateStatic(rules, &http.Request{Method: "POST", URL: &url.URL{Path: "/x"}})
		if action != ActionAllow || index != 0 || !rules[0].HasQuery() {
			t.Fatalf("action %s index %d HasQuery %v", action, index, rules[0].HasQuery())
		}
	})

	t.Run("compiled rule does not alias the caller's list", func(t *testing.T) {
		t.Parallel()
		keys := []string{"all"}
		rules := compile(t, allow(nil, keys))
		keys[0] = "size"
		_, index, _ := Evaluate(rules, &http.Request{Method: "POST", URL: &url.URL{Path: "/x", RawQuery: "size=1"}})
		if index != -1 {
			t.Fatalf("index = %d, want -1", index)
		}
	})
}

func TestRuleQueryKeysCompileRefusals(t *testing.T) {
	t.Parallel()

	signal := map[string][]string{"signal": {"USR1"}}
	tests := []struct {
		name string
		rule Rule
		want string
	}{
		{name: "deny", rule: Rule{Action: ActionDeny, QueryKeys: []string{}}, want: "put it on the allow rule"},
		{name: "hold", rule: Rule{Action: ActionDeny, Hold: true, QueryKeys: []string{"a"}}, want: "put it on the allow rule"},
		{name: "empty name", rule: Rule{Action: ActionAllow, QueryKeys: []string{""}}, want: "must not be empty"},
		{name: "control character", rule: Rule{Action: ActionAllow, QueryKeys: []string{"a\n"}}, want: "control characters"},
		{name: "wildcard", rule: Rule{Action: ActionAllow, QueryKeys: []string{"filter*"}}, want: "names are literal"},
		{name: "duplicate", rule: Rule{Action: ActionAllow, QueryKeys: []string{"a", "b", "a"}}, want: "listed twice"},
		{name: "case duplicate", rule: Rule{Action: ActionAllow, QueryKeys: []string{"all", "All"}}, want: "differ only in letter case"},
		{name: "case variant of a query key", rule: Rule{Action: ActionAllow, Query: signal, QueryKeys: []string{"Signal"}}, want: "differ only in letter case"},
		{name: "same name as a query key", rule: Rule{Action: ActionAllow, Query: signal, QueryKeys: []string{"signal"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.rule.Methods, tt.rule.Pattern = []string{"*"}, "/x"
			_, err := CompileRule(tt.rule)
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("CompileRule: %v", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestQueryKeyRejections(t *testing.T) {
	t.Parallel()

	var rules []*CompiledRule
	for i, rule := range []Rule{
		{Pattern: "/x", Action: ActionAllow, QueryKeys: []string{}},
		{Pattern: "/other", Action: ActionAllow, QueryKeys: []string{}},
		{Pattern: "/x", Action: ActionAllow, QueryKeys: []string{"b"}},
		{Pattern: "/x", Action: ActionAllow},
		{Pattern: "/x", Action: ActionAllow, QueryKeys: []string{}},
	} {
		rule.Methods, rule.Index = []string{"GET"}, i
		cr, err := CompileRule(rule)
		if err != nil {
			t.Fatalf("CompileRule: %v", err)
		}
		rules = append(rules, cr)
	}
	req := func(raw string) *http.Request {
		return &http.Request{Method: "GET", URL: &url.URL{Path: "/x", RawQuery: raw}}
	}

	got := QueryKeyRejections(rules, req("c=1&a=1"), 3)
	want := []QueryKeyRejection{{Index: 0, Keys: []string{"a", "c"}}, {Index: 2, Keys: []string{"a", "c"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rejections = %+v, want %+v", got, want)
	}
	got = QueryKeyRejections(rules[:1], req("%zz"), -1)
	want = []QueryKeyRejection{{Index: 0, ParseError: true}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rejections = %+v, want %+v", got, want)
	}
	if got := QueryKeyRejections(rules, req(""), 0); got != nil {
		t.Fatalf("rejections = %+v, want none", got)
	}
}
