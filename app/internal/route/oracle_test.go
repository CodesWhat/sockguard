package route

import (
	"regexp"
	"sort"
	"strings"
)

// oracle is a deliberately naive second implementation of Lookup: one regexp
// per template, tried in a fixed priority. It exists to check the compiled
// matcher against something that shares none of its code.
type oracle struct {
	rows []oracleRow
}

type oracleRow struct {
	id     ID
	method string
	rank   int // 0 exact, 1 fixed, 2 greedy
	re     *regexp.Regexp
}

var paramRE = regexp.MustCompile(`\{[^{}]+\}`)

func newOracle(entries []Entry) *oracle {
	o := &oracle{}
	for i, e := range entries {
		rank := 0
		var sb strings.Builder
		sb.WriteString("^")
		pos := 0
		for _, loc := range paramRE.FindAllStringIndex(e.Pattern, -1) {
			sb.WriteString(regexp.QuoteMeta(e.Pattern[pos:loc[0]]))
			param := e.Pattern[loc[0]:loc[1]]
			if strings.Contains(param, ":.") {
				sb.WriteString("(.+)")
				rank = 2
			} else {
				sb.WriteString("([^/]+)")
				if rank == 0 {
					rank = 1
				}
			}
			pos = loc[1]
		}
		tail := e.Pattern[pos:]
		if rank == 0 && len(tail) > 1 && strings.HasSuffix(tail, "/") {
			// A literal row registered with a trailing slash also answers to the
			// form without it, which is what normalization produces.
			sb.WriteString(regexp.QuoteMeta(strings.TrimSuffix(tail, "/")) + "/?")
		} else {
			sb.WriteString(regexp.QuoteMeta(tail))
		}
		sb.WriteString("$")
		o.rows = append(o.rows, oracleRow{id: ID(i), method: e.Method, rank: rank, re: regexp.MustCompile(sb.String())})
	}
	sort.SliceStable(o.rows, func(i, j int) bool { return o.rows[i].rank < o.rows[j].rank })
	return o
}

// matching returns every row that matches, in priority order, with each
// row's first capture group.
func (o *oracle) matching(method, path string) (ids []ID, names []string) {
	for _, r := range o.rows {
		if r.method != method {
			continue
		}
		sub := r.re.FindStringSubmatch(path)
		if sub == nil {
			continue
		}
		name := ""
		if len(sub) > 1 {
			name = sub[1]
		}
		ids = append(ids, r.id)
		names = append(names, name)
	}
	return ids, names
}

func (o *oracle) lookup(method, path string) (ID, string, bool) {
	ids, names := o.matching(method, path)
	if len(ids) == 0 {
		return 0, "", false
	}
	return ids[0], names[0], true
}
