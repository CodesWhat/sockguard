package contract_test

import (
	"go/ast"
	"go/token"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The exposition format is written by hand, so the metrics are read from its
// format strings: each "# TYPE name type" line, and the sample lines that carry
// the label names.

var (
	typeLine    = regexp.MustCompile(`^# TYPE (sockguard_[a-z0-9_]+) (counter|gauge|histogram)$`)
	sampleStart = regexp.MustCompile(`^sockguard_[a-z0-9_]*($|[{ %])`)
	sampleLine  = regexp.MustCompile(`^(sockguard_[a-z0-9_]+)(?:\{([^{}]*)\})? (?:%[dsv]|1)\n?$`)
	labelPair   = regexp.MustCompile(`^([a-z_]+)=(?:%s|"[a-z_]+")$`)
)

func TestMetrics(t *testing.T) {
	m := load(t)
	kinds := map[string]string{}
	samples := map[string]map[string]bool{} // sample name to label names
	for _, pkg := range m.packages {
		for _, file := range pkg.files {
			ast.Inspect(file, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				value, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatal(err)
				}
				where := m.fset.Position(lit.Pos())
				switch {
				case strings.Contains(value, "# TYPE"):
					match := typeLine.FindStringSubmatch(value)
					if match == nil {
						t.Errorf("%s: the scan can't read this TYPE line: %q", where, value)
						return true
					}
					kinds[match[1]] = match[2]
				case sampleStart.MatchString(value):
					match := sampleLine.FindStringSubmatch(value)
					if match == nil {
						t.Errorf("%s: the scan can't read this sample line: %q", where, value)
						return true
					}
					labels := map[string]bool{}
					if match[2] != "" {
						for pair := range strings.SplitSeq(match[2], ",") {
							label := labelPair.FindStringSubmatch(pair)
							if label == nil {
								t.Errorf("%s: the scan can't read the label %q", where, pair)
								continue
							}
							labels[label[1]] = true
						}
					}
					if have, ok := samples[match[1]]; ok && !maps.Equal(have, labels) {
						t.Errorf("%s: %s is written with two label sets", where, match[1])
					}
					samples[match[1]] = labels
				}
				return true
			})
		}
	}

	var lines []string
	used := map[string]bool{}
	for name, kind := range kinds {
		series := []string{name}
		if kind == "histogram" {
			series = []string{name + "_count", name + "_sum", name + "_bucket"}
		}
		var labels []string
		for i, sample := range series {
			got, ok := samples[sample]
			if !ok {
				t.Errorf("%s has a TYPE line and no %s sample line the scan can read", name, sample)
				continue
			}
			used[sample] = true
			names := slices.Sorted(maps.Keys(got))
			if i == 0 {
				labels = names
				continue
			}
			if sample == name+"_bucket" {
				names = slices.DeleteFunc(names, func(label string) bool { return label == "le" })
			}
			if !slices.Equal(names, labels) {
				t.Errorf("%s has labels %q, %s has %q", series[0], labels, sample, names)
			}
		}
		line := "metric " + name + " " + kind
		if len(labels) > 0 {
			line += " " + strings.Join(labels, ",")
		}
		lines = append(lines, line)
	}
	for sample := range samples {
		if !used[sample] {
			t.Errorf("%s has sample lines and no TYPE line", sample)
		}
	}
	if len(lines) == 0 || kinds["sockguard_http_requests_total"] != "counter" {
		t.Fatal("the scan no longer finds the metrics")
	}
	check(t, lines, "metric")
}
