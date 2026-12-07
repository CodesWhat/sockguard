package approvals

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Render refuses what it cannot show whole, because an operator must never
// approve a request whose rendering was cut short. Each cap is inclusive: a
// request exactly at the limit renders, one over is refused.
func TestRenderLimitsAreInclusive(t *testing.T) {
	t.Parallel()

	refusedWith := func(t *testing.T, in RenderInput, reason string) {
		t.Helper()
		_, err := Render(in)
		var re *RenderError
		if !errors.As(err, &re) || re.Reason != reason {
			t.Fatalf("Render error = %v, want a %s refusal", err, reason)
		}
	}

	t.Run("query pairs", func(t *testing.T) {
		t.Parallel()
		pairs := make([]string, 0, MaxRenderLeaves)
		for i := 0; i < MaxRenderLeaves; i++ {
			pairs = append(pairs, fmt.Sprintf("k%03d=v", i))
		}
		in := renderInput("/containers/create", strings.Join(pairs, "&"), "")
		if _, err := Render(in); err != nil {
			t.Fatalf("%d query pairs refused: %v", MaxRenderLeaves, err)
		}
		in.RawQuery += "&extra=v"
		refusedWith(t, in, ReasonTooManyLeaves)
	})

	t.Run("query bytes", func(t *testing.T) {
		t.Parallel()
		// Exactly MaxRenderBytes of raw query without tripping the pair, value
		// or rendered-size limits: MaxRenderLeaves pairs, percent-encoded so the
		// decoded rendering stays well under the whole-rendering cap.
		const pairLen = (MaxRenderBytes - (MaxRenderLeaves - 1)) / MaxRenderLeaves
		extra := MaxRenderBytes - (MaxRenderLeaves - 1) - pairLen*MaxRenderLeaves
		pairs := make([]string, 0, MaxRenderLeaves)
		for i := 0; i < MaxRenderLeaves; i++ {
			key := fmt.Sprintf("k%03d=", i)
			n := pairLen - len(key)
			enc := n / 3
			p := key + strings.Repeat("%62", enc) + strings.Repeat("b", n-enc*3)
			if i == MaxRenderLeaves-1 {
				p += strings.Repeat("b", extra)
			}
			pairs = append(pairs, p)
		}
		at := strings.Join(pairs, "&")
		if len(at) != MaxRenderBytes {
			t.Fatalf("query is %d bytes, want %d", len(at), MaxRenderBytes)
		}
		if _, err := Render(renderInput("/containers/create", at, "")); err != nil {
			t.Fatalf("query at the %d byte cap refused: %v", MaxRenderBytes, err)
		}
		refusedWith(t, renderInput("/containers/create", at+"b", ""), ReasonValueTooLong)
	})

	t.Run("body bytes", func(t *testing.T) {
		t.Parallel()
		// A string leaf over MaxRenderValueBytes is refused as a long value, so
		// spread the padding over many small leaves up to the body cap.
		var b strings.Builder
		b.WriteString("[")
		first := true
		for b.Len() < maxRenderBodyBytes {
			if !first {
				b.WriteString(",")
			}
			first = false
			b.WriteString(`"` + strings.Repeat("y", 400) + `"`)
		}
		body := b.String()
		if len(body) <= maxRenderBodyBytes {
			t.Fatalf("setup body is %d bytes, want over the cap", len(body))
		}
		refusedWith(t, renderInput("/containers/create", "", body), ReasonBodyTooLarge)
	})

	t.Run("number length", func(t *testing.T) {
		t.Parallel()
		at := strings.Repeat("1", MaxRenderValueBytes)
		if _, err := Render(renderInput("/containers/create", "", `{"n":`+at+`}`)); err != nil {
			t.Fatalf("number at the cap refused: %v", err)
		}
		refusedWith(t, renderInput("/containers/create", "", `{"n":`+at+`1}`), ReasonValueTooLong)
	})

	t.Run("string length", func(t *testing.T) {
		t.Parallel()
		at := strings.Repeat("s", MaxRenderValueBytes)
		if _, err := Render(renderInput("/containers/create", "", `{"s":"`+at+`"}`)); err != nil {
			t.Fatalf("string at the cap refused: %v", err)
		}
		refusedWith(t, renderInput("/containers/create", "", `{"s":"`+at+`s"}`), ReasonValueTooLong)
	})
}
