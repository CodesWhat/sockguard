package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
)

// seenPlaceholder stands for the render digest of the fixture's ask in a
// seed, which cannot be spelled out before the ask exists.
const seenPlaceholder = "@SEEN@"

// FuzzAdminApprovalsRequest posts arbitrary bodies to the decision endpoint.
// The invariants: the handler never panics, answers only with the documented
// statuses, never decides on a body that a strict decode of the documented
// shape refuses, never approves without the real render digest, and leaves
// the ask pending whenever it does not answer 200.
func FuzzAdminApprovalsRequest(f *testing.F) {
	for _, s := range []string{
		`{"decision":"approve","seen":"@SEEN@","note":"ok"}`,
		`{"decision":"deny"}`,
		`{"decision":"approve","seen":"@SEEN@","remember":true}`,
		`{"decision":"approve","seen":"wrong"}`,
		`{"decision":"approve"}`,
		`{"decision":"Approve","seen":"@SEEN@"}`,
		`{"decision":"approve","seen":"@SEEN@","extra":1}`,
		`{"decision":"approve","seen":"@SEEN@"} {"decision":"deny"}`,
		`{"decision":"approve","seen":"@SEEN@"}garbage`,
		`{"decision":"deny","note":"a\u0000b"}`,
		`{"decision":"deny","note":"` + strings.Repeat("n", 300) + `"}`,
		`{"decision":"deny","DECISION":"approve"}`,
		`{"decision":["approve"]}`,
		`{"decision":null,"seen":null,"note":null,"remember":null}`,
		`[]`, `null`, ``, `{`, `"approve"`, "\xff\xfe",
	} {
		f.Add([]byte(s), "application/json")
	}
	f.Add([]byte(`{"decision":"deny"}`), "text/plain")
	f.Add([]byte(`{"decision":"deny"}`), "application/json; charset=utf-8")
	f.Add([]byte(`{"decision":"deny"}`), "")

	f.Fuzz(func(t *testing.T, raw []byte, contentType string) {
		fx := newApprovalsFixture(t)
		e := fx.ask(t)
		body := bytes.ReplaceAll(raw, []byte(seenPlaceholder), []byte(e.RenderSHA256))

		rec := fx.do(http.MethodPost, "/admin/approvals/"+e.ID, "", withHeader("Content-Type", contentType), func(r *http.Request) {
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		})

		// An independent strict decode of the documented shape.
		var want decisionRequest
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		strictErr := dec.Decode(&want)
		if strictErr == nil {
			if _, err := dec.Token(); !errors.Is(err, io.EOF) {
				strictErr = errors.New("expected EOF after decision")
			}
		}

		got, err := fx.reg.Get(e.ID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}

		switch rec.Code {
		case http.StatusOK:
			if strictErr != nil {
				t.Fatalf("decided on a body the strict decode refuses (%v): %q", strictErr, body)
			}
			if want.Decision != "approve" && want.Decision != "deny" {
				t.Fatalf("decided with decision %q", want.Decision)
			}
			if len(want.Note) > approvals.MaxNoteBytes || !utf8.ValidString(want.Note) || strings.ContainsFunc(want.Note, func(r rune) bool { return r < 0x20 || (r >= 0x7f && r < 0xa0) }) {
				t.Fatalf("decided with a bad note %q", want.Note)
			}
			if want.Decision == "approve" {
				if want.Seen != e.RenderSHA256 || got.State != approvals.StateApproved {
					t.Fatalf("approve answered 200 with seen %q, state %q", want.Seen, got.State)
				}
			} else if got.State != approvals.StateDenied {
				t.Fatalf("deny answered 200 but state is %q", got.State)
			}
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity, http.StatusConflict:
			if got.State != approvals.StatePending {
				t.Fatalf("status %d but the ask moved to %q", rec.Code, got.State)
			}
		default:
			t.Fatalf("unexpected status %d: %s", rec.Code, rec.Body.String())
		}
		if rec.Code != http.StatusOK && got.State == approvals.StateApproved {
			t.Fatalf("approved on status %d", rec.Code)
		}
	})
}
