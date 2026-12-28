package admin

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/codeswhat/sockguard/v3/app/internal/approvals"
	"github.com/codeswhat/sockguard/v3/app/internal/logging"
)

func TestOverLimitReachesTheAPIAndAuditRecord(t *testing.T) {
	for _, over := range []bool{true, false} {
		entry := approvals.Entry{Info: approvals.Info{Rule: 1, OverLimit: over}}
		encoded, err := json.Marshal(summarize(entry))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(encoded), `"over_limit":true`); got != over {
			t.Errorf("OverLimit=%t: API entry = %s", over, encoded)
		}
		if got := ApprovalAuditRecord(logging.ApprovalStepRequested, entry).OverLimit; got != over {
			t.Errorf("OverLimit=%t: audit record = %t", over, got)
		}
	}
}
