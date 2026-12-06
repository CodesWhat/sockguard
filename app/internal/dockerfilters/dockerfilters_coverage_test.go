package dockerfilters

import (
	"strings"
	"testing"
)

func TestDecodeSwarmFalseEntries(t *testing.T) {
	t.Parallel()

	const legacyFalse = `{"label":{"a=b":false}}`
	if _, err := DecodeSwarm(legacyFalse); err == nil || !strings.Contains(err.Error(), "require true values") {
		t.Fatalf("DecodeSwarm(%s) err = %v, want true-values rejection", legacyFalse, err)
	}

	got, err := Decode(legacyFalse)
	if err != nil {
		t.Fatalf("Decode(%s) err = %v", legacyFalse, err)
	}
	if len(got["label"]) != 0 {
		t.Fatalf("Decode dropped-false result = %v, want no label values", got)
	}

	got, err = DecodeSwarm(`{"label":{"a=b":true}}`)
	if err != nil || len(got["label"]) != 1 || got["label"][0] != "a=b" {
		t.Fatalf("DecodeSwarm true entry = %v, %v", got, err)
	}
}
