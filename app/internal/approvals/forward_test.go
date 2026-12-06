package approvals

import "testing"

func TestForwardDigestBindsEveryField(t *testing.T) {
	base := ForwardDigest("POST", "/containers/create", "name=a", []byte(`{"Image":"x"}`))
	if again := ForwardDigest("POST", "/containers/create", "name=a", []byte(`{"Image":"x"}`)); again != base {
		t.Fatal("the digest is not deterministic")
	}
	variants := map[string]Digest{
		"method":     ForwardDigest("PUT", "/containers/create", "name=a", []byte(`{"Image":"x"}`)),
		"path":       ForwardDigest("POST", "/containers/creat", "name=a", []byte(`{"Image":"x"}`)),
		"query":      ForwardDigest("POST", "/containers/create", "name=b", []byte(`{"Image":"x"}`)),
		"body":       ForwardDigest("POST", "/containers/create", "name=a", []byte(`{"Image":"y"}`)),
		"boundary":   ForwardDigest("POST", "/containers/create", "name=", []byte(`a{"Image":"x"}`)),
		"empty body": ForwardDigest("POST", "/containers/create", "name=a", nil),
	}
	for name, got := range variants {
		if got == base {
			t.Errorf("changing the %s did not change the digest", name)
		}
	}
}
