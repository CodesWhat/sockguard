package dockerfileinspect

import "testing"

func TestBaseImageRefsRefusesHiddenFrom(t *testing.T) {
	t.Parallel()
	for _, line := range []string{"COPY --x--from=evil.example/x /a /b", "COPY --${E}from=evil.example/x /a /b", "RUN --${E}mount=from=evil.example/x,target=/m true"} {
		if refs, refusal := BaseImageRefs([]byte("FROM alpine\n"+line+"\n"), nil, true); refusal == "" {
			t.Errorf("BaseImageRefs(%q) = %q, want a refusal", line, refs)
		}
	}
	if _, refusal := BaseImageRefs([]byte("FROM --platform=$BUILDPLATFORM alpine\n"), nil, true); refusal != "" {
		t.Errorf("a variable in a flag value was refused: %s", refusal)
	}
}
