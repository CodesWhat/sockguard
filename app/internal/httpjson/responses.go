package httpjson

// ErrorResponse is the JSON body returned by HTTP handlers for generic client-facing errors.
//
// ReasonCode, when set, is the same stable code the access and audit logs
// record for the request, so a client can correlate a refusal with a log line.
type ErrorResponse struct {
	// Message is the human-readable refusal, in the field Docker clients read.
	// Its wording isn't stable, so don't match on it.
	Message string `json:"message"`
	// ReasonCode is the stable machine-readable code the access and audit logs
	// record for the same request. It's an open set: new codes get added and
	// there's no central registry, so accept one you don't know. It's absent
	// under the default minimal deny verbosity and on some refusals at every
	// verbosity.
	ReasonCode string `json:"reason_code,omitempty"`
}
