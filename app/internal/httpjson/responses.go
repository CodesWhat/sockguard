package httpjson

// ErrorResponse is the JSON body returned by HTTP handlers for generic client-facing errors.
//
// ReasonCode, when set, is the same stable code the access and audit logs
// record for the request, so a client can correlate a refusal with a log line.
type ErrorResponse struct {
	Message    string `json:"message"`
	ReasonCode string `json:"reason_code,omitempty"`
}
