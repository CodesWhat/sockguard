package config

// Closed value sets for enum-like config strings. Validation and the published
// JSON Schema both read these, so the two cannot drift apart.
var (
	logLevels       = []string{"debug", "info", "warn", "error"}
	logFormats      = []string{"json", "text"}
	denyVerbosities = []string{"minimal", "code", "verbose"}
	ruleActions     = []string{"allow", "deny", RuleActionHold}
	imageTrustModes = []string{"off", "warn", "enforce"}
)
