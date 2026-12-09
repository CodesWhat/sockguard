package config

// Survivors from the 2026-12-05 gremlins run (tree 99257dd) in this package,
// re-applied by hand to dev/v3.5. 24 of the 29 already die under the current
// tests. The five left cannot change behavior, recorded here.
//
// ---------------------------------------------------------------------------
// Equivalent mutants (unkillable):
//
// load.go CONDITIONALS_BOUNDARY (len(data) > 0, three sites:
// explicitLegacyListenBytes, explicitEndpointConfigBytes, LoadBytes):
//   With >= an empty body runs the parse. viper's ReadConfig and
//   decodeConfigYAML over nothing yield no keys and no error, the same as
//   skipping them. TestBytesReadersTreatAnEmptyDocumentAsNoDocument pins the
//   contract.
//
// rule_query_keys.go rawKey CONDITIONALS_BOUNDARY (key < best):
//   The candidates are the keys of one map, so key == best never happens and
//   < and <= pick the same minimum.
//
// validate.go CONDITIONALS_BOUNDARY (i < len(targets) in the distinct bind
// target check):
//   With <= the outer index reaches len(targets), but the inner loop starts at
//   i+1 and never runs, so targets[i] is never read.
// ---------------------------------------------------------------------------
