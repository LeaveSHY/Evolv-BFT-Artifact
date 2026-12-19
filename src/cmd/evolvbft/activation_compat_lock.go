package main

import "sync"

// installCommittedValidatorSetMu protects the shared activation/ledger
// compatibility boundary.  The legacy installer itself remains test-only, but
// production adaptive budget reads also use this lock and therefore require a
// production declaration when the node binary is built without _test.go files.
var installCommittedValidatorSetMu sync.Mutex
