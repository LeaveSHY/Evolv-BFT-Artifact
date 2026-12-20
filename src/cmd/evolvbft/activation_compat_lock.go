package main

import "sync"

// installCommittedValidatorSetMu protects the shared activation and ledger
// boundary used by the node and its test adapter.
var installCommittedValidatorSetMu sync.Mutex
