package hotstuff

import (
	"path/filepath"
	"testing"
)

// This catches a platform branch that reports a successful startup-decision
// durability cut without opening or flushing the parent directory.  A missing
// directory is a deterministic real-I/O failure on every supported platform;
// it must never be converted into success before a voting permit is minted.
func TestStartupDecisionDirectorySyncFailsClosedWhenDirectoryIsMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if err := syncStartupDecisionDirectory(missing); err == nil {
		t.Fatal("startup decision directory sync reported success for a missing directory")
	}
}

func TestConsensusJournalDirectorySyncsFailClosedWhenDirectoryIsMissing(t *testing.T) {
	tests := []struct {
		name string
		sync func(string) error
	}{
		{name: "executor receipt", sync: syncExecutorReceiptDirectory},
		{name: "global orderer", sync: syncGlobalOrdererDirectory},
		{name: "consensus safety", sync: syncConsensusSafetyDirectory},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			missing := filepath.Join(t.TempDir(), "missing")
			if err := test.sync(missing); err == nil {
				t.Fatalf("%s directory sync reported success for a missing directory", test.name)
			}
		})
	}
}
