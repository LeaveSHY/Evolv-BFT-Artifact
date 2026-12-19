package hotstuff

import (
	"sync"
	"testing"
)

func TestNodeStateLeaseConcurrentReleaseIsIdempotentAndReacquirable(t *testing.T) {
	dataDir := t.TempDir()
	lease, err := AcquireNodeStateLease(dataDir, 47)
	if err != nil {
		t.Fatal(err)
	}

	const callers = 32
	errs := make(chan error, callers)
	var group sync.WaitGroup
	group.Add(callers)
	for i := 0; i < callers; i++ {
		go func() {
			defer group.Done()
			errs <- lease.Release()
		}()
	}
	group.Wait()
	close(errs)
	for releaseErr := range errs {
		if releaseErr != nil {
			t.Fatalf("concurrent lease release failed: %v", releaseErr)
		}
	}
	if err := lease.Close(); err != nil {
		t.Fatalf("idempotent close after release failed: %v", err)
	}

	reacquired, err := AcquireNodeStateLease(dataDir, 47)
	if err != nil {
		t.Fatal(err)
	}
	if err := reacquired.Release(); err != nil {
		t.Fatal(err)
	}
}
