package main

import (
	"errors"
	"fmt"

	"evolvbft/evolvbft/consensus/hotstuff"
)

// persistAndVerifyCertifiedStartupDecision is the sole release boundary for
// certified startup.  A caller-supplied record is only a candidate: the file
// store must append and reload it before a ready decision can release voting.
// Fenced decisions are persisted for audit/recovery but never verify as a
// permit.  Duplicate records are harmless only when the durable journal
// already contains the exact same record; VerifyReleasePermit remains the
// final authority for the current vector.
func persistAndVerifyCertifiedStartupDecision(store *hotstuff.FileStartupDecisionStore, vector hotstuff.StartupRecoveryVector, decision hotstuff.StartupRecoveryDecision) (bool, error) {
	if store == nil {
		return false, errors.New("certified startup decision store is unavailable")
	}
	if vector.RequireApplication {
		record, err := hotstuff.NewStartupDecisionRecordV2(vector, decision)
		if err != nil {
			return false, fmt.Errorf("build startup decision record: %w", err)
		}
		if err := store.AppendV2(record); err != nil && !errors.Is(err, hotstuff.ErrStartupDecisionDuplicate) {
			return false, fmt.Errorf("append startup decision record: %w", err)
		}
	} else {
		record, err := hotstuff.NewStartupDecisionRecordV1(vector, decision)
		if err != nil {
			return false, fmt.Errorf("build startup decision record: %w", err)
		}
		if err := store.Append(record); err != nil && !errors.Is(err, hotstuff.ErrStartupDecisionDuplicate) {
			return false, fmt.Errorf("append startup decision record: %w", err)
		}
	}
	if !decision.Ready {
		return false, nil
	}
	if decision.RecoveredAck != nil {
		return false, errors.New("startup decision contains a recovered ACK that was not durably appended")
	}
	var verifyErr error
	if vector.RequireApplication {
		verifyErr = store.VerifyReleasePermitV2(vector)
	} else {
		verifyErr = store.VerifyReleasePermit(vector)
	}
	if verifyErr != nil {
		return false, fmt.Errorf("verify durable startup release permit: %w", verifyErr)
	}
	return true, nil
}

// ensureCertifiedStartupFence records the negative startup outcome whenever a
// certified process did not obtain a durable release permit.  This is used on
// construction/recovery error paths that cannot assemble the complete vector;
// a fenced record is still auditable and, importantly, cannot authorize voting.
func ensureCertifiedStartupFence(store *hotstuff.FileStartupDecisionStore, vector hotstuff.StartupRecoveryVector, releaseVerified bool, cause error) error {
	if releaseVerified {
		return nil
	}
	if cause == nil {
		cause = errors.New("certified startup release was not verified")
	}
	decision := hotstuff.StartupRecoveryDecision{
		FenceCode: "startup.unreleased",
		Cause:     cause,
	}
	if _, err := persistAndVerifyCertifiedStartupDecision(store, vector, decision); err != nil {
		return fmt.Errorf("persist certified startup fence: %w", err)
	}
	return nil
}
