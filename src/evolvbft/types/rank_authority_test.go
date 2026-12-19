package types

import (
	"errors"
	"testing"
)

func TestGlobalRankAuthorityValidatesBijectionAndBounds(t *testing.T) {
	got, err := ExpectedGlobalRank(3, 2, 5)
	if err != nil {
		t.Fatalf("valid rank parameters rejected: %v", err)
	}
	if got != 17 {
		t.Fatalf("rank=%d, want 17", got)
	}
	if err := ValidateGlobalRank(got, 3, 2, 5); err != nil {
		t.Fatalf("valid rank rejected: %v", err)
	}

	for _, tc := range []struct {
		name       string
		rank       uint64
		height     uint64
		instanceID uint64
		instances  uint64
		want       error
	}{
		{name: "zero instances", rank: 0, height: 0, instanceID: 0, instances: 0, want: ErrInvalidRankParameters},
		{name: "instance out of range", rank: 0, height: 0, instanceID: 5, instances: 5, want: ErrInstanceIDOutOfRange},
		{name: "rank mismatch", rank: 16, height: 3, instanceID: 2, instances: 5, want: ErrRankMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateGlobalRank(tc.rank, tc.height, tc.instanceID, tc.instances); !errors.Is(err, tc.want) {
				t.Fatalf("err=%v, want errors.Is(..., %v)", err, tc.want)
			}
		})
	}
}

func TestGlobalRankAuthorityRejectsOverflow(t *testing.T) {
	if _, err := ExpectedGlobalRank(^uint64(0), 1, 2); !errors.Is(err, ErrRankOverflow) {
		t.Fatalf("overflow accepted or wrong error: %v", err)
	}
}
