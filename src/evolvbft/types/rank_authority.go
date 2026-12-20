package types

import (
	"errors"
	"math"
)

var (
	ErrInvalidRankParameters = errors.New("types: numInstances must be non-zero")
	ErrInstanceIDOutOfRange  = errors.New("types: instanceID is outside numInstances")
	ErrRankOverflow          = errors.New("types: global rank overflows uint64")
	ErrRankMismatch          = errors.New("types: global rank does not match its coordinates")
)

// ExpectedGlobalRank is the single rank authority shared by all ordered lanes.
// The instance ID is zero-based. The first data height is one, and the
// rank is localHeight*numInstances + instanceID.
func ExpectedGlobalRank(localHeight uint64, instanceID uint64, numInstances uint64) (uint64, error) {
	if numInstances == 0 {
		return 0, ErrInvalidRankParameters
	}
	if instanceID >= numInstances {
		return 0, ErrInstanceIDOutOfRange
	}
	if localHeight > (math.MaxUint64-instanceID)/numInstances {
		return 0, ErrRankOverflow
	}
	return localHeight*numInstances + instanceID, nil
}

// ValidateGlobalRank rejects malformed coordinates and non-bijective rank
// claims. Callers must use this before accepting a production commit.
func ValidateGlobalRank(rank uint64, localHeight uint64, instanceID uint64, numInstances uint64) error {
	expected, err := ExpectedGlobalRank(localHeight, instanceID, numInstances)
	if err != nil {
		return err
	}
	if rank != expected {
		return ErrRankMismatch
	}
	return nil
}
