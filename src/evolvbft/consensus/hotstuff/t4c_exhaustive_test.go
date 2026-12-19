package hotstuff

import "testing"

// TestT4CExhaustiveRankLaneBijection enumerates every local coordinate in the
// small lane/height universe and every candidate rank in the corresponding
// finite range.  A valid coordinate has exactly one rank; nearby ranks and
// ranks belonging to another height must be rejected for that coordinate.
func TestT4CExhaustiveRankLaneBijection(t *testing.T) {
	const maxHeight uint64 = 16
	positiveCoordinates := 0
	negativeCandidates := 0
	for laneCount := uint64(1); laneCount <= 8; laneCount++ {
		seen := make(map[uint64]struct{}, (maxHeight+1)*laneCount)
		maxRank := maxHeight*laneCount + laneCount - 1
		for lane := uint64(0); lane < laneCount; lane++ {
			state := NewRankState(lane, laneCount)
			for height := uint64(0); height <= maxHeight; height++ {
				rank := state.ExpectedRank(height)
				if _, duplicate := seen[rank]; duplicate {
					t.Fatalf("laneCount=%d coordinate lane=%d height=%d collided at rank=%d", laneCount, lane, height, rank)
				}
				seen[rank] = struct{}{}
				positiveCoordinates++
				if !state.VerifyRank(height, int64(rank)) {
					t.Fatalf("laneCount=%d valid coordinate lane=%d height=%d rank=%d was rejected", laneCount, lane, height, rank)
				}
				for candidate := uint64(0); candidate <= maxRank; candidate++ {
					if candidate == rank {
						continue
					}
					negativeCandidates++
					if state.VerifyRank(height, int64(candidate)) {
						t.Fatalf("laneCount=%d coordinate lane=%d height=%d accepted forged rank=%d want=%d", laneCount, lane, height, candidate, rank)
					}
				}
			}
		}
		wantCoordinates := (maxHeight + 1) * laneCount
		if uint64(len(seen)) != wantCoordinates {
			t.Fatalf("laneCount=%d unique coordinate count=%d want=%d", laneCount, len(seen), wantCoordinates)
		}
	}
	t.Logf("T4-C rank/lane instances: positive_coordinates=%d negative_rank_candidates=%d", positiveCoordinates, negativeCandidates)
}
