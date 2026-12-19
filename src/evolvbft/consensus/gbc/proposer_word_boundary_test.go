package gbc

import (
	"math"
	"math/big"
	"testing"
)

func TestProposerSelectionMatchesUnboundedHeightPlusView(t *testing.T) {
	coordinates := []uint64{0, 1, 2, math.MaxInt64, uint64(math.MaxInt64) + 1, math.MaxUint64 - 1, math.MaxUint64}
	for _, members := range []int{4, 5, 7, 10} {
		ids := make([]uint64, members)
		for i := range ids {
			ids[i] = uint64(100 + i)
		}
		for _, height := range coordinates {
			for _, view := range coordinates {
				node := &Node{config: NodeConfig{NumMembers: members, MemberIDs: ids}, currentView: view}
				sum := new(big.Int).Add(new(big.Int).SetUint64(height), new(big.Int).SetUint64(view))
				index := new(big.Int).Mod(sum, big.NewInt(int64(members))).Uint64()
				if got, want := node.proposerForHeight(height), ids[index]; got != want {
					t.Fatalf("members=%d height=%d view=%d: proposer=%d, unbounded arithmetic requires %d", members, height, view, got, want)
				}
			}
		}
	}
}
