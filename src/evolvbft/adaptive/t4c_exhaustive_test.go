package adaptive

import (
	"math/bits"
	"testing"
)

func t4cMembersFromMask(mask uint64, universe int) []uint64 {
	members := make([]uint64, 0, universe)
	for index := 0; index < universe; index++ {
		if mask&(uint64(1)<<index) != 0 {
			members = append(members, uint64(index+1))
		}
	}
	return members
}

// TestT4CExhaustiveIdentityUnionAndDuplicateControls enumerates all pairs of
// six-identity pipeline memberships that satisfy the small f=1 3f+1 bound.
// The global identity set must be a set union, not a sum of local lengths.
func TestT4CExhaustiveIdentityUnionAndDuplicateControls(t *testing.T) {
	const universe = 6
	const localFaultBudget = 1
	const globalFaultBudget = 1
	authority, _ := testDeploymentFaultAuthority(1)
	validMasks := make([]uint64, 0)
	for mask := uint64(0); mask < 1<<universe; mask++ {
		if bits.OnesCount64(mask) >= 3*localFaultBudget+1 {
			validMasks = append(validMasks, mask)
		}
	}

	positiveInstances := 0
	overlapInstances := 0
	for _, leftMask := range validMasks {
		for _, rightMask := range validMasks {
			left := t4cMembersFromMask(leftMask, universe)
			right := t4cMembersFromMask(rightMask, universe)
			ledger, err := NewDeploymentFaultLedger([]PipelineIdentityRecord{
				{InstanceID: 0, Members: left, Budget: CertifiedFaultBudget{Value: localFaultBudget, Version: 1}},
				{InstanceID: 1, Members: right, Budget: CertifiedFaultBudget{Value: localFaultBudget, Version: 1}},
			}, globalFaultBudget, []uint64{101, 102, 103, 104}, 1, 0, authority)
			if err != nil {
				t.Fatalf("valid masks left=%b right=%b rejected: %v", leftMask, rightMask, err)
			}
			positiveInstances++
			wantUnion := bits.OnesCount64(leftMask | rightMask)
			if len(ledger.GlobalReplicaMembers) != wantUnion {
				t.Fatalf("left=%b right=%b global identity count=%d want set-union count=%d members=%v", leftMask, rightMask, len(ledger.GlobalReplicaMembers), wantUnion, ledger.GlobalReplicaMembers)
			}
			if leftMask&rightMask != 0 {
				overlapInstances++
				if len(ledger.GlobalReplicaMembers) >= len(left)+len(right) {
					t.Fatalf("overlap left=%b right=%b was double-counted: global=%v", leftMask, rightMask, ledger.GlobalReplicaMembers)
				}
			}
		}
	}

	// Negative control: every duplicate identity in either pipeline must be a
	// construction-time rejection, even when the other pipeline is valid.
	duplicateControls := 0
	for _, mask := range validMasks {
		members := t4cMembersFromMask(mask, universe)
		duplicate := append(append([]uint64(nil), members...), members[0])
		for instanceID := uint64(0); instanceID < 2; instanceID++ {
			pipelines := []PipelineIdentityRecord{
				{InstanceID: 0, Members: append([]uint64(nil), members...), Budget: CertifiedFaultBudget{Value: localFaultBudget, Version: 1}},
				{InstanceID: 1, Members: append([]uint64(nil), members...), Budget: CertifiedFaultBudget{Value: localFaultBudget, Version: 1}},
			}
			pipelines[instanceID].Members = duplicate
			duplicateControls++
			if _, err := NewDeploymentFaultLedger(pipelines, globalFaultBudget, []uint64{101, 102, 103, 104}, 1, 0, authority); err == nil {
				t.Fatalf("duplicate identity pipeline=%d mask=%b was accepted", instanceID, mask)
			}
		}
	}
	t.Logf("T4-C identity-union instances: valid_pairs=%d overlapping_pairs=%d duplicate_controls=%d", positiveInstances, overlapInstances, duplicateControls)
}
