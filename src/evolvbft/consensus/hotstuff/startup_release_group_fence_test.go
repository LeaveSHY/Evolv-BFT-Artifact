package hotstuff

import (
	"errors"
	"testing"
)

// A recovery fence must invalidate a plan that was prepared before the
// failure.  Otherwise a delayed caller could consume the old opaque plan and
// reopen a group after the durable state had already required fencing.
func TestCertifiedVotingGroupFenceInvalidatesPreflightPlan(t *testing.T) {
	vector, permit := startupReleasePermitForLanes(t, 1)
	group := NewCertifiedVotingGroup()
	engine := &Engine{
		allowLegacyExperimentKeys: false,
		instanceID:                0,
		numInstances:              1,
		deploymentVersion:         vector.LanePrefixes[0].Domain.DeploymentVersion,
	}
	engine.votingGroup.Store(group)
	engine.FenceVoting()

	plan, err := PreflightCertifiedStartupRelease([]*Engine{engine}, permit)
	if err != nil {
		t.Fatalf("preflight valid strict engine: %v", err)
	}
	group.Fence()
	if err := CommitCertifiedStartupRelease(plan); !errors.Is(err, ErrCertifiedVotingPlanInvalid) {
		t.Fatalf("pre-fence release plan committed after group fence: %v", err)
	}
	if !engine.VotingFenced() {
		t.Fatal("group fence did not keep the strict engine fenced")
	}
}

func TestCertifiedVotingGroupFenceFencesEveryRegisteredLane(t *testing.T) {
	vector, permit := startupReleasePermitForLanes(t, 2)
	group := NewCertifiedVotingGroup()
	first := &Engine{
		allowLegacyExperimentKeys: false,
		instanceID:                0,
		numInstances:              2,
		deploymentVersion:         vector.LanePrefixes[0].Domain.DeploymentVersion,
	}
	second := &Engine{
		allowLegacyExperimentKeys: false,
		instanceID:                1,
		numInstances:              2,
		deploymentVersion:         vector.LanePrefixes[1].Domain.DeploymentVersion,
	}
	first.votingGroup.Store(group)
	second.votingGroup.Store(group)
	first.FenceVoting()
	second.FenceVoting()
	plan, err := PreflightCertifiedStartupRelease([]*Engine{first, second}, permit)
	if err != nil {
		t.Fatalf("preflight valid all-lane release: %v", err)
	}
	if err := CommitCertifiedStartupRelease(plan); err != nil {
		t.Fatalf("commit valid all-lane release: %v", err)
	}
	if first.VotingFenced() || second.VotingFenced() {
		t.Fatal("valid all-lane release left a registered engine fenced")
	}
	group.Fence()
	if !first.VotingFenced() || !second.VotingFenced() {
		t.Fatal("group fence did not fence every registered lane")
	}
}
