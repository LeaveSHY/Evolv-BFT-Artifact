package bootstrap

import (
	"encoding/hex"
	"testing"
)

func TestBuildGBCCommitteeRequiresExplicitCertifiedRecord(t *testing.T) {
	manifest := &GenesisManifest{Version: 1, Nodes: []ManifestNode{{ID: 10}, {ID: 11}, {ID: 12}, {ID: 13}}}
	if _, err := manifest.BuildGBCCommittee(); err == nil {
		t.Fatal("a missing genesis GBC committee must fail closed")
	}
}

func TestBuildGBCCommitteeValidatesMembershipAndDigestShape(t *testing.T) {
	manifest := &GenesisManifest{
		Version: 1,
		Nodes:   []ManifestNode{{ID: 10}, {ID: 11}, {ID: 12}, {ID: 13}},
		GBCCommittee: &GBCCommitteeManifest{
			Version:          0,
			MemberIDs:        []uint64{10, 11, 12, 13},
			Faults:           1,
			GenesisDigestHex: hex.EncodeToString(canonicalGBCDigest([]uint64{10, 11, 12, 13}, 1)),
		},
	}
	committee, err := manifest.BuildGBCCommittee()
	if err != nil {
		t.Fatalf("valid explicit committee rejected: %v", err)
	}
	if len(committee.MemberIDs) != 4 || committee.Faults != 1 {
		t.Fatalf("unexpected committee record: %+v", committee)
	}
	committee.GenesisDigestHex = "00"
	manifest.GBCCommittee = committee
	if _, err := manifest.BuildGBCCommittee(); err == nil {
		t.Fatal("short genesis digest must be rejected")
	}
}

func TestBuildGBCCommitteeRejectsUnknownMemberAndDuplicate(t *testing.T) {
	base := &GenesisManifest{
		Version: 1,
		Nodes:   []ManifestNode{{ID: 10}, {ID: 11}, {ID: 12}, {ID: 13}},
		GBCCommittee: &GBCCommitteeManifest{
			Version:          0,
			MemberIDs:        []uint64{10, 11, 12, 13},
			Faults:           1,
			GenesisDigestHex: hex.EncodeToString(canonicalGBCDigest([]uint64{10, 11, 12, 13}, 1)),
		},
	}
	for name, ids := range map[string][]uint64{
		"unknown":   {10, 11, 12, 99},
		"duplicate": {10, 11, 12, 12},
	} {
		t.Run(name, func(t *testing.T) {
			copyManifest := *base
			committee := *base.GBCCommittee
			committee.MemberIDs = ids
			copyManifest.GBCCommittee = &committee
			if _, err := copyManifest.BuildGBCCommittee(); err == nil {
				t.Fatalf("%s committee should be rejected", name)
			}
		})
	}
}
