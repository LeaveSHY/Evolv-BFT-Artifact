package gbc

import (
	"crypto/sha256"
	"reflect"
	"testing"

	"evolvbft/evolvbft/types"
)

// A recovered target's old-domain witness must be authenticated while the
// predecessor key is still InstalledVoting.  This is an integration guard for
// the live staging order: moving the recovery transition ahead of the quorum
// check would turn the same malformed certificate into a partial lifecycle
// mutation.
func TestLiveRotationRejectsRecoveredWitnessBeforeLifecycleMutation(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	record := fixture.record
	record.StateSyncCertificates = append([]types.StateSyncCertificate(nil), fixture.record.StateSyncCertificates...)
	record.EpochKeyCertificates = append([]types.EpochKeyCertificate(nil), fixture.record.EpochKeyCertificates...)

	certificate, err := record.StateSyncCertificates[0].V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	certificate = cloneG1AStateSyncCertificateV2(t, certificate)
	certificate.Signatures[0].Signature = append([]byte(nil), certificate.Signatures[0].Signature...)
	certificate.Signatures[0].Signature[0] ^= 1
	mutatedCertificate := types.StateSyncCertificate{V2: &certificate}
	record.StateSyncCertificates[0] = mutatedCertificate

	stateSyncDigest := types.StateSyncCertificateDigest(mutatedCertificate)
	epochKey := record.EpochKeyCertificates[0]
	epochKey.StateSyncDigest = append([]byte(nil), stateSyncDigest[:]...)
	if err := types.SignEpochKeyCertificate(&epochKey, fixture.authorityPrivate); err != nil {
		t.Fatal(err)
	}

	oldPublicKey, _, ok := fixture.registry.ResolvePublicKey(0, fixture.oldDomain)
	if !ok {
		t.Fatal("fixture has no recovered target predecessor key")
	}
	oldKeyDigest := sha256.Sum256(oldPublicKey)
	newKeyDigest := sha256.Sum256(fixture.newPublicKeys[0])
	recovery := types.RecoveryCertificate{
		IdentityID:            0,
		OldDomain:             fixture.oldDomain,
		NewDomain:             fixture.newDomain,
		StateSyncDigest:       append([]byte(nil), stateSyncDigest[:]...),
		OldKeyDigest:          oldKeyDigest[:],
		NewKeyDigest:          newKeyDigest[:],
		AuthorizationQCDigest: append([]byte(nil), epochKey.AuthorizationQCDigest...),
		GBCDigest:             append([]byte(nil), epochKey.GBCDigest...),
		RecoveryNonce:         append([]byte(nil), epochKey.RecoveryNonce...),
		IssuerKeyID:           epochKey.IssuerKeyID,
	}
	if err := types.SignRecoveryCertificate(&recovery, fixture.authorityPrivate); err != nil {
		t.Fatal(err)
	}
	recoveryDigest := types.RecoveryCertificateDigest(recovery)
	epochKey.RecoveryDigest = append([]byte(nil), recoveryDigest[:]...)
	if err := types.SignEpochKeyCertificate(&epochKey, fixture.authorityPrivate); err != nil {
		t.Fatal(err)
	}
	record.EpochKeyCertificates[0] = epochKey
	record.RecoveryCertificates = []types.RecoveryCertificate{recovery}
	entry := fixture.entryForRotationRecord(t, record, false)

	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		context, ok := fixture.contexts[query.TargetIdentity]
		if !ok {
			t.Fatalf("unexpected authority target %d", query.TargetIdentity)
		}
		return cloneStateSyncAuthorityContext(context), nil
	})
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, NewChannelTransportSet(1, 8)[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	before, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}

	node.mu.Lock()
	err = node.applyCommittedEntryLocked(entry)
	node.mu.Unlock()
	if err == nil {
		t.Fatal("rotation with an invalid recovered old-domain witness was accepted")
	}
	after, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("rejected recovered witness changed the live registry: %v", err)
	}
	if got := fixture.registry.State(0, fixture.oldDomain); got != types.KeyStateInstalledVoting {
		t.Fatalf("recovered target predecessor state=%s, want InstalledVoting", got)
	}
	if fixture.registry.IsExposed(0, fixture.oldDomain) {
		t.Fatal("rejected recovered witness charged predecessor exposure")
	}
	if got := fixture.registry.State(0, fixture.newDomain); got != types.KeyStateUnknown {
		t.Fatalf("rejected recovered witness staged successor state=%s", got)
	}
	if node.log.Height() != 1 || node.committee.Version != fixture.oldCommittee.Version {
		t.Fatalf("rejected recovered witness changed GBC state: height=%d committee=%d", node.log.Height(), node.committee.Version)
	}
}
