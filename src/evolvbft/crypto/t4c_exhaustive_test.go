package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"testing"

	"evolvbft/evolvbft/types"
)

func t4cPrivateKey(identityID uint64, domain types.SigningDomain, label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(fmt.Sprintf("t4c/%s/%d/%d/%d/%d/%d", label, identityID, domain.DeploymentVersion, domain.ConfigID, domain.Epoch, domain.Lane)))
	return ed25519.NewKeyFromSeed(seed[:])
}

// TestT4CExhaustiveExactDomainExposureAccounting enumerates every pair of
// exposure masks for small identity sets.  Exposure is cumulative within one
// exact SigningDomain; an identity exposed in the predecessor domain must not
// be charged again merely because the identity also has a successor-domain
// key.
func TestT4CExhaustiveExactDomainExposureAccounting(t *testing.T) {
	positiveInstances := 0
	negativeDomainMergeControls := 0
	negativeRelabelControls := 0
	for identityCount := uint64(1); identityCount <= 4; identityCount++ {
		oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 10, Epoch: 10, Lane: identityCount}
		newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 11, Epoch: 11, Lane: identityCount}
		limit := uint64(1) << identityCount
		for oldMask := uint64(0); oldMask < limit; oldMask++ {
			for newMask := uint64(0); newMask < limit; newMask++ {
				registry := NewKeyRegistry(nil)
				oldPrivate := make(map[uint64]ed25519.PrivateKey, identityCount)
				newPrivate := make(map[uint64]ed25519.PrivateKey, identityCount)
				for identityID := uint64(1); identityID <= identityCount; identityID++ {
					oldKey := t4cPrivateKey(identityID, oldDomain, "old")
					newKey := t4cPrivateKey(identityID, newDomain, "new")
					oldPrivate[identityID] = oldKey
					newPrivate[identityID] = newKey
					if err := registry.InstallGenesis(identityID, oldDomain, oldKey.Public().(ed25519.PublicKey)); err != nil {
						t.Fatalf("identity=%d install old domain: %v", identityID, err)
					}
					if err := registry.InstallGenesis(identityID, newDomain, newKey.Public().(ed25519.PublicKey)); err != nil {
						t.Fatalf("identity=%d install new domain: %v", identityID, err)
					}
				}
				for identityID := uint64(1); identityID <= identityCount; identityID++ {
					bit := uint64(1) << (identityID - 1)
					if oldMask&bit != 0 {
						if err := registry.RecordExposure(identityID, oldDomain); err != nil {
							t.Fatalf("identity=%d record old-domain exposure: %v", identityID, err)
						}
					}
					if newMask&bit != 0 {
						if err := registry.RecordExposure(identityID, newDomain); err != nil {
							t.Fatalf("identity=%d record new-domain exposure: %v", identityID, err)
						}
					}
				}

				positiveInstances++
				for identityID := uint64(1); identityID <= identityCount; identityID++ {
					bit := uint64(1) << (identityID - 1)
					wantOld := oldMask&bit != 0
					wantNew := newMask&bit != 0
					if got := registry.IsExposed(identityID, oldDomain); got != wantOld {
						t.Fatalf("old-domain exposure mismatch identity=%d mask=%b got=%v want=%v", identityID, oldMask, got, wantOld)
					}
					if got := registry.IsExposed(identityID, newDomain); got != wantNew {
						t.Fatalf("new-domain exposure mismatch identity=%d mask=%b got=%v want=%v", identityID, newMask, got, wantNew)
					}

					payload := []byte(fmt.Sprintf("t4c-payload/%d/%d/%d", identityCount, oldMask, newMask))
					oldSigner, err := NewEd25519ConsensusSigner(identityID, oldDomain, oldPrivate[identityID])
					if err != nil {
						t.Fatal(err)
					}
					oldSignature, err := oldSigner.Sign(types.SigningPurposeVote, payload)
					if err != nil {
						t.Fatal(err)
					}
					if got := registry.VerifyVoting(oldDomain, types.SigningPurposeVote, payload, oldSignature); got != !wantOld {
						// An exposed old key must fail live verification, while an
						// unexposed old key remains a valid voting key.
						t.Fatalf("old-domain live verification identity=%d exposed=%v got=%v", identityID, wantOld, got)
					}
					newSigner, err := NewEd25519ConsensusSigner(identityID, newDomain, newPrivate[identityID])
					if err != nil {
						t.Fatal(err)
					}
					newSignature, err := newSigner.Sign(types.SigningPurposeVote, payload)
					if err != nil {
						t.Fatal(err)
					}
					if got := registry.VerifyVoting(newDomain, types.SigningPurposeVote, payload, newSignature); got != !wantNew {
						t.Fatalf("new-domain live verification identity=%d exposed=%v got=%v", identityID, wantNew, got)
					}

					// Negative control: changing only the self-described domain
					// cannot turn an old-domain signature into a successor share.
					oldSignature.Domain = newDomain
					negativeRelabelControls++
					if registry.VerifyVoting(newDomain, types.SigningPurposeVote, payload, oldSignature) {
						t.Fatalf("cross-domain relabel accepted identity=%d oldMask=%b newMask=%b", identityID, oldMask, newMask)
					}
				}

				// Negative control for an accidental global identity-keyed map:
				// whenever only one domain is exposed, the other exact domain must
				// remain unexposed for the same identity.
				for identityID := uint64(1); identityID <= identityCount; identityID++ {
					bit := uint64(1) << (identityID - 1)
					if oldMask&bit != 0 && newMask&bit == 0 {
						negativeDomainMergeControls++
						if registry.IsExposed(identityID, newDomain) {
							t.Fatalf("old-domain exposure contaminated successor domain identity=%d oldMask=%b", identityID, oldMask)
						}
					}
					if newMask&bit != 0 && oldMask&bit == 0 {
						negativeDomainMergeControls++
						if registry.IsExposed(identityID, oldDomain) {
							t.Fatalf("new-domain exposure contaminated predecessor domain identity=%d newMask=%b", identityID, newMask)
						}
					}
				}
			}
		}
	}
	t.Logf("T4-C exact-domain exposure instances: positive=%d domain-merge-controls=%d relabel-controls=%d", positiveInstances, negativeDomainMergeControls, negativeRelabelControls)
}
