package hotstuff

import (
	"crypto/sha256"
	"errors"

	"go.dedis.ch/kyber/v3"

	"evolvbft/evolvbft/types"
)

// installSyntheticQCVerifierForTests is retained as a source-compatible no-op
// for historical fixtures. Synthetic tests now pass an explicit test-only
// capability to the package-private mutation helpers below; no production
// verifier or mutable BlockTree flag is installed.
func installSyntheticQCVerifierForTests(bt *BlockTree) {
	_ = bt
}

// syntheticVerifiedJustifyForTest constructs the package-private capability
// used by same-package historical fixtures whose QCs intentionally omit real
// validator signatures. It is test-only code and cannot be called by a
// production caller outside this package.
func syntheticVerifiedJustifyForTest(bt *BlockTree, qc *types.QuorumCertificate) *verifiedJustify {
	if bt == nil || qc == nil || qc.Phase != types.PhasePrepare || len(qc.BlockHash) != sha256.Size {
		return nil
	}
	qcDomain := types.SigningDomain{
		DeploymentVersion: qc.DeploymentVersion,
		ConfigID:          qc.ConfigID,
		Epoch:             qc.Epoch,
		Lane:              qc.Lane,
	}
	return &verifiedJustify{
		BlockHash:     append([]byte(nil), qc.BlockHash...),
		View:          qc.View,
		Domain:        qcDomain,
		TrustedAnchor: false,
		digest:        qc.CanonicalBeaconDigest(),
		seal:          verifiedJustifyToken,
	}
}

func syntheticBootstrapCapabilityForTest(block *types.Block) *bootstrapCapability {
	if block == nil || block.Justify != nil || block.TimeoutCert != nil {
		return nil
	}
	return &bootstrapCapability{
		BlockHash: append([]byte(nil), block.Hash...),
		Parent:    append([]byte(nil), block.Parent...),
		Height:    block.Height,
		View:      block.View,
		Domain: types.SigningDomain{
			DeploymentVersion: block.DeploymentVersion,
			ConfigID:          block.ConfigID,
			Epoch:             block.Epoch,
			Lane:              block.LaneID,
		},
		LeaderID: block.LeaderID,
		Rank:     block.Rank,
		seal:     bootstrapCapabilityToken,
	}
}

func syntheticTrustedJustifyForTest(bt *BlockTree, qc *types.QuorumCertificate) *verifiedJustify {
	if bt == nil || qc == nil {
		return nil
	}
	bt.mu.RLock()
	domain := bt.domain
	bt.mu.RUnlock()
	return &verifiedJustify{
		BlockHash:     append([]byte(nil), qc.BlockHash...),
		View:          qc.View,
		Domain:        domain,
		TrustedAnchor: true,
		digest:        qc.CanonicalBeaconDigest(),
		seal:          verifiedJustifyToken,
	}
}

// processTrustedGenesisForTest seeds a fixture DAG without applying the
// voting safety rule. This setup-only helper is intentionally not part of the
// production bootstrap path; production proposals use Engine-issued
// capabilities and processVerifiedBlock.
func processTrustedGenesisForTest(bt *BlockTree, block *types.Block) error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	bt.mu.Lock()
	defer bt.mu.Unlock()
	if err := bt.validateBlockLocked(block); err != nil {
		return err
	}
	if block == nil || block.Justify == nil || !bt.isTrustedGenesisOrAnchorQCLocked(block.Justify, bt.domain) {
		return errors.New("hotstuff: fixture block lacks a trusted genesis or anchor QC")
	}
	return bt.processBlockLocked(block)
}

// processBlockForTest preserves the old fixture ergonomics while making the
// production mutation boundary explicit. Trusted view-zero anchors and the
// initial bootstrap are handled by the dedicated bootstrap path; every other
// QC-bearing fixture must carry the same package-private capability required
// by Engine paths.
func processBlockForTest(bt *BlockTree, block *types.Block) error {
	if bt == nil {
		return errors.New("hotstuff: block tree is nil")
	}
	if block == nil || block.Justify == nil {
		return bt.processBootstrapBlock(block, syntheticBootstrapCapabilityForTest(block))
	}
	bt.mu.RLock()
	domain := bt.domain
	trusted := bt.isTrustedGenesisOrAnchorQCLocked(block.Justify, domain)
	bt.mu.RUnlock()
	if trusted {
		return processTrustedGenesisForTest(bt, block)
	}
	return bt.processVerifiedBlock(block, syntheticVerifiedJustifyForTest(bt, block.Justify))
}

func applyQCForTest(bt *BlockTree, qc *types.QuorumCertificate) error {
	return bt.applyVerifiedQC(qc, syntheticVerifiedJustifyForTest(bt, qc))
}

// applyCertifiedWithVRFKeysForTest keeps legacy same-package fixtures out of
// the exported production compatibility boundary. It deliberately calls the
// package-private implementation because these fixtures do not carry a real
// coordinator-issued permit.
func applyCertifiedWithVRFKeysForTest(b *ValidatorSetInstallationBarrier, newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point, contexts map[uint64]SuccessorSecurityContext) error {
	if b == nil {
		return errors.New("hotstuff: validator-set installation barrier is nil")
	}
	return b.applyCertifiedWithVRFKeys(newValSet, refreshedVRFPubKeys, contexts)
}

func applyRecoveredWithVRFKeysForTest(b *ValidatorSetInstallationBarrier, newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point, contexts map[uint64]SuccessorSecurityContext) error {
	if b == nil {
		return errors.New("hotstuff: validator-set installation barrier is nil")
	}
	return b.applyRecoveredWithVRFKeys(newValSet, refreshedVRFPubKeys, contexts)
}

func syntheticGenesisQCForTest(bt *BlockTree) *types.QuorumCertificate {
	if bt == nil {
		return nil
	}
	bt.mu.RLock()
	domain := bt.domain
	bt.mu.RUnlock()
	return types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
}

func syntheticHashForTest(label string) []byte {
	digest := sha256.Sum256([]byte(label))
	return digest[:]
}
