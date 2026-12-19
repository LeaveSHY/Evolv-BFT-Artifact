package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

// OriginalBatchSigner is the node-local BatchDone boundary, not a migration
// TerminalQual substitute. It reads this executor's entire original prefix,
// then signs a descriptor obtained from this application's original records.
// The ordinary consensus signer still serializes signing against old closure.
type OriginalBatchSigner struct {
	executor      *Executor
	application   *FreshBatchApplication
	signer        crypto.ConsensusSigner
	path          string
	afterFrame    func() error
	syncDirectory func(string) error
}

func NewOriginalBatchSigner(executor *Executor, application *FreshBatchApplication, signer crypto.ConsensusSigner, path string) (*OriginalBatchSigner, error) {
	if executor == nil || application == nil || signer == nil || signer.Domain().Validate() != nil || path == "" || filepath.Clean(path) == "." {
		return nil, ErrBatchContract
	}
	contract := application.ExecutionContract()
	domain := signer.Domain()
	if domain.Lane >= uint64(len(contract.Domains)) || domain != contract.Domains[domain.Lane] {
		return nil, ErrBatchContract
	}
	executor.mu.RLock()
	localApplication := executor.durableApplication
	executor.mu.RUnlock()
	if localApplication != application {
		return nil, ErrBatchContract
	}
	return &OriginalBatchSigner{executor: executor, application: application, signer: signer, path: filepath.Clean(path)}, nil
}

func (signer *OriginalBatchSigner) record(rank, position uint64) durable.ImmutableRecord {
	return durable.ImmutableRecord{Path: filepath.Join(signer.path, fmt.Sprintf("batch-%020d-%020d-node-%020d", rank, position, signer.signer.IdentityID())),
		Format: "evolvbft.original-batch-signature.v3", AfterFrame: signer.afterFrame, SyncDirectory: signer.syncDirectory}
}

func (signer *OriginalBatchSigner) original(rank, position uint64) (BatchDescriptor, error) {
	records, err := signer.application.OriginalBatches(rank)
	if err != nil {
		return BatchDescriptor{}, err
	}
	for _, record := range records {
		if record.Descriptor.Begin.Position == position && record.Descriptor.Domain == signer.signer.Domain() {
			return record.Descriptor, nil
		}
	}
	return BatchDescriptor{}, ErrBatchMaterial
}

// originalMember uses the configuration saved before this original effect,
// never the executor's current (possibly successor) validator set.
func (signer *OriginalBatchSigner) originalMember(descriptor BatchDescriptor) error {
	signer.executor.mu.RLock()
	store := signer.executor.receiptStore
	signer.executor.mu.RUnlock()
	if store == nil {
		return ErrBatchMaterial
	}
	receipts, err := store.LoadReceipts()
	if err != nil {
		return err
	}
	for _, receipt := range receipts {
		if receipt.Rank != descriptor.Begin.Rank {
			continue
		}
		block, err := executorRecoveryBlock(receipt)
		if err != nil || !bytes.Equal(block.Hash, descriptor.BlockHash) {
			return ErrBatchMaterial
		}
		roster, err := executorOriginalRecoveryValidators(receipt, block, nil)
		if err != nil {
			return err
		}
		member := roster.Validators[signer.signer.IdentityID()]
		if member == nil || member.ID != signer.signer.IdentityID() || !member.IsActive ||
			!bytes.Equal(member.PublicKey, signer.signer.PublicKey()) {
			return ErrBatchMaterial
		}
		return nil
	}
	return ErrBatchMaterial
}

func (signer *OriginalBatchSigner) verify(share OriginalBatchDone, descriptor BatchDescriptor) error {
	if share.Signature.SignerID != signer.signer.IdentityID() || share.Signature.Domain != signer.signer.Domain() || share.Signature.Purpose != types.SigningPurposeBatchDoneV3 ||
		!bytes.Equal(share.Descriptor.Digest(), descriptor.Digest()) {
		return ErrBatchMaterial
	}
	payload, err := BatchDoneSigningBytes(descriptor)
	if err != nil {
		return err
	}
	encoded, err := types.DomainSigningBytes(descriptor.Domain, types.SigningPurposeBatchDoneV3, payload)
	if err != nil || !ed25519.Verify(signer.signer.PublicKey(), encoded, share.Signature.Signature) {
		return ErrBatchMaterial
	}
	return nil
}

// SignOrRetrieve saves original bytes before returning them. Exact recovery
// completes a saved frame and never calls Sign again. Retrieval after closure
// reads only those original bytes; a missing historical share stays missing.
func (signer *OriginalBatchSigner) SignOrRetrieve(rank, position uint64) (OriginalBatchDone, error) {
	if signer == nil {
		return OriginalBatchDone{}, ErrBatchMaterial
	}
	descriptor, err := signer.original(rank, position)
	if err != nil {
		return OriginalBatchDone{}, err
	}
	if err := signer.originalMember(descriptor); err != nil {
		return OriginalBatchDone{}, err
	}
	cell := signer.record(rank, position)
	raw, _, err := cell.InspectFrame()
	if err == nil {
		var original OriginalBatchDone
		if strictBatchJSON(raw, &original) != nil || signer.verify(original, descriptor) != nil {
			return OriginalBatchDone{}, ErrBatchMaterial
		}
		if err := cell.Save(raw); err != nil {
			return OriginalBatchDone{}, err
		}
		return original, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return OriginalBatchDone{}, err
	}
	positions, err := signer.application.OriginalPositionsThrough(rank)
	if err != nil {
		return OriginalBatchDone{}, err
	}
	evidence, err := signer.executor.InspectOwnPrefix(positions)
	if err != nil {
		return OriginalBatchDone{}, err
	}
	if evidence.State != OwnPrefixComplete {
		return OriginalBatchDone{}, ErrBatchMaterial
	}
	payload, err := BatchDoneSigningBytes(descriptor)
	if err != nil {
		return OriginalBatchDone{}, err
	}
	signature, err := signer.signer.Sign(types.SigningPurposeBatchDoneV3, payload)
	if err != nil {
		return OriginalBatchDone{}, err
	}
	original := OriginalBatchDone{Descriptor: descriptor, Signature: signature}
	if err := signer.verify(original, descriptor); err != nil {
		return OriginalBatchDone{}, err
	}
	raw, err = json.Marshal(original)
	if err != nil {
		return OriginalBatchDone{}, err
	}
	if err := cell.Save(raw); err != nil {
		return OriginalBatchDone{}, err
	}
	return original, nil
}

// Retrieve never creates a fresh signature, even while the key is still live.
func (signer *OriginalBatchSigner) Retrieve(rank, position uint64) (OriginalBatchDone, error) {
	if signer == nil {
		return OriginalBatchDone{}, ErrBatchMaterial
	}
	descriptor, err := signer.original(rank, position)
	if err != nil {
		return OriginalBatchDone{}, err
	}
	if err := signer.originalMember(descriptor); err != nil {
		return OriginalBatchDone{}, err
	}
	raw, err := signer.record(rank, position).Load()
	if err != nil {
		return OriginalBatchDone{}, err
	}
	var original OriginalBatchDone
	if strictBatchJSON(raw, &original) != nil || signer.verify(original, descriptor) != nil {
		return OriginalBatchDone{}, ErrBatchMaterial
	}
	return original, nil
}
