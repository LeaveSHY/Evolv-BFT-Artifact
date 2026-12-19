package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"

	"evolvbft/evolvbft/types"
)

const BatchExecutionVersion uint64 = 3
const ReferenceBatchHandler = "reference-local-ordered-list/v3"
const ReferenceBatchSchema = "reference-entry/v1"

var ErrBatchContract = errors.New("batch execution: original contract conflict")
var ErrBatchMaterial = errors.New("batch execution: original material unavailable")

// BatchExecutionContract is trusted initial-configuration input, fixed before
// the first effect. A configuration change requires a separately authorized
// successor contract; changing this object cannot upgrade an existing history.
// Charges are deterministic application work units, not local file/CPU costs.
type BatchExecutionContract struct {
	Version                uint64                `json:"version"`
	Domains                []types.SigningDomain `json:"domains"`
	PolicyVersion          uint64                `json:"policy_version"`
	Generation             uint64                `json:"generation"`
	FirstRank              uint64                `json:"first_rank"`
	Handler                string                `json:"handler"`
	Schema                 string                `json:"schema"`
	Cap                    uint64                `json:"cap"`
	RecordTypes            []string              `json:"record_types"`
	ReferenceConfiguration []byte                `json:"reference_configuration"`
	BaseCharge             uint64                `json:"base_charge"`
	InputByteCharge        uint64                `json:"input_byte_charge"`
	OutputByteCharge       uint64                `json:"output_byte_charge"`
}

func (contract BatchExecutionContract) Validate() error {
	if contract.Version != BatchExecutionVersion || contract.PolicyVersion == 0 || contract.Generation == 0 ||
		contract.FirstRank == 0 || contract.Handler != ReferenceBatchHandler || contract.Schema != ReferenceBatchSchema ||
		contract.Cap == 0 || len(contract.Domains) == 0 || len(contract.ReferenceConfiguration) != sha256.Size {
		return ErrBatchContract
	}
	expectedKinds := []string{"open", "resolve", "leave", "rejoin", "rotate", "recover", "remove", "invalid"}
	if len(contract.RecordTypes) != len(expectedKinds) {
		return ErrBatchContract
	}
	for i := range expectedKinds {
		if contract.RecordTypes[i] != expectedKinds[i] {
			return ErrBatchContract
		}
	}
	for i, domain := range contract.Domains {
		if domain.Validate() != nil || domain.Lane != uint64(i) || domain.DeploymentVersion != contract.Domains[0].DeploymentVersion ||
			domain.ConfigID != contract.Domains[0].ConfigID || domain.Epoch != contract.Domains[0].Epoch {
			return ErrBatchContract
		}
	}
	return nil
}

func batchDigest(label string, object any) []byte {
	encoded, err := json.Marshal(struct {
		Label  string
		Object any
	}{label, object})
	if err != nil {
		panic(err)
	} // closed data-only protocol records
	digest := sha256.Sum256(encoded)
	return bytes.Clone(digest[:])
}

func (contract BatchExecutionContract) Digest() []byte {
	return batchDigest("evolvbft.batch.contract.v3", contract)
}

// ReferenceBatchInput is one original block's ordered application list.
// The immutable cap partitions it, independently of proposal tuning/retrieval.
type ReferenceBatchInput struct {
	Version uint64   `json:"version"`
	Records [][]byte `json:"records"`
}

func EncodeReferenceBatchInput(records [][]byte) ([]byte, error) {
	return json.Marshal(ReferenceBatchInput{Version: BatchExecutionVersion, Records: records})
}

type BatchCursor struct {
	Rank     uint64 `json:"rank"`
	Position uint64 `json:"position"`
}

type OriginalBatchResult struct {
	Identity  []byte `json:"identity"`
	Input     []byte `json:"input"`
	Authority []byte `json:"authority"`
	Outcome   string `json:"outcome"`
	Output    []byte `json:"output"`
	Effect    []byte `json:"effect"`
	Charge    uint64 `json:"charge"`
}

type BatchDescriptor struct {
	Version        uint64              `json:"version"`
	Domain         types.SigningDomain `json:"domain"`
	Generation     uint64              `json:"generation"`
	ContractDigest []byte              `json:"contract_digest"`
	Handler        string              `json:"handler"`
	Cap            uint64              `json:"cap"`
	BlockHeight    uint64              `json:"block_height"`
	BlockHash      []byte              `json:"block_hash"`
	Begin          BatchCursor         `json:"begin"`
	End            BatchCursor         `json:"end"`
	BlockEnd       bool                `json:"block_end"`
	Predecessor    []byte              `json:"predecessor"`
	PreStateRoot   []byte              `json:"pre_state_root"`
	PostStateRoot  []byte              `json:"post_state_root"`
	ResultCount    uint64              `json:"result_count"`
	ResultRoot     []byte              `json:"result_root"`
}

func (descriptor BatchDescriptor) Validate() error {
	if descriptor.Version != BatchExecutionVersion || descriptor.Domain.Validate() != nil || descriptor.Generation == 0 ||
		descriptor.Handler != ReferenceBatchHandler || descriptor.Cap == 0 || descriptor.BlockHeight == 0 || descriptor.Begin.Rank == 0 ||
		descriptor.Begin.Rank != descriptor.End.Rank || descriptor.End.Position < descriptor.Begin.Position ||
		descriptor.End.Position-descriptor.Begin.Position != descriptor.ResultCount || descriptor.ResultCount > descriptor.Cap {
		return ErrBatchContract
	}
	for _, digest := range [][]byte{descriptor.ContractDigest, descriptor.BlockHash, descriptor.Predecessor, descriptor.PreStateRoot, descriptor.PostStateRoot, descriptor.ResultRoot} {
		if len(digest) != sha256.Size {
			return ErrBatchContract
		}
	}
	return nil
}

func (descriptor BatchDescriptor) Digest() []byte {
	return batchDigest("evolvbft.batch.descriptor.v3", descriptor)
}
func BatchDoneSigningBytes(descriptor BatchDescriptor) ([]byte, error) {
	if err := descriptor.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(descriptor)
}

func resultLeaf(result OriginalBatchResult) []byte {
	return batchDigest("evolvbft.batch.result.v3", result)
}
func resultParent(left, right []byte) []byte {
	return batchDigest("evolvbft.batch.node.v3", struct{ Left, Right []byte }{left, right})
}

func BatchResultRoot(results []OriginalBatchResult) []byte {
	if len(results) == 0 {
		return batchDigest("evolvbft.batch.empty.v3", uint64(0))
	}
	level := make([][]byte, len(results))
	for i, result := range results {
		level[i] = resultLeaf(result)
	}
	for len(level) > 1 {
		next := make([][]byte, (len(level)+1)/2)
		for i := range next {
			right := level[i*2]
			if i*2+1 < len(level) {
				right = level[i*2+1]
			}
			next[i] = resultParent(level[i*2], right)
		}
		level = next
	}
	return bytes.Clone(level[0])
}

type BatchInclusionProof struct {
	Index    uint64              `json:"index"`
	Result   OriginalBatchResult `json:"result"`
	Siblings [][]byte            `json:"siblings"`
}

func OriginalBatchProof(results []OriginalBatchResult, index uint64) (BatchInclusionProof, error) {
	if index >= uint64(len(results)) {
		return BatchInclusionProof{}, ErrBatchMaterial
	}
	proof := BatchInclusionProof{Index: index, Result: referenceClone(results[index])}
	level := make([][]byte, len(results))
	for i, result := range results {
		level[i] = resultLeaf(result)
	}
	position := int(index)
	for len(level) > 1 {
		sibling := position ^ 1
		if sibling >= len(level) {
			sibling = position
		}
		proof.Siblings = append(proof.Siblings, bytes.Clone(level[sibling]))
		next := make([][]byte, (len(level)+1)/2)
		for i := range next {
			right := level[i*2]
			if i*2+1 < len(level) {
				right = level[i*2+1]
			}
			next[i] = resultParent(level[i*2], right)
		}
		level, position = next, position/2
	}
	return proof, nil
}

func VerifyBatchInclusion(descriptor BatchDescriptor, proof BatchInclusionProof) error {
	if descriptor.Validate() != nil || proof.Index >= descriptor.ResultCount {
		return ErrBatchMaterial
	}
	root, index, width := resultLeaf(proof.Result), proof.Index, descriptor.ResultCount
	used := 0
	for width > 1 {
		if used >= len(proof.Siblings) || len(proof.Siblings[used]) != sha256.Size {
			return ErrBatchMaterial
		}
		sibling := proof.Siblings[used]
		if index%2 == 0 {
			if index+1 == width && !bytes.Equal(sibling, root) {
				return ErrBatchMaterial
			}
			root = resultParent(root, sibling)
		} else {
			root = resultParent(sibling, root)
		}
		width, index, used = width/2+width%2, index/2, used+1
	}
	if used != len(proof.Siblings) || !bytes.Equal(root, descriptor.ResultRoot) {
		return ErrBatchMaterial
	}
	return nil
}

type OriginalBatchDone struct {
	Descriptor BatchDescriptor       `json:"descriptor"`
	Signature  types.DomainSignature `json:"signature"`
}

// VerifyBatchConfirmation takes the original trusted roster, fault bound and
// expected request/descriptor. Self-described share domains are not authority.
func VerifyBatchConfirmation(expected BatchDescriptor, originalInput []byte, proof BatchInclusionProof, shares []OriginalBatchDone, roster map[uint64]ed25519.PublicKey, faultBound uint64) error {
	if faultBound > (math.MaxUint64-1)/3 || uint64(len(roster)) < 3*faultBound+1 || uint64(len(shares)) < faultBound+1 ||
		!bytes.Equal(proof.Result.Input, originalInput) || !bytes.Equal(proof.Result.Identity, batchDigest("evolvbft.batch.identity.v3", originalInput)) ||
		VerifyBatchInclusion(expected, proof) != nil {
		return ErrBatchMaterial
	}
	return verifyOriginalBatchShares(expected, shares, roster, faultBound)
}

func verifyOriginalBatchShares(expected BatchDescriptor, shares []OriginalBatchDone, roster map[uint64]ed25519.PublicKey, faultBound uint64) error {
	if faultBound > (math.MaxUint64-1)/3 || uint64(len(roster)) < 3*faultBound+1 || uint64(len(shares)) < faultBound+1 {
		return ErrBatchMaterial
	}
	// Distinct identity labels must also have independent original keys;
	// relabeling one key cannot supply multiple execution witnesses.
	keys := make(map[string]bool, len(roster))
	for _, key := range roster {
		if len(key) != ed25519.PublicKeySize || keys[string(key)] {
			return ErrBatchMaterial
		}
		keys[string(key)] = true
	}
	payload, err := BatchDoneSigningBytes(expected)
	if err != nil {
		return err
	}
	encoded, err := types.DomainSigningBytes(expected.Domain, types.SigningPurposeBatchDoneV3, payload)
	if err != nil {
		return err
	}
	seen := make(map[uint64]bool)
	for _, share := range shares {
		signature := share.Signature
		key, exists := roster[signature.SignerID]
		if !exists || seen[signature.SignerID] || signature.Domain != expected.Domain || signature.Purpose != types.SigningPurposeBatchDoneV3 ||
			!bytes.Equal(share.Descriptor.Digest(), expected.Digest()) || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, encoded, signature.Signature) {
			return ErrBatchMaterial
		}
		seen[signature.SignerID] = true
	}
	return nil
}

func applicationCharge(contract BatchExecutionContract, input, output []byte) (uint64, error) {
	charge := contract.BaseCharge
	for _, part := range []struct{ Size, Rate uint64 }{{uint64(len(input)), contract.InputByteCharge}, {uint64(len(output)), contract.OutputByteCharge}} {
		if part.Rate != 0 && part.Size > (math.MaxUint64-charge)/part.Rate {
			return 0, ErrBatchContract
		}
		charge += part.Size * part.Rate
	}
	return charge, nil
}
