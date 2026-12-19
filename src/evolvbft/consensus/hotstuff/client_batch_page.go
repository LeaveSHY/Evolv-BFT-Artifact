package hotstuff

import "bytes"

// OriginalBatchPage shares one original descriptor and witness set among all
// results. Transporting it does not create a new execution or signing event.
type OriginalBatchPage struct {
	Descriptor BatchDescriptor       `json:"descriptor"`
	Results    []OriginalBatchResult `json:"results"`
	Shares     []OriginalBatchDone   `json:"shares"`
}

type OriginalBatchAttestation struct {
	Descriptor BatchDescriptor     `json:"descriptor"`
	Shares     []OriginalBatchDone `json:"shares"`
}

func (v *ClientBatchVerifier) FirstCursor() BatchCursor {
	return BatchCursor{Rank: v.trust.Contract.FirstRank}
}

// VerifyAttestationShare verifies the original descriptor and a single signer.
// It does not establish the witness threshold or verify a result body.
func (v *ClientBatchVerifier) VerifyAttestationShare(descriptor BatchDescriptor, share OriginalBatchDone) error {
	if v.verifyContext(descriptor) != nil {
		return ErrBatchMaterial
	}
	return verifyOriginalBatchShares(descriptor, []OriginalBatchDone{share}, v.trust.Roster, 0)
}

// VerifyPage authenticates all original ordered results with one shared root
// calculation and one verification per independent original execution witness.
func (v *ClientBatchVerifier) VerifyPage(page OriginalBatchPage) error {
	d := page.Descriptor
	if v.verifyContext(d) != nil || uint64(len(page.Results)) != d.ResultCount ||
		!bytes.Equal(BatchResultRoot(page.Results), d.ResultRoot) {
		return ErrBatchMaterial
	}
	for _, result := range page.Results {
		if !bytes.Equal(result.Identity, batchDigest("evolvbft.batch.identity.v3", result.Input)) {
			return ErrBatchMaterial
		}
	}
	return verifyOriginalBatchShares(d, page.Shares, v.trust.Roster, v.trust.FaultBound)
}

func (v *ClientBatchVerifier) WitnessThreshold() uint64 {
	return v.trust.FaultBound + 1
}
