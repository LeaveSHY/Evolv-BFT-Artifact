package sea

import "evolvbft/evolvbft/consensus/mpa"

// OriginalBatchFeedbackSourceV1 retrieves only existing application results and
// original signatures. It cannot sign, grant local execution qualification or
// turn a missing result into a completion. Account verifies them against the
// immutable original roster and execution contract before consuming identities.
type OriginalBatchFeedbackSourceV1 struct {
	Application *mpa.FreshBatchApplication
	Signers     []*mpa.OriginalBatchSigner
	Positions   []mpa.BatchCursor
}

func (s OriginalBatchFeedbackSourceV1) CollectFeedbackV1() (FeedbackEvidenceV1, error) {
	var input FeedbackEvidenceV1
	if s.Application == nil || len(s.Signers) == 0 {
		return input, ErrEffectUnsupportedV1
	}
	for _, p := range s.Positions {
		records, err := s.Application.OriginalBatches(p.Rank)
		if err != nil {
			return input, err
		}
		found := false
		for _, record := range records {
			if p.Position < record.Descriptor.Begin.Position || p.Position >= record.Descriptor.End.Position {
				continue
			}
			proof, err := mpa.OriginalBatchProof(record.Results, p.Position-record.Descriptor.Begin.Position)
			if err != nil {
				return input, err
			}
			b := BatchFeedbackV1{Expected: record.Descriptor, Input: proof.Result.Input, Proof: proof}
			for _, signer := range s.Signers {
				if signer == nil {
					return input, ErrEffectUnsupportedV1
				}
				// The signature authenticates the whole original batch, while the
				// inclusion proof below selects this leaf within that batch.
				share, err := signer.Retrieve(record.Descriptor.Begin.Rank, record.Descriptor.Begin.Position)
				if err != nil {
					return input, err
				}
				b.Shares = append(b.Shares, share)
			}
			input.Batches = append(input.Batches, b)
			found = true
			break
		}
		if !found {
			return input, mpa.ErrBatchMaterial
		}
	}
	return input, nil
}
