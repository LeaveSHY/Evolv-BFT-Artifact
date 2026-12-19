package hotstuff

import (
	"bytes"
	"encoding/json"

	"evolvbft/evolvbft/types"
)

// originalApplicationRecords preserves the submitted business bytes and their
// certified order. It does not translate random payloads into valid business
// operations or sign them on behalf of a client. Control records retain their
// type wrapper, so a control payload cannot be interpreted as a business entry.
func originalApplicationRecords(block *types.Block) ([][]byte, error) {
	if block == nil {
		return nil, ErrBatchMaterial
	}
	vertices, present, err := fullProposalVertices(block)
	if err != nil || (len(block.Payload) != 0 && !present) {
		return nil, ErrBatchMaterial
	}
	if present {
		var records [][]byte
		for _, vertex := range vertices {
			for _, tx := range vertex.Txs {
				if tx.Type == types.TxTypeNormal {
					records = append(records, bytes.Clone(tx.Payload))
				} else {
					raw, err := json.Marshal(tx)
					if err != nil {
						return nil, ErrBatchMaterial
					}
					records = append(records, raw)
				}
			}
		}
		return records, nil
	}
	if len(block.Data) == 0 {
		return nil, nil
	}
	// Existing original-list histories remain byte-for-byte replayable.
	var input ReferenceBatchInput
	if strictBatchJSON(block.Data, &input) == nil && input.Version == BatchExecutionVersion {
		return input.Records, nil
	}
	var tx types.Transaction
	if strictBatchJSON(block.Data, &tx) != nil {
		return nil, ErrBatchMaterial
	}
	if tx.Type == types.TxTypeNormal {
		return [][]byte{bytes.Clone(tx.Payload)}, nil
	}
	return [][]byte{bytes.Clone(block.Data)}, nil
}
