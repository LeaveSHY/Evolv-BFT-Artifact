package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestOriginalBatchExecutesCertifiedFullCarrierAndRestarts(t *testing.T) {
	path := t.TempDir()
	app, contract, f, block := batchFixture(t, filepath.Join(path, "application"))
	var input ReferenceBatchInput
	if err := json.Unmarshal(block.Data, &input); err != nil {
		t.Fatal(err)
	}
	var txs []*types.Transaction
	for _, raw := range input.Records {
		txs = append(txs, &types.Transaction{Type: types.TxTypeNormal, Payload: raw})
	}
	// A valid reference entry inside a control transaction must remain a
	// non-business no-op rather than acquire the normal payload's authority.
	txs = append(txs, &types.Transaction{Type: types.TxTypeReconfig, Payload: input.Records[1]})
	vertex := types.NewVertex(1, 1, 1, txs, nil)
	var err error
	vertex.Hash, err = vertex.MempoolSigningHash()
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{71}, ed25519.SeedSize))
	vertex.Signature = ed25519.Sign(key, vertex.Hash[:])
	cert := types.NewVertexCertificate(vertex.Hash, vertex.Epoch, vertex.Round)
	cert.AddSignature(1, vertex.Signature)
	block.Payload = []*types.VertexCertificate{cert}
	block.Data, err = encodeFullProposalPayload(block.Payload, proposalPayloadVertices{vertex.Hash: vertex})
	if err != nil {
		t.Fatal(err)
	}
	block.Hash = block.ComputeHash()
	executor, signer, roster := batchExecutor(t, app, 1, path)
	if _, err := executor.ApplyOrderedBlock(block, 2); err != nil {
		t.Fatal(err)
	}
	records, err := app.OriginalBatches(2)
	if err != nil || len(records) != 3 || len(records[2].State.Effects) != 1 || records[2].State.Cursor != 6 {
		t.Fatalf("complete original fold: batches=%d err=%v", len(records), err)
	}
	if !bytes.Equal(records[0].Results[1].Input, input.Records[1]) || !SuccessfulPayloadResult(records[0].Results[1]) ||
		SuccessfulPayloadResult(records[2].Results[1]) || records[2].Results[1].Outcome != "noop" {
		t.Fatal("original payload identity or control-type separation lost")
	}
	boundary, err := NewOriginalBatchSigner(executor, app, signer, filepath.Join(path, "signatures"))
	if err != nil {
		t.Fatal(err)
	}
	share, err := boundary.SignOrRetrieve(2, 0)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := OriginalBatchProof(records[0].Results, 1)
	if err != nil || VerifyBatchConfirmation(records[0].Descriptor, input.Records[1], proof, []OriginalBatchDone{share}, roster, 0) != nil {
		t.Fatal("original full-carrier completion rejected", err)
	}
	restarted, err := NewFreshBatchApplication(filepath.Join(path, "application"), contract, f.config, f.policy)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(records)
	after, err := restarted.OriginalBatches(2)
	raw, _ := json.Marshal(after)
	if err != nil || !bytes.Equal(before, raw) {
		t.Fatal("restart changed original inputs, results or effects", err)
	}
	block.Payload = nil
	if _, err := originalApplicationRecords(block); err == nil {
		t.Fatal("full carrier without its certificate list accepted")
	}
}

func TestOriginalBatchRejectsMissingFullCarrierAndPreservesEmpty(t *testing.T) {
	block, _ := fullProposalFixture(t)
	block.Data, _ = json.Marshal(types.Transaction{Type: types.TxTypeNormal, Payload: []byte("only-first")})
	if _, err := originalApplicationRecords(block); err == nil {
		t.Fatal("partial live carrier accepted as original batch")
	}
	block.Payload = nil
	block.Data = nil
	if records, err := originalApplicationRecords(block); err != nil || len(records) != 0 {
		t.Fatal("empty certified block could not advance its original rank", err)
	}
}
