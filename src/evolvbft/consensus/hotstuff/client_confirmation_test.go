package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"path/filepath"
	"testing"
)

func TestClientConfirmationFromOwnDurableExecution(t *testing.T) {
	var confirmation OriginalBatchConfirmation
	var trust ClientBatchTrust
	for node := uint64(1); node <= 2; node++ {
		path := t.TempDir()
		app, contract, _, block := batchFixture(t, filepath.Join(path, "application"))
		executor, signer, roster := batchExecutor(t, app, node, path)
		boundary, err := NewOriginalBatchSigner(executor, app, signer, filepath.Join(path, "signatures"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = executor.ApplyOrderedBlock(block, 2); err != nil {
			t.Fatal(err)
		}
		share, err := boundary.SignOrRetrieve(2, 0)
		if err != nil {
			t.Fatal(err)
		}
		records, err := app.OriginalBatches(2)
		if err != nil {
			t.Fatal(err)
		}
		confirmation.Descriptor = records[0].Descriptor
		confirmation.Proof, err = OriginalBatchProof(records[0].Results, 1)
		if err != nil {
			t.Fatal(err)
		}
		confirmation.Shares = append(confirmation.Shares, share)
		trust = ClientBatchTrust{Contract: contract, Roster: roster, FaultBound: 1}
	}
	verifier, err := NewClientBatchVerifier(trust)
	if err != nil {
		t.Fatal(err)
	}
	input := bytes.Clone(confirmation.Proof.Result.Input)
	result, err := verifier.Verify(input, confirmation)
	if err != nil || !SuccessfulPayloadResult(result) {
		t.Fatalf("original payload completion: %v", err)
	}
	// Caller mutation cannot replace the verifier's trust roots.
	trust.Contract.Domains[0].ConfigID++
	trust.Roster[1][0] ^= 1
	if _, err := verifier.Verify(input, confirmation); err != nil {
		t.Fatalf("verifier retained caller-owned trust arrays: %v", err)
	}
	for name, mutate := range map[string]func(*OriginalBatchConfirmation){
		"wrong-contract":  func(c *OriginalBatchConfirmation) { c.Descriptor.ContractDigest[0] ^= 1 },
		"wrong-domain":    func(c *OriginalBatchConfirmation) { c.Descriptor.Domain.ConfigID++ },
		"wrong-result":    func(c *OriginalBatchConfirmation) { c.Proof.Result.Output = []byte("substitute") },
		"duplicate-share": func(c *OriginalBatchConfirmation) { c.Shares = []OriginalBatchDone{c.Shares[0], c.Shares[0]} },
		"one-share":       func(c *OriginalBatchConfirmation) { c.Shares = c.Shares[:1] },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := referenceClone(confirmation)
			mutate(&wrong)
			if _, err := verifier.Verify(input, wrong); err == nil {
				t.Fatal("invalid completion accepted")
			}
		})
	}
	if _, err := verifier.Verify([]byte("another input"), confirmation); err == nil {
		t.Fatal("proof for another request accepted")
	}
}

func TestClientTrustCannotSelectOneExposedWitness(t *testing.T) {
	_, contract, _, _ := batchFixture(t, filepath.Join(t.TempDir(), "application"))
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	if _, err := NewClientBatchVerifier(ClientBatchTrust{Contract: contract, Roster: map[uint64]ed25519.PublicKey{1: key}, FaultBound: 1}); err == nil {
		t.Fatal("insufficient original roster")
	}
	if SuccessfulPayloadResult(OriginalBatchResult{Outcome: "open", Output: []byte(`{"Kind":"open"}`)}) ||
		SuccessfulPayloadResult(OriginalBatchResult{Outcome: "invalid", Output: []byte(`{"Kind":"invalid"}`)}) {
		t.Fatal("nonterminal or invalid record became a business completion")
	}
}
