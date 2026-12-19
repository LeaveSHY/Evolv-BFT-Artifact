package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func originalRuntimeGenesis(t *testing.T, path string) (*bootstrap.EngineConfig, *bootstrap.GenesisManifest, originalBatchGenesis, ed25519.PrivateKey) {
	t.Helper()
	operator := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{61}, ed25519.SeedSize))
	actor := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{62}, ed25519.SeedSize))
	key := actor.Public().(ed25519.PublicKey)
	config := hotstuff.ReferenceConfig{Domain: 7, Selector: hotstuff.ReferencePayloadDigest([]byte("all-current-v1")), Detector: []byte("byte-sum-v1"), Width: 2, Threshold: 1000,
		Genesis:      []hotstuff.ReferenceLineage{{Group: 1, Device: 3, Credential: 1, Generation: 1}},
		Users:        []hotstuff.ReferenceUserKey{{Domain: 7, Group: 1, Device: 3, Credential: 1, Key: key}},
		Groups:       []hotstuff.ReferenceGroupAuthority{{Group: 1, Observer: 5, Adapter: 6, ObserverKey: key, AdapterKey: key, Policy: bytes.Repeat([]byte{5}, 32)}},
		RecoveryKeys: []hotstuff.ReferenceRecoveryAuthority{{Group: 1, Device: 3, Key: key}}}
	digest, err := hotstuff.ReferenceConfigurationDigest(config)
	if err != nil {
		t.Fatal(err)
	}
	contract := hotstuff.BatchExecutionContract{Version: 3, Domains: []types.SigningDomain{{DeploymentVersion: 4, ConfigID: 2, Epoch: 2, Lane: 0}}, PolicyVersion: 1, Generation: 1, FirstRank: 1,
		Handler: hotstuff.ReferenceBatchHandler, Schema: hotstuff.ReferenceBatchSchema, Cap: 4, ReferenceConfiguration: digest,
		RecordTypes: []string{"open", "resolve", "leave", "rejoin", "rotate", "recover", "remove", "invalid"}, BaseCharge: 1}
	genesis := originalBatchGenesis{Version: 1, DeploymentVersion: 4, ConfigVersion: 2, IssuerKeyID: "operator", Config: config, Contract: contract}
	genesis.Signature = ed25519.Sign(operator, originalBatchGenesisSigningBytes(genesis))
	raw, _ := json.Marshal(genesis)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := &bootstrap.GenesisManifest{DeploymentAuthorities: []bootstrap.DeploymentAuthorityManifest{{KeyID: "operator", PublicKeyHex: hex.EncodeToString(operator.Public().(ed25519.PublicKey))}}}
	return &bootstrap.EngineConfig{Instances: 1, OriginalBatchConfigPath: path}, manifest, genesis, actor
}

func TestOriginalRuntimeSignedGenesisRejectsTamperingAndLegacyImport(t *testing.T) {
	dir := t.TempDir()
	cfg, manifest, genesis, _ := originalRuntimeGenesis(t, filepath.Join(dir, "genesis"))
	app, original, err := openRuntimeDurableApplication(filepath.Join(dir, "application"), cfg, manifest, 4, 2)
	if err != nil || original == nil || app != original {
		t.Fatal("signed original configuration not installed", err)
	}
	for _, kind := range []string{"contract", "signature", "context", "authority", "duplicate-authority", "legacy-import", "experiment"} {
		t.Run(kind, func(t *testing.T) {
			bad := genesis
			localCfg, localManifest := *cfg, *manifest
			deployment, configuration := uint64(4), uint64(2)
			switch kind {
			case "contract":
				bad.Contract.Cap++
			case "signature":
				bad.Signature = nil
			case "context":
				configuration++
			case "authority":
				localManifest.DeploymentAuthorities = nil
			case "duplicate-authority":
				localManifest.DeploymentAuthorities = append(append([]bootstrap.DeploymentAuthorityManifest(nil), manifest.DeploymentAuthorities...), manifest.DeploymentAuthorities[0])
			case "experiment":
				localCfg.ExperimentMode = true
			}
			raw, _ := json.Marshal(bad)
			localCfg.OriginalBatchConfigPath = filepath.Join(dir, "config-"+kind)
			if err := os.WriteFile(localCfg.OriginalBatchConfigPath, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			appPath := filepath.Join(dir, "app-"+kind)
			if kind == "legacy-import" {
				if err := os.WriteFile(appPath, []byte("legacy-root-journal"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := openRuntimeDurableApplication(appPath, &localCfg, &localManifest, deployment, configuration); err == nil {
				t.Fatal("invalid original execution authority accepted")
			}
		})
	}
}

func TestOriginalRuntimeFullProposalToDurableClientProof(t *testing.T) {
	dir := t.TempDir()
	cfg, manifest, genesis, actor := originalRuntimeGenesis(t, filepath.Join(dir, "genesis"))
	roster := make(map[uint64]ed25519.PublicKey)
	validators := make(map[uint64]*types.Validator)
	for id := uint64(1); id <= 4; id++ {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(80 + id)}, ed25519.SeedSize))
		roster[id] = key.Public().(ed25519.PublicKey)
		validators[id] = &types.Validator{ID: id, PublicKey: roster[id], Power: 1, IsActive: true}
	}
	trust, err := hotstuff.NewClientBatchVerifier(hotstuff.ClientBatchTrust{Contract: genesis.Contract, Roster: roster, FaultBound: 1})
	if err != nil {
		t.Fatal(err)
	}
	var combined hotstuff.OriginalBatchConfirmation
	var combinedPage hotstuff.OriginalBatchPage
	var combinedEmpty hotstuff.OriginalBatchPage
	var originalResolve []byte
	var originalOpen []byte
	var block *types.Block
	for id := uint64(1); id <= 2; id++ {
		path := filepath.Join(dir, hex.EncodeToString([]byte{byte(id)}))
		_, application, err := openRuntimeDurableApplication(filepath.Join(path, "application"), cfg, manifest, 4, 2)
		if err != nil {
			t.Fatal(err)
		}
		if block == nil {
			open := hotstuff.ReferenceOpen{Subject: hotstuff.ReferenceSubject{Domain: 7, Group: 1, Device: 3, Generation: 1, Credential: 1}, Purpose: "payload", Payload: []byte("actual-business-payload"),
				Selector: genesis.Config.Selector, Root: application.InitialApplicationStateRoot(), Deadline: 10}
			open.PayloadDigest = hotstuff.ReferencePayloadDigest(open.Payload)
			open.Challenge = hotstuff.ReferenceOpenChallenge(open)
			entry := hotstuff.ReferenceEntry{Version: 1, Kind: "open", Open: &open}
			data, _ := hotstuff.ReferenceSigningBytes(entry)
			entry.Signature = ed25519.Sign(actor, data)
			one, _ := hotstuff.EncodeReferenceEntry(entry)
			originalOpen = bytes.Clone(one)
			entry = hotstuff.ReferenceEntry{Version: 1, Kind: "resolve", Open: &open, Value: &hotstuff.ReferenceValue{Bytes: []byte{1}, PayloadDigest: open.PayloadDigest, Observer: 5}}
			data, _ = hotstuff.ReferenceSigningBytes(entry)
			entry.Value.Signature = ed25519.Sign(actor, data)
			originalResolve, err = hotstuff.EncodeReferenceEntry(entry)
			if err != nil {
				t.Fatal(err)
			}
			vertex := types.NewVertex(2, 1, 1, []*types.Transaction{{Type: types.TxTypeNormal, Payload: one}, {Type: types.TxTypeNormal, Payload: originalResolve}, {Type: types.TxTypeNormal, Payload: originalResolve}}, nil)
			vertex.Hash, err = vertex.MempoolSigningHash()
			if err != nil {
				t.Fatal(err)
			}
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{81}, ed25519.SeedSize))
			vertex.Signature = ed25519.Sign(key, vertex.Hash[:])
			cert := types.NewVertexCertificate(vertex.Hash, 2, 1)
			cert.AddSignature(1, vertex.Signature)
			carrier, _ := json.Marshal(struct {
				Type          types.TxType
				Payload       []byte
				PayloadFormat string
				Vertices      []*types.Vertex
			}{types.TxTypeNormal, one, "evolvbft.full-vertices/v1", []*types.Vertex{vertex}})
			block = types.NewBlockForDomain(1, nil, carrier, 1, genesis.Contract.Domains[0], 1, 1, nil, nil)
			block.Payload = []*types.VertexCertificate{cert}
			// The public execution vectors describe one identical original
			// consensus carrier across independent test runs.
			block.Timestamp = 1
			block.Hash = block.ComputeHash()
		}
		store, err := hotstuff.NewFileReceiptStore(filepath.Join(path, "executor"), 1)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		executor, err := hotstuff.NewFreshBatchExecutor(types.NewValidatorSet(2, validators), store, application, func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
			return errors.New("ordinary execution only")
		})
		if err != nil {
			t.Fatal(err)
		}
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(80 + id)}, ed25519.SeedSize))
		fences, err := crypto.NewFileHandoffFenceStore(filepath.Join(path, "fences"))
		if err != nil {
			t.Fatal(err)
		}
		signer, err := crypto.NewEd25519ConsensusSignerWithFenceStore(id, genesis.Contract.Domains[0], key, fences)
		if err != nil {
			t.Fatal(err)
		}
		runtime, err := newOriginalBatchRuntime(application, executor, map[uint64]crypto.ConsensusSigner{0: signer}, types.NewValidatorSet(2, validators), filepath.Join(path, "signatures"))
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		runtime.register(mux)
		get := func(url string) *httptest.ResponseRecorder {
			r := httptest.NewRecorder()
			mux.ServeHTTP(r, httptest.NewRequest(http.MethodGet, url, nil))
			return r
		}
		url := "/tx/confirmation?rank=1&position=0&index=1"
		if get(url).Code != http.StatusNotFound {
			t.Fatal("unexecuted prefix produced completion proof")
		}
		output := hotstuff.InstanceOutput{InstanceID: 0, Rank: 1, LocalHeight: 1, Block: block, BlockHash: block.Hash}
		applied, err := applyOrderedOutput(output, executor)
		if err != nil {
			t.Fatal(err)
		}
		if get(url).Code != http.StatusNotFound {
			t.Fatal("HTTP read created a new original execution signature")
		}
		if err := runtime.SignRank(applied); err != nil {
			t.Fatal(err)
		}
		response := get(url)
		var bundle hotstuff.OriginalBatchConfirmation
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &bundle) != nil || len(bundle.Shares) != 1 {
			t.Fatal("durable original proof unavailable", response.Code, response.Body.String())
		}
		if trust.VerifyShare(originalResolve, bundle, bundle.Shares[0]) != nil || !hotstuff.SuccessfulPayloadResult(bundle.Proof.Result) {
			t.Fatal("real original completion share rejected")
		}
		if id == 1 {
			combined = bundle
		} else {
			combined.Shares = append(combined.Shares, bundle.Shares...)
		}
		before := bytes.Clone(response.Body.Bytes())
		if err := runtime.SignRank(applied); err != nil || !bytes.Equal(before, get(url).Body.Bytes()) {
			t.Fatal("retry changed original completion", err)
		}
		// Restart reconstructs only original application/executor material. The
		// read route must retrieve the saved signature without another Sign call.
		_, reopenedApp, err := openRuntimeDurableApplication(filepath.Join(path, "application"), cfg, manifest, 4, 2)
		if err != nil {
			t.Fatal(err)
		}
		reopenedStore, err := hotstuff.NewFileReceiptStore(filepath.Join(path, "executor"), 1)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = reopenedStore.Close() })
		reopenedExecutor, err := hotstuff.NewFreshBatchExecutor(types.NewValidatorSet(2, validators), reopenedStore, reopenedApp,
			func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
				return errors.New("ordinary execution only")
			})
		if err != nil {
			t.Fatal("exact original executor restart failed", err)
		}
		reopenedRuntime, err := newOriginalBatchRuntime(reopenedApp, reopenedExecutor, map[uint64]crypto.ConsensusSigner{0: signer}, types.NewValidatorSet(2, validators), filepath.Join(path, "signatures"))
		if err != nil {
			t.Fatal(err)
		}
		reopenedMux := http.NewServeMux()
		reopenedRuntime.register(reopenedMux)
		restartedResponse := httptest.NewRecorder()
		reopenedMux.ServeHTTP(restartedResponse, httptest.NewRequest(http.MethodGet, url, nil))
		if restartedResponse.Code != http.StatusOK || !bytes.Equal(before, restartedResponse.Body.Bytes()) {
			t.Fatal("restart changed original client proof", restartedResponse.Code)
		}
		page := get("/tx/batch?rank=1&position=0")
		var batch originalBatchPage
		if page.Code != http.StatusOK || json.Unmarshal(page.Body.Bytes(), &batch) != nil || len(batch.Results) != 3 || hotstuff.SuccessfulPayloadResult(batch.Results[2]) {
			t.Fatal("batch read lost duplicate/no-op outcome")
		}
		attested := get("/tx/batch-signature?rank=1&position=0")
		var attestation hotstuff.OriginalBatchAttestation
		if attested.Code != http.StatusOK || json.Unmarshal(attested.Body.Bytes(), &attestation) != nil || len(attestation.Shares) != 1 ||
			trust.VerifyAttestationShare(attestation.Descriptor, attestation.Shares[0]) != nil || bytes.Contains(attested.Body.Bytes(), []byte(`"results":`)) {
			t.Fatal("read-only original batch signature unavailable")
		}
		if id == 1 {
			combinedPage = batch
		} else {
			combinedPage.Shares = append(combinedPage.Shares, batch.Shares...)
		}
		// An ordered empty rank must carry original execution evidence too. The
		// next real rank cannot bypass a gap in this executor's complete prefix.
		empty := hotstuff.InstanceOutput{InstanceID: 0, Rank: 2, LocalHeight: 2, IsNil: true}
		if _, err := applyOrderedOutput(empty, reopenedExecutor); err != nil {
			t.Fatal("original empty rank did not persist", err)
		}
		if err := reopenedRuntime.SignRank(empty); err != nil {
			t.Fatal("empty rank blocked original evidence stream", err)
		}
		emptyPage, err := reopenedRuntime.page(2, 0)
		if err != nil || emptyPage.Descriptor.ResultCount != 0 || !emptyPage.Descriptor.BlockEnd || len(emptyPage.Results) != 0 {
			t.Fatal("empty rank became business completion or lost its cursor", err)
		}
		if id == 1 {
			combinedEmpty = emptyPage
		} else {
			combinedEmpty.Shares = append(combinedEmpty.Shares, emptyPage.Shares...)
		}
		laterBytes, _ := json.Marshal(block)
		var later types.Block
		if err := json.Unmarshal(laterBytes, &later); err != nil {
			t.Fatal(err)
		}
		later.Height = 3
		later.Hash = later.ComputeHash()
		laterOutput := hotstuff.InstanceOutput{InstanceID: 0, Rank: 3, LocalHeight: 3, Block: &later, BlockHash: later.Hash}
		if _, err := applyOrderedOutput(laterOutput, reopenedExecutor); err != nil {
			t.Fatal("ordinary rank after empty rank failed", err)
		}
		if err := reopenedRuntime.SignRank(laterOutput); err != nil {
			t.Fatal("complete original prefix after empty rank rejected", err)
		}
	}
	if trust.VerifyPage(combinedPage) != nil {
		t.Fatal("whole page from two independently durable executions rejected")
	}
	if trust.VerifyPage(combinedEmpty) != nil {
		t.Fatal("empty original page from two durable executors rejected")
	}
	result, err := trust.Verify(originalResolve, combined)
	if err != nil || !hotstuff.SuccessfulPayloadResult(result) {
		t.Fatal("two independent original execution witnesses did not verify", err)
	}
	// Export only original public records, after two real local executions and
	// their original signatures. The client orchestration test replays these
	// records over loopback; it is not a consensus/performance experiment.
	if export := os.Getenv("EVOLVBFT_TEST_RUNTIME_EXPORT"); export != "" {
		if err := os.MkdirAll(export, 0700); err != nil {
			t.Fatal(err)
		}
		clientTrust := hotstuff.ClientBatchTrust{Contract: genesis.Contract, Roster: roster, FaultBound: 1}
		for name, value := range map[string]any{"client-trust.json": clientTrust, "original-page.json": combinedPage} {
			raw, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			writeRuntimeTestVector(t, filepath.Join(export, name), append(raw, '\n'))
		}
		inputs := append(append(bytes.Clone(originalOpen), '\n'), originalResolve...)
		writeRuntimeTestVector(t, filepath.Join(export, "original-request.jsonl"), append(inputs, '\n'))
	}
	combined.Proof.Result.Output = []byte("forged-output")
	if _, err := trust.Verify(originalResolve, combined); err == nil {
		t.Fatal("changed execution result verified")
	}
}

func writeRuntimeTestVector(t *testing.T, path string, body []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
