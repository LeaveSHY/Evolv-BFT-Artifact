package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

type runtimeDurableApplication interface {
	hotstuff.DurableApplication
	Close() error
	RecoverySnapshotV1() (hotstuff.ApplicationRecoverySnapshotV1, error)
}

// This genesis is provisioned before the first original effect. Its signature
// binds the execution contract as well as every application authority. It is
// not a conversion of an existing root-only journal into execution evidence.
type originalBatchGenesis struct {
	Version                          uint64
	DeploymentVersion, ConfigVersion uint64
	IssuerKeyID                      string
	Config                           hotstuff.ReferenceConfig
	Contract                         hotstuff.BatchExecutionContract
	Signature                        []byte
}

func originalBatchGenesisSigningBytes(genesis originalBatchGenesis) []byte {
	genesis.Signature = nil
	raw, _ := json.Marshal(struct {
		Purpose string
		Genesis originalBatchGenesis
	}{"evolvbft.original-application.genesis.v1", genesis})
	return raw
}

func openRuntimeDurableApplication(path string, cfg *bootstrap.EngineConfig, manifest *bootstrap.GenesisManifest, deployment, configuration uint64) (runtimeDurableApplication, *hotstuff.FreshBatchApplication, error) {
	if cfg == nil {
		return nil, nil, hotstuff.ErrBatchContract
	}
	if cfg.OriginalBatchConfigPath == "" {
		app, err := openConfiguredDurableApplication(path, cfg.ReferenceApplicationPath, manifest, deployment, configuration)
		return app, nil, err
	}
	if cfg.ReferenceApplicationPath != "" || cfg.ExperimentMode || manifest == nil || deployment == 0 || configuration == 0 {
		return nil, nil, errors.New("original batch execution requires its exclusive signed configuration and certified deployment")
	}
	f, err := os.Open(cfg.OriginalBatchConfigPath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return nil, nil, hotstuff.ErrBatchContract
	}
	var genesis originalBatchGenesis
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&genesis) != nil || d.Decode(new(any)) != io.EOF {
		return nil, nil, hotstuff.ErrBatchContract
	}
	canonical, err := json.Marshal(genesis)
	if err != nil || !bytes.Equal(canonical, raw) || genesis.Version != 1 || genesis.DeploymentVersion != deployment ||
		genesis.ConfigVersion != configuration || genesis.IssuerKeyID == "" {
		return nil, nil, hotstuff.ErrBatchContract
	}
	var key []byte
	for _, authority := range manifest.DeploymentAuthorities {
		if authority.KeyID == genesis.IssuerKeyID {
			if key != nil {
				return nil, nil, hotstuff.ErrBatchContract
			}
			key, err = hex.DecodeString(authority.PublicKeyHex)
			if err != nil {
				return nil, nil, err
			}
		}
	}
	contract := genesis.Contract
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, originalBatchGenesisSigningBytes(genesis), genesis.Signature) ||
		contract.Validate() != nil || uint64(len(contract.Domains)) != cfg.Instances || contract.FirstRank != cfg.Instances {
		return nil, nil, hotstuff.ErrBatchContract
	}
	for lane, domain := range contract.Domains {
		if domain != (types.SigningDomain{DeploymentVersion: deployment, ConfigID: configuration, Epoch: configuration, Lane: uint64(lane)}) {
			return nil, nil, hotstuff.ErrBatchContract
		}
	}
	policy, err := hotstuff.ReferenceDeterministicPolicy(genesis.Config)
	if err != nil {
		return nil, nil, err
	}
	app, err := hotstuff.NewFreshBatchApplication(path, contract, genesis.Config, policy)
	if err != nil {
		return nil, nil, err
	}
	return app, app, nil
}

type originalBatchRuntime struct {
	application *hotstuff.FreshBatchApplication
	signers     map[uint64]*hotstuff.OriginalBatchSigner
}

func newOriginalBatchRuntime(application *hotstuff.FreshBatchApplication, executor *hotstuff.Executor, signers map[uint64]crypto.ConsensusSigner, validators *types.ValidatorSet, path string) (*originalBatchRuntime, error) {
	if application == nil {
		return nil, nil
	}
	runtime := &originalBatchRuntime{application: application, signers: make(map[uint64]*hotstuff.OriginalBatchSigner)}
	for _, domain := range application.ExecutionContract().Domains {
		signer := signers[domain.Lane]
		if signer == nil || signer.Domain() != domain || validators == nil || validators.Epoch != domain.Epoch {
			return nil, hotstuff.ErrBatchContract
		}
		member := validators.Validators[signer.IdentityID()]
		if member == nil || !member.IsActive || !bytes.Equal(member.PublicKey, signer.PublicKey()) {
			return nil, hotstuff.ErrBatchContract
		}
		boundary, err := hotstuff.NewOriginalBatchSigner(executor, application, signer, filepath.Join(path, fmt.Sprintf("lane-%d", domain.Lane)))
		if err != nil {
			return nil, err
		}
		runtime.signers[domain.Lane] = boundary
	}
	return runtime, nil
}

// SignRank is called after this executor's durable completion, before the
// orderer ACK. A crash redelivers the rank and retrieves the saved signatures.
// HTTP reads never create fresh signatures, including after old-key closure.
func (runtime *originalBatchRuntime) SignRank(output hotstuff.InstanceOutput) error {
	if runtime == nil {
		return nil
	}
	records, err := runtime.application.OriginalBatches(output.Rank)
	if err != nil {
		return err
	}
	for _, record := range records {
		signer := runtime.signers[record.Descriptor.Domain.Lane]
		if signer == nil {
			return hotstuff.ErrBatchMaterial
		}
		if _, err := signer.SignOrRetrieve(output.Rank, record.Descriptor.Begin.Position); err != nil {
			return err
		}
	}
	return nil
}

type originalBatchPage = hotstuff.OriginalBatchPage

func (runtime *originalBatchRuntime) page(rank, position uint64) (originalBatchPage, error) {
	if runtime == nil {
		return originalBatchPage{}, hotstuff.ErrBatchMaterial
	}
	records, err := runtime.application.OriginalBatches(rank)
	if err != nil {
		return originalBatchPage{}, err
	}
	for _, record := range records {
		if record.Descriptor.Begin.Position != position {
			continue
		}
		signer := runtime.signers[record.Descriptor.Domain.Lane]
		if signer == nil {
			return originalBatchPage{}, hotstuff.ErrBatchMaterial
		}
		share, err := signer.Retrieve(rank, position)
		if err != nil {
			return originalBatchPage{}, err
		}
		return originalBatchPage{record.Descriptor, record.Results, []hotstuff.OriginalBatchDone{share}}, nil
	}
	return originalBatchPage{}, hotstuff.ErrBatchMaterial
}

// Cursor-based batch reads share one descriptor/signature among all records.
// They require no unbounded server-side per-request index. The client trust
// file still fixes the original domain, contract, roster and fault bound.
func (runtime *originalBatchRuntime) register(mux *http.ServeMux) {
	for _, path := range []string{"/tx/batch", "/tx/batch-signature", "/tx/confirmation"} {
		mux.HandleFunc(path, methodGuard(http.MethodGet, func(w http.ResponseWriter, request *http.Request) {
			query := request.URL.Query()
			rank, err := strconv.ParseUint(query.Get("rank"), 10, 64)
			position, positionErr := strconv.ParseUint(query.Get("position"), 10, 64)
			if err != nil || positionErr != nil || rank == 0 || len(query["rank"]) != 1 || len(query["position"]) != 1 {
				http.Error(w, "one rank and position cursor are required", http.StatusBadRequest)
				return
			}
			page, err := runtime.page(rank, position)
			if err != nil {
				http.Error(w, "original execution evidence unavailable", http.StatusNotFound)
				return
			}
			var response any = page
			if request.URL.Path == "/tx/batch-signature" {
				response = hotstuff.OriginalBatchAttestation{Descriptor: page.Descriptor, Shares: page.Shares}
			}
			if request.URL.Path == "/tx/confirmation" {
				index, err := strconv.ParseUint(query.Get("index"), 10, 64)
				if err != nil || len(query["index"]) != 1 {
					http.Error(w, "one batch-relative result index is required", http.StatusBadRequest)
					return
				}
				proof, err := hotstuff.OriginalBatchProof(page.Results, index)
				if err != nil {
					http.Error(w, "original result unavailable", http.StatusNotFound)
					return
				}
				response = hotstuff.OriginalBatchConfirmation{Descriptor: page.Descriptor, Proof: proof, Shares: page.Shares}
			}
			raw, err := json.Marshal(response)
			if err != nil || len(raw) > 8<<20 {
				http.Error(w, "original batch response exceeds read limit", http.StatusUnprocessableEntity)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(raw)
		}))
	}
}
