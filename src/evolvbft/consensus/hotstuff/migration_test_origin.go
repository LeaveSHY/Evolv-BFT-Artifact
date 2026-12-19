package hotstuff

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"

	"evolvbft/evolvbft/consensus/reconfig"
)

// OriginalMigrationTestOriginV3 is an isolated assembly input, not a production
// bootstrap. The envelope verifier authenticates bytes; this constructor also
// validates the actual execution contract consumed by the application.
type OriginalMigrationTestOriginV3 struct {
	origin   reconfig.MigrationOriginV3
	contract BatchExecutionContract
}

type originalMigrationExecutorOwnerV3 struct {
	Origin reconfig.MigrationOriginV3
	Node   uint64
}

func NewOriginalMigrationTestOriginV3(genesis reconfig.VerifiedMigrationTestGenesisV3) (OriginalMigrationTestOriginV3, error) {
	var result OriginalMigrationTestOriginV3
	body, err := genesis.Genesis()
	if err != nil || strictBatchJSON(body.Contract, &result.contract) != nil || result.contract.Validate() != nil {
		return result, ErrBatchContract
	}
	c := result.contract
	if !bytes.Equal(c.Digest(), body.Origin.Contract) || c.FirstRank != body.Origin.FirstRank || c.PolicyVersion != body.Origin.Policy || c.Generation != body.Origin.Generation || len(c.Domains) != len(body.Origin.Domains) {
		return result, ErrBatchContract
	}
	for lane, domain := range c.Domains {
		if domain != body.Origin.Domains[lane] {
			return result, ErrBatchContract
		}
	}
	result.origin = body.Origin
	return result, nil
}

func (o OriginalMigrationTestOriginV3) Origin() (reconfig.MigrationOriginV3, error) {
	if o.contract.Validate() != nil || o.origin.Validate() != nil || !bytes.Equal(o.contract.Digest(), o.origin.Contract) {
		return reconfig.MigrationOriginV3{}, ErrBatchContract
	}
	return referenceClone(o.origin), nil
}

func (o OriginalMigrationTestOriginV3) NewApplication(path string, config ReferenceConfig, policy ReferencePolicy) (*FreshBatchApplication, error) {
	if _, err := o.Origin(); err != nil {
		return nil, err
	}
	app, err := NewFreshBatchApplication(path, o.contract, config, policy)
	if err != nil {
		return nil, err
	}
	err = app.withState(func(state *batchApplicationState) error {
		cell := app.cell("authenticated-test-origin", "evolvbft.original-migration-application-origin.v3")
		raw, err := json.Marshal(o.origin)
		if err != nil {
			return err
		}
		if original, _, err := cell.InspectFrame(); err == nil {
			if !bytes.Equal(original, raw) {
				return ErrBatchContract
			}
			return cell.Save(original)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if len(state.intents) != 0 {
			return ErrBatchContract
		}
		return cell.Save(raw)
	})
	if err != nil {
		return nil, err
	}
	return app, nil
}

// EngineOptions binds the reporting path to this node's real global executor
// and its original application. It grants no startup, candidate or migration
// permission, and is never called by the default production command assembly.
func (o OriginalMigrationTestOriginV3) EngineOptions(base EngineOptions, node, lane uint64, historyPath string, executor *Executor) (EngineOptions, error) {
	origin, err := o.Origin()
	if err != nil || executor == nil || lane >= uint64(len(origin.Domains)) || base.AllowLegacyExperimentKeys || base.ConsensusSigner == nil || base.KeyRegistry == nil || base.ConsensusSafetyStore == nil || base.ConsensusSigner.IdentityID() != node || base.ConsensusSigner.Domain() != origin.Domains[lane] || !bytes.Equal(base.ConsensusSigner.PublicKey(), origin.DataKeys[lane][node]) {
		return EngineOptions{}, ErrBatchContract
	}
	executor.mu.RLock()
	app, ok := executor.durableApplication.(*FreshBatchApplication)
	store, fenced := executor.receiptStore, executor.recoveryFence
	executor.mu.RUnlock()
	if !ok || app == nil || store == nil || fenced || !bytes.Equal(app.ExecutionContract().Digest(), origin.Contract) {
		return EngineOptions{}, ErrBatchContract
	}
	raw, err := app.cell("authenticated-test-origin", "evolvbft.original-migration-application-origin.v3").Load()
	expected, _ := json.Marshal(origin)
	if err != nil || !bytes.Equal(raw, expected) {
		return EngineOptions{}, ErrBatchContract
	}
	// Sharing public history or a contract does not make another executor's
	// effects local. Fix the owner before either execution or original voting.
	// The same node may attach all its lanes to this one ordered executor.
	executor.commitMu.Lock()
	err = app.withState(func(state *batchApplicationState) error {
		cell := app.cell("authenticated-test-owner", "evolvbft.original-migration-executor-owner.v3")
		raw, err := json.Marshal(originalMigrationExecutorOwnerV3{origin, node})
		if err != nil {
			return err
		}
		if original, _, err := cell.InspectFrame(); err == nil {
			if !bytes.Equal(original, raw) {
				return ErrBatchContract
			}
			return cell.Save(original)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		receipts, err := store.LoadReceipts()
		if err != nil || len(receipts) != 0 || len(state.intents) != 0 {
			return ErrBatchContract
		}
		return cell.Save(raw)
	})
	executor.commitMu.Unlock()
	if err != nil {
		return EngineOptions{}, err
	}
	history, err := o.NewHistory(historyPath, node, lane)
	if err != nil {
		return EngineOptions{}, err
	}
	base.OriginalHistory, base.OriginalMigrationExecutor = history, executor
	return base, nil
}

func (o OriginalMigrationTestOriginV3) NewHistory(path string, node, lane uint64) (*OriginalConsensusHistory, error) {
	origin, err := o.Origin()
	if err != nil || lane >= uint64(len(origin.Domains)) || origin.DataKeys[lane][node] == nil {
		return nil, ErrBatchContract
	}
	h, err := NewOriginalConsensusHistory(path, node, origin.Domains[lane], origin.Contract)
	if err != nil {
		return nil, err
	}
	err = h.locked(func() error {
		cell := h.cell("authenticated-test-origin")
		raw, err := json.Marshal(origin)
		if err != nil {
			return err
		}
		if original, _, err := cell.InspectFrame(); err == nil {
			if !bytes.Equal(original, raw) {
				return ErrBatchContract
			}
			return cell.Save(original)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		records, err := h.recordsLocked()
		if err != nil || len(records) != 0 {
			return ErrBatchContract
		}
		return cell.Save(raw)
	})
	if err != nil {
		return nil, err
	}
	return h, nil
}
