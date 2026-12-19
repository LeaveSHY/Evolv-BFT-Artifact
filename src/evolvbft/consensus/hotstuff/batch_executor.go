package hotstuff

import "evolvbft/evolvbft/types"

// NewFreshBatchExecutor fixes the initial lane domains from the original
// application contract before returning a strict executor. It is a bootstrap
// constructor, not a runtime domain-mutation capability. Existing executor
// records must reconcile with this same fresh-history application; legacy
// roots or snapshots cannot be adopted through this path.
func NewFreshBatchExecutor(initial *types.ValidatorSet, store ReceiptStore, application *FreshBatchApplication, authority CertifiedInstallationAuthority) (*Executor, error) {
	if application == nil || application.contract.Validate() != nil {
		return nil, ErrBatchContract
	}
	domains := make(map[uint64]types.SigningDomain, len(application.contract.Domains))
	for _, domain := range application.contract.Domains {
		if initial == nil || initial.Epoch != domain.Epoch {
			return nil, ErrBatchContract
		}
		domains[domain.Lane] = domain
	}
	return newProductionExecutor(initial, store, application, domains, authority)
}
