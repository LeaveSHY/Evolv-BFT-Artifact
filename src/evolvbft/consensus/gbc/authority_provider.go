package gbc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"

	"evolvbft/evolvbft/types"
)

// DurableStateSyncAuthorityProvider reconstructs StateSync V2 authority from
// the append-only GBC state store.  It deliberately has no certificate input:
// a candidate certificate is evidence to verify, not a source of verifier
// authority.
type DurableStateSyncAuthorityProvider struct {
	store NodeStateStore
}

// ErrStateSyncAuthorityUnavailable classifies a durable-authority lookup that
// cannot presently supply a verifier-owned context.  In particular, a fresh
// genesis state has no rotation record yet; callers must keep the candidate
// rotation in flight (or fail closed) rather than treating its certificate as
// a substitute authority source.
var ErrStateSyncAuthorityUnavailable = errors.New("gbc: state-sync authority unavailable")

var _ CommitteeRotationStateSyncAuthorityProvider = (*DurableStateSyncAuthorityProvider)(nil)

// NewDurableStateSyncAuthorityProvider binds a state-sync authority provider
// to a durable GBC state store.  Store failures and missing authority are
// reported by ResolveStateSyncAuthorityContext so construction remains free of
// I/O and callers can install the provider before the first rotation.
func NewDurableStateSyncAuthorityProvider(store NodeStateStore) *DurableStateSyncAuthorityProvider {
	return &DurableStateSyncAuthorityProvider{store: store}
}

// ResolveStateSyncAuthorityContext returns the context from the one durable
// RotationAuthorityRecordV1 whose complete selector matches query.  Every
// durable authority record is validated before selection; this keeps a custom
// or corrupted store from turning an unrelated invalid record into an
// apparently valid authority source.
func (p *DurableStateSyncAuthorityProvider) ResolveStateSyncAuthorityContext(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
	if p == nil || isNilDurableAuthorityStore(p.store) {
		return types.StateSyncAuthorityContextV2{}, fmt.Errorf("%w: durable state-sync authority provider has no state store", ErrStateSyncAuthorityUnavailable)
	}
	if err := validateDurableAuthorityQuery(query); err != nil {
		return types.StateSyncAuthorityContextV2{}, fmt.Errorf("gbc: invalid state-sync authority query: %w", err)
	}

	state, err := p.store.Load()
	if err != nil {
		return types.StateSyncAuthorityContextV2{}, fmt.Errorf("%w: load durable state for state-sync authority: %w", ErrStateSyncAuthorityUnavailable, err)
	}
	if state == nil {
		return types.StateSyncAuthorityContextV2{}, fmt.Errorf("%w: durable state-sync authority record is missing", ErrStateSyncAuthorityUnavailable)
	}
	if err := validateRotationAuthoritySeeds(state.RotationAuthoritySeeds); err != nil {
		return types.StateSyncAuthorityContextV2{}, fmt.Errorf("gbc: validate durable state-sync authority seeds: %w", err)
	}
	if err := validateRotationAuthorityRecords(state.RotationAuthorityRecords); err != nil {
		return types.StateSyncAuthorityContextV2{}, fmt.Errorf("gbc: validate durable state-sync authority records: %w", err)
	}

	var matchedSeed *RotationAuthoritySeedV1
	for index := range state.RotationAuthoritySeeds {
		seed := state.RotationAuthoritySeeds[index]
		if !durableAuthoritySeedMatchesQuery(seed, query) {
			continue
		}
		if matchedSeed != nil {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("gbc: duplicate durable state-sync authority seeds for entry height %d target %d", query.EntryHeight, query.TargetIdentity)
		}
		copy := cloneRotationAuthoritySeed(seed)
		matchedSeed = &copy
	}

	var matched *RotationAuthorityRecordV1
	for index := range state.RotationAuthorityRecords {
		record := state.RotationAuthorityRecords[index]
		if !durableAuthorityRecordMatchesQuery(record, query) {
			continue
		}
		if matched != nil {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("gbc: duplicate durable state-sync authority records for entry height %d target %d", query.EntryHeight, query.TargetIdentity)
		}
		copy := cloneRotationAuthorityRecord(record)
		matched = &copy
	}
	if matched == nil {
		if matchedSeed == nil {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("%w: no durable state-sync authority record or seed matches entry height %d target %d", ErrStateSyncAuthorityUnavailable, query.EntryHeight, query.TargetIdentity)
		}
		return cloneStateSyncAuthorityContext(matchedSeed.Context), nil
	}
	if matchedSeed != nil && !sameStateSyncAuthorityContextV2(matchedSeed.Context, matched.Context) {
		return types.StateSyncAuthorityContextV2{}, fmt.Errorf("gbc: durable state-sync authority seed conflicts with certificate-bound record for entry height %d target %d", query.EntryHeight, query.TargetIdentity)
	}
	return cloneStateSyncAuthorityContext(matched.Context), nil
}

func isNilDurableAuthorityStore(store NodeStateStore) bool {
	if store == nil {
		return true
	}
	value := reflect.ValueOf(store)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func validateDurableAuthorityQuery(query CommitteeRotationAuthorityQuery) error {
	for name, digest := range map[string][]byte{
		"entry":              query.EntryDigest,
		"predecessor prefix": query.PredecessorPrefixDigest,
		"new committee":      query.NewCommitteeDigest,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("%s digest has size %d", name, len(digest))
		}
	}
	if query.EntryHeight == 0 || query.PredecessorHeight >= query.EntryHeight || query.EntryHeight-query.PredecessorHeight != 1 {
		return errors.New("entry and predecessor heights are not consecutive")
	}
	if query.NewCommitteeVersion <= query.OldCommitteeVersion {
		return errors.New("committee versions are not an increasing rotation")
	}
	return nil
}

func durableAuthorityRecordMatchesQuery(record RotationAuthorityRecordV1, query CommitteeRotationAuthorityQuery) bool {
	entryDigest, entryErr := hex.DecodeString(record.EntryDigestHex)
	predecessorPrefixDigest, predecessorErr := hex.DecodeString(record.PredecessorPrefixDigestHex)
	newCommitteeDigest, committeeErr := hex.DecodeString(record.NewCommitteeDigestHex)
	if entryErr != nil || predecessorErr != nil || committeeErr != nil {
		return false
	}
	return bytes.Equal(entryDigest, query.EntryDigest) &&
		record.EntryHeight == query.EntryHeight &&
		record.PredecessorHeight == query.PredecessorHeight &&
		bytes.Equal(predecessorPrefixDigest, query.PredecessorPrefixDigest) &&
		record.OldCommitteeVersion == query.OldCommitteeVersion &&
		record.NewCommitteeVersion == query.NewCommitteeVersion &&
		bytes.Equal(newCommitteeDigest, query.NewCommitteeDigest) &&
		record.TargetIdentity == query.TargetIdentity
}

func durableAuthoritySeedMatchesQuery(seed RotationAuthoritySeedV1, query CommitteeRotationAuthorityQuery) bool {
	entryDigest, entryErr := hex.DecodeString(seed.EntryDigestHex)
	predecessorPrefixDigest, predecessorErr := hex.DecodeString(seed.PredecessorPrefixDigestHex)
	newCommitteeDigest, committeeErr := hex.DecodeString(seed.NewCommitteeDigestHex)
	if entryErr != nil || predecessorErr != nil || committeeErr != nil {
		return false
	}
	return bytes.Equal(entryDigest, query.EntryDigest) &&
		seed.EntryHeight == query.EntryHeight &&
		seed.PredecessorHeight == query.PredecessorHeight &&
		bytes.Equal(predecessorPrefixDigest, query.PredecessorPrefixDigest) &&
		seed.OldCommitteeVersion == query.OldCommitteeVersion &&
		seed.NewCommitteeVersion == query.NewCommitteeVersion &&
		bytes.Equal(newCommitteeDigest, query.NewCommitteeDigest) &&
		seed.TargetIdentity == query.TargetIdentity
}
