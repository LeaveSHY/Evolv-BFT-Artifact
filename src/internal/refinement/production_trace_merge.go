package refinement

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// CanonicalSafetyTraceDescriptorV1 binds an already decoded trace to the
// logical source that was authorized to produce it.  It is intentionally a
// value-level adapter: production journal readers remain responsible for
// frame authentication, while this checker verifies the source, event chain,
// and cross-source ordering before a trace is consumed by a model checker.
//
// An empty Events slice is a valid empty journal, but it still participates in
// source-identity uniqueness.  This is why source validation happens before
// the empty-trace fast path.
type CanonicalSafetyTraceDescriptorV1 struct {
	Source TraceSourceV1
	Events []CanonicalSafetyEventV1
}

// CanonicalSafetyTraceDescriptorV2 is the strict descriptor envelope.  V1 is
// retained as a legacy adapter because some historical journals predate the
// shared dependency-key schema; a V2 descriptor is never allowed to use that
// fallback.
type CanonicalSafetyTraceDescriptorV2 struct {
	Source TraceSourceV1
	Events []CanonicalSafetyEventV1
}

var (
	// ErrCanonicalSafetyTraceMerge identifies a fail-closed merge rejection.
	// Callers should retain the error rather than treating a rejected trace as a
	// shorter successful prefix.
	ErrCanonicalSafetyTraceMerge = errors.New("refinement: canonical safety trace merge rejected")
	// ErrCanonicalSafetyTraceTopology identifies an ordering-key or dependency
	// violation in the optional explicit topology envelope.
	ErrCanonicalSafetyTraceTopology = errors.New("refinement: canonical safety trace topology rejected")
)

// Versioned error aliases keep V2 descriptor callers on the same fail-closed
// error identity as the V1 implementation.
var (
	ErrCanonicalSafetyTraceMergeV2    = ErrCanonicalSafetyTraceMerge
	ErrCanonicalSafetyTraceTopologyV2 = ErrCanonicalSafetyTraceTopology
)

// MergeCanonicalSafetyTraceDescriptorsV1 is the strict descriptor-level
// counterpart to MergeCanonicalSafetyTracesV1.  The older function accepts
// bare event slices and therefore cannot know the identity of an empty trace;
// this API keeps the source descriptor alongside the slice and closes that
// ambiguity before performing a deterministic merge.
//
// If any event carries a dependency_key envelope, every event in the input
// must carry one.  The envelope is deliberately optional for legacy source
// adapters whose production payload has not yet acquired a shared topology
// schema.  In that legacy case the function still validates source-local
// sequence/digest chains and uses the stable source-local fallback order, but
// it does not claim a rank/stage/lane topological guarantee.
func MergeCanonicalSafetyTraceDescriptorsV1(descriptors ...CanonicalSafetyTraceDescriptorV1) ([]CanonicalSafetyEventV1, error) {
	if len(descriptors) == 0 {
		return nil, nil
	}

	seenSources := make(map[TraceSourceV1]int, len(descriptors))
	merged := make([]mergeAuditEventV1, 0)
	anyTopology := false
	missingTopology := false

	for descriptorIndex, descriptor := range descriptors {
		if err := descriptor.Source.Validate(); err != nil {
			return nil, mergeAuditError(descriptorIndex, err)
		}
		if previousIndex, exists := seenSources[descriptor.Source]; exists {
			return nil, mergeAuditError(descriptorIndex, fmt.Errorf("%w: logical source %q appears in more than one descriptor (first descriptor %d)", ErrCanonicalSafetyTraceMerge, descriptor.Source, previousIndex))
		}
		// Record the identity even when Events is empty.  An empty source must
		// not be able to hide a duplicate descriptor.
		seenSources[descriptor.Source] = descriptorIndex

		if len(descriptor.Events) == 0 {
			continue
		}
		if descriptor.Events[0].Sequence != 1 {
			return nil, mergeAuditError(descriptorIndex, fmt.Errorf("%w: source %q must start at sequence 1, got %d", ErrCanonicalSafetyTraceMerge, descriptor.Source, descriptor.Events[0].Sequence))
		}

		trace := NewCanonicalSafetyTrace()
		for eventIndex, event := range descriptor.Events {
			if event.SourceJournal != descriptor.Source.String() {
				return nil, mergeAuditError(descriptorIndex, fmt.Errorf("%w: event %d source %q, want %q", ErrCanonicalSafetyTraceMerge, eventIndex, event.SourceJournal, descriptor.Source))
			}
			if err := trace.Append(event); err != nil {
				return nil, mergeAuditError(descriptorIndex, fmt.Errorf("%w: event %d: %v", ErrCanonicalSafetyTraceMerge, eventIndex, err))
			}
			topology, hasTopology, err := parseMergeAuditTopologyV1(event.Payload, event.Sequence)
			if err != nil {
				return nil, mergeAuditError(descriptorIndex, fmt.Errorf("event %d: %w", eventIndex, err))
			}
			if hasTopology {
				anyTopology = true
			} else {
				missingTopology = true
			}
			if err := validateMergeAuditNoOpV1(event); err != nil {
				return nil, mergeAuditError(descriptorIndex, fmt.Errorf("event %d: %w", eventIndex, err))
			}
			merged = append(merged, mergeAuditEventV1{
				event:       cloneEvent(event),
				topology:    topology,
				hasTopology: hasTopology,
				descriptor:  descriptorIndex,
				index:       eventIndex,
			})
		}
	}

	if anyTopology && missingTopology {
		return nil, fmt.Errorf("%w: dependency_key must be present on every event or none", ErrCanonicalSafetyTraceTopology)
	}

	if anyTopology {
		if err := validateMergeAuditTopologyV1(merged); err != nil {
			return nil, err
		}
		sort.SliceStable(merged, func(left, right int) bool {
			return compareMergeAuditTopologyV1(merged[left].topology, merged[right].topology) < 0
		})
	} else {
		// Keep the existing bounded fallback semantics for legacy event
		// families, but do not silently accept two events with a topology key
		// missing from only one family.
		sort.SliceStable(merged, func(left, right int) bool {
			if merged[left].event.Sequence != merged[right].event.Sequence {
				return merged[left].event.Sequence < merged[right].event.Sequence
			}
			if merged[left].event.SourceJournal != merged[right].event.SourceJournal {
				return merged[left].event.SourceJournal < merged[right].event.SourceJournal
			}
			return bytes.Compare(merged[left].event.EventDigest[:], merged[right].event.EventDigest[:]) < 0
		})
	}

	result := make([]CanonicalSafetyEventV1, len(merged))
	for index, item := range merged {
		result[index] = cloneEvent(item.event)
	}
	return result, nil
}

// MergeCanonicalSafetyTraceDescriptorsV2 is the strict descriptor-level
// merger.  Unlike the V1 compatibility facade, every event in every non-empty
// descriptor must carry a complete dependency_key.  Empty descriptors still
// participate in source uniqueness checks, but do not manufacture a topology
// event of their own.
func MergeCanonicalSafetyTraceDescriptorsV2(descriptors ...CanonicalSafetyTraceDescriptorV2) ([]CanonicalSafetyEventV1, error) {
	if len(descriptors) == 0 {
		return nil, nil
	}

	seenSources := make(map[TraceSourceV1]int, len(descriptors))
	merged := make([]mergeAuditEventV1, 0)
	for descriptorIndex, descriptor := range descriptors {
		if err := descriptor.Source.Validate(); err != nil {
			return nil, mergeAuditError(descriptorIndex, err)
		}
		if previousIndex, exists := seenSources[descriptor.Source]; exists {
			return nil, mergeAuditError(descriptorIndex, fmt.Errorf("%w: logical source %q appears in more than one descriptor (first descriptor %d)", ErrCanonicalSafetyTraceMergeV2, descriptor.Source, previousIndex))
		}
		seenSources[descriptor.Source] = descriptorIndex
		if len(descriptor.Events) == 0 {
			continue
		}
		if descriptor.Events[0].Sequence != 1 {
			return nil, mergeAuditError(descriptorIndex, fmt.Errorf("%w: source %q must start at sequence 1, got %d", ErrCanonicalSafetyTraceMergeV2, descriptor.Source, descriptor.Events[0].Sequence))
		}

		trace := NewCanonicalSafetyTrace()
		for eventIndex, event := range descriptor.Events {
			if event.SourceJournal != descriptor.Source.String() {
				return nil, mergeAuditError(descriptorIndex, fmt.Errorf("%w: event %d source %q, want %q", ErrCanonicalSafetyTraceMergeV2, eventIndex, event.SourceJournal, descriptor.Source))
			}
			if err := trace.Append(event); err != nil {
				return nil, mergeAuditError(descriptorIndex, fmt.Errorf("%w: event %d: %v", ErrCanonicalSafetyTraceMergeV2, eventIndex, err))
			}
			topology, hasTopology, err := parseMergeAuditTopologyV1(event.Payload, event.Sequence)
			if err != nil {
				return nil, mergeAuditError(descriptorIndex, fmt.Errorf("event %d: %w", eventIndex, err))
			}
			if !hasTopology {
				return nil, mergeAuditError(descriptorIndex, fmt.Errorf("%w: event %d is missing a complete dependency_key", ErrCanonicalSafetyTraceTopologyV2, eventIndex))
			}
			if err := validateMergeAuditNoOpV1(event); err != nil {
				return nil, mergeAuditError(descriptorIndex, fmt.Errorf("event %d: %w", eventIndex, err))
			}
			merged = append(merged, mergeAuditEventV1{
				event:       cloneEvent(event),
				topology:    topology,
				hasTopology: true,
				descriptor:  descriptorIndex,
				index:       eventIndex,
			})
		}
	}

	if err := validateMergeAuditTopologyV1(merged); err != nil {
		return nil, err
	}
	for _, item := range merged {
		if err := validateStrictCanonicalSafetyEventPayloadV2(item.event.Kind, item.event.Payload); err != nil {
			return nil, mergeAuditError(item.descriptor, fmt.Errorf("%w: event %d (%s): %v", ErrStrictCanonicalSafetyEvent, item.index, item.event.Kind, err))
		}
	}
	sort.SliceStable(merged, func(left, right int) bool {
		return compareMergeAuditTopologyV1(merged[left].topology, merged[right].topology) < 0
	})
	result := make([]CanonicalSafetyEventV1, len(merged))
	for index, item := range merged {
		result[index] = cloneEvent(item.event)
	}
	return result, nil
}

type mergeAuditEventV1 struct {
	event       CanonicalSafetyEventV1
	topology    mergeAuditTopologyV1
	hasTopology bool
	descriptor  int
	index       int
}

// mergeAuditTopologyV1 is a deliberately explicit, payload-level topology
// key.  It is not inferred from an arbitrary field name: callers that need a
// cross-journal topological guarantee must emit the closed dependency_key
// envelope.  source_sequence is checked against the canonical event sequence
// so a copied/relabelled source frame cannot reuse a different local cursor.
type mergeAuditTopologyV1 struct {
	ID             string
	Rank           uint64
	Stage          string
	Lane           uint64
	SourceSequence uint64
	DependsOn      []string
}

type mergeAuditTopologyKeyV1 struct {
	Rank           uint64
	Stage          string
	Lane           uint64
	SourceSequence uint64
}

func validateMergeAuditTopologyV1(events []mergeAuditEventV1) error {
	byDependencyID := make(map[string]mergeAuditEventV1, len(events))
	byTopology := make(map[mergeAuditTopologyKeyV1]mergeAuditEventV1, len(events))
	for _, item := range events {
		key := item.topology
		if previous, exists := byDependencyID[key.ID]; exists {
			if sameMergeAuditTopologyV1(previous.topology, key) {
				return fmt.Errorf("%w: duplicate dependency key %q at descriptors %d/%d", ErrCanonicalSafetyTraceTopology, key.ID, previous.descriptor, item.descriptor)
			}
			return fmt.Errorf("%w: conflicting dependency key %q at descriptors %d/%d", ErrCanonicalSafetyTraceTopology, key.ID, previous.descriptor, item.descriptor)
		}
		byDependencyID[key.ID] = item

		topologyID := mergeAuditTopologyKeyV1{
			Rank:           key.Rank,
			Stage:          key.Stage,
			Lane:           key.Lane,
			SourceSequence: key.SourceSequence,
		}
		if previous, exists := byTopology[topologyID]; exists {
			return fmt.Errorf("%w: non-unique topological key (%d,%q,%d,%d) at descriptors %d/%d", ErrCanonicalSafetyTraceTopology, key.Rank, key.Stage, key.Lane, key.SourceSequence, previous.descriptor, item.descriptor)
		}
		byTopology[topologyID] = item
	}

	for _, item := range events {
		for _, dependencyID := range item.topology.DependsOn {
			dependency, exists := byDependencyID[dependencyID]
			if !exists {
				return fmt.Errorf("%w: dependency key %q references unknown key %q", ErrCanonicalSafetyTraceTopology, item.topology.ID, dependencyID)
			}
			if compareMergeAuditTopologyV1(dependency.topology, item.topology) >= 0 {
				return fmt.Errorf("%w: dependency key %q is not strictly before dependent key %q", ErrCanonicalSafetyTraceTopology, dependencyID, item.topology.ID)
			}
		}
	}
	return nil
}

func parseMergeAuditTopologyV1(payload json.RawMessage, eventSequence uint64) (mergeAuditTopologyV1, bool, error) {
	canonical, err := canonicalJSON(payload)
	if err != nil {
		return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: canonical payload: %v", ErrCanonicalSafetyTraceTopology, err)
	}
	fields, err := decodeTraceJSONObject(canonical, "merge-audit event payload")
	if err != nil {
		// Existing typed event payloads are not required to be objects by the
		// event carrier.  They simply have no optional topology envelope.
		return mergeAuditTopologyV1{}, false, nil
	}
	rawKey, present := fields["dependency_key"]
	if !present {
		return mergeAuditTopologyV1{}, false, nil
	}
	if isJSONNull(rawKey) {
		return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: dependency_key must not be null", ErrCanonicalSafetyTraceTopology)
	}

	keyFields, err := dependencyKeyFieldsV1(rawKey)
	if err != nil {
		return mergeAuditTopologyV1{}, false, err
	}
	var key mergeAuditTopologyV1
	if raw, ok := keyFields["id"]; !ok {
		return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: dependency_key is missing id", ErrCanonicalSafetyTraceTopology)
	} else if err := json.Unmarshal(raw, &key.ID); err != nil || strings.TrimSpace(key.ID) == "" || key.ID != strings.TrimSpace(key.ID) {
		return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: dependency_key id must be a non-empty string", ErrCanonicalSafetyTraceTopology)
	}
	if err := decodeMergeAuditUint64(keyFields, "rank", &key.Rank); err != nil {
		return mergeAuditTopologyV1{}, false, err
	}
	if raw, ok := keyFields["stage"]; !ok {
		return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: dependency_key is missing stage", ErrCanonicalSafetyTraceTopology)
	} else if err := json.Unmarshal(raw, &key.Stage); err != nil || strings.TrimSpace(key.Stage) == "" || key.Stage != strings.TrimSpace(key.Stage) {
		return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: dependency_key stage must be a non-empty string", ErrCanonicalSafetyTraceTopology)
	}
	if err := decodeMergeAuditUint64(keyFields, "lane", &key.Lane); err != nil {
		return mergeAuditTopologyV1{}, false, err
	}
	if err := decodeMergeAuditUint64(keyFields, "source_sequence", &key.SourceSequence); err != nil {
		return mergeAuditTopologyV1{}, false, err
	}
	if key.SourceSequence != eventSequence {
		return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: dependency_key source_sequence %d does not match event sequence %d", ErrCanonicalSafetyTraceTopology, key.SourceSequence, eventSequence)
	}
	if raw, ok := keyFields["depends_on"]; ok {
		if isJSONNull(raw) {
			return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: dependency_key depends_on must be an array of strings", ErrCanonicalSafetyTraceTopology)
		}
		if err := json.Unmarshal(raw, &key.DependsOn); err != nil {
			return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: dependency_key depends_on must be an array of strings", ErrCanonicalSafetyTraceTopology)
		}
		seen := make(map[string]struct{}, len(key.DependsOn))
		for _, dependencyID := range key.DependsOn {
			if strings.TrimSpace(dependencyID) == "" || dependencyID != strings.TrimSpace(dependencyID) {
				return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: dependency_key depends_on contains an invalid ID", ErrCanonicalSafetyTraceTopology)
			}
			if _, exists := seen[dependencyID]; exists {
				return mergeAuditTopologyV1{}, false, fmt.Errorf("%w: dependency_key %q repeats dependency %q", ErrCanonicalSafetyTraceTopology, key.ID, dependencyID)
			}
			seen[dependencyID] = struct{}{}
		}
	}
	return key, true, nil
}

func dependencyKeyFieldsV1(raw json.RawMessage) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) > 0 && bytes.TrimSpace(raw)[0] == '"' {
		var id string
		if err := json.Unmarshal(raw, &id); err != nil {
			return nil, fmt.Errorf("%w: dependency_key string is invalid: %v", ErrCanonicalSafetyTraceTopology, err)
		}
		return map[string]json.RawMessage{"id": raw}, nil
	}
	fields, err := decodeTraceJSONObject(raw, "dependency_key")
	if err != nil {
		return nil, fmt.Errorf("%w: dependency_key must be an object", ErrCanonicalSafetyTraceTopology)
	}
	for field := range fields {
		switch field {
		case "id", "rank", "stage", "lane", "source_sequence", "depends_on":
		default:
			return nil, fmt.Errorf("%w: unknown dependency_key field %q", ErrCanonicalSafetyTraceTopology, field)
		}
	}
	return fields, nil
}

func decodeMergeAuditUint64(fields map[string]json.RawMessage, field string, target *uint64) error {
	raw, ok := fields[field]
	if !ok || isJSONNull(raw) {
		return fmt.Errorf("%w: dependency_key is missing %s", ErrCanonicalSafetyTraceTopology, field)
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("%w: dependency_key %s must be a non-negative integer: %v", ErrCanonicalSafetyTraceTopology, field, err)
	}
	return nil
}

func validateMergeAuditNoOpV1(event CanonicalSafetyEventV1) error {
	if event.Kind != EventNoOp {
		return nil
	}
	fields, err := decodeTraceJSONObject(event.Payload, "explicit no-op payload")
	if err != nil {
		return fmt.Errorf("%w: EventNoOp requires an explicit stuttering proof", ErrCanonicalSafetyTraceMerge)
	}
	for field := range fields {
		switch field {
		case "pre_state", "post_state", "event_fields", "dependency_key":
			// dependency_key is the optional cross-source ordering envelope;
			// the three state fields are the complete stuttering proof.
		default:
			return fmt.Errorf("%w: unknown EventNoOp payload field %q", ErrCanonicalSafetyTraceMerge, field)
		}
	}
	if err := requireTraceFields(fields, "pre_state", "post_state", "event_fields"); err != nil {
		return fmt.Errorf("%w: %v", ErrCanonicalSafetyTraceMerge, err)
	}
	pre, err := canonicalJSON(fields["pre_state"])
	if err != nil {
		return fmt.Errorf("%w: no-op pre_state: %v", ErrCanonicalSafetyTraceMerge, err)
	}
	post, err := canonicalJSON(fields["post_state"])
	if err != nil {
		return fmt.Errorf("%w: no-op post_state: %v", ErrCanonicalSafetyTraceMerge, err)
	}
	if !bytes.Equal(pre, post) {
		return fmt.Errorf("%w: no-op pre_state and post_state differ", ErrCanonicalSafetyTraceMerge)
	}
	eventFields, err := canonicalJSON(fields["event_fields"])
	if err != nil || !bytes.Equal(eventFields, []byte("{}")) {
		return fmt.Errorf("%w: no-op event_fields must be the empty object", ErrCanonicalSafetyTraceMerge)
	}
	return nil
}

func sameMergeAuditTopologyV1(left, right mergeAuditTopologyV1) bool {
	if left.ID != right.ID || left.Rank != right.Rank || left.Stage != right.Stage || left.Lane != right.Lane || left.SourceSequence != right.SourceSequence {
		return false
	}
	if len(left.DependsOn) != len(right.DependsOn) {
		return false
	}
	for index := range left.DependsOn {
		if left.DependsOn[index] != right.DependsOn[index] {
			return false
		}
	}
	return true
}

func compareMergeAuditTopologyV1(left, right mergeAuditTopologyV1) int {
	if left.Rank < right.Rank {
		return -1
	}
	if left.Rank > right.Rank {
		return 1
	}
	if left.Stage < right.Stage {
		return -1
	}
	if left.Stage > right.Stage {
		return 1
	}
	if left.Lane < right.Lane {
		return -1
	}
	if left.Lane > right.Lane {
		return 1
	}
	if left.SourceSequence < right.SourceSequence {
		return -1
	}
	if left.SourceSequence > right.SourceSequence {
		return 1
	}
	return strings.Compare(left.ID, right.ID)
}

func mergeAuditError(index int, err error) error {
	return fmt.Errorf("refinement: trace descriptor %d: %w", index, err)
}
