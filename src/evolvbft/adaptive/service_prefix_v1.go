package adaptive

import "errors"

var ErrServicePrefix = errors.New("adaptive: infeasible or stale service prefix")

// ServiceBudgetV1 records amounts in contract-defined integer units, not
// measured rates inferred from observations. Rows are lanes; columns are shared
// resources. Non-lane consumers (control, return, learning) occupy Reserved.
type ServiceBudgetV1 struct {
	Binding  uint64
	Capacity []uint64
	Reserved []uint64
	Lanes    [][]uint64
}

type ServiceEditV1 struct {
	Lane   int
	Demand []uint64
}

// ValidateServicePrefixesV1 checks the supplied canonical order, including
// every partially completed prefix. It does not authorize an edit, install
// policy, or replace the runtime binding/receipt/persistence checks.
func ValidateServicePrefixesV1(state ServiceBudgetV1, expected uint64, edits []ServiceEditV1) error {
	if expected == 0 || state.Binding != expected || len(state.Capacity) == 0 || len(state.Capacity) != len(state.Reserved) || len(state.Lanes) == 0 {
		return ErrServicePrefix
	}
	lanes := make([][]uint64, len(state.Lanes))
	for i, lane := range state.Lanes {
		if len(lane) != len(state.Capacity) {
			return ErrServicePrefix
		}
		lanes[i] = append([]uint64(nil), lane...)
	}
	valid := func() bool {
		for resource, capacity := range state.Capacity {
			if capacity == 0 || state.Reserved[resource] > capacity {
				return false
			}
			remaining := capacity - state.Reserved[resource]
			for _, lane := range lanes {
				if lane[resource] > remaining {
					return false
				}
				remaining -= lane[resource]
			}
		}
		return true
	}
	if !valid() {
		return ErrServicePrefix
	}
	seen := make(map[int]bool)
	for _, edit := range edits {
		if edit.Lane < 0 || edit.Lane >= len(lanes) || seen[edit.Lane] || len(edit.Demand) != len(state.Capacity) {
			return ErrServicePrefix
		}
		seen[edit.Lane] = true
		lanes[edit.Lane] = append([]uint64(nil), edit.Demand...)
		if !valid() {
			return ErrServicePrefix
		}
	}
	return nil
}
