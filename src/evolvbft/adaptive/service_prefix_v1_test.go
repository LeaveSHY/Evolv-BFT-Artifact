package adaptive

import (
	"math"
	"reflect"
	"testing"
)

func TestServicePrefixV1RejectsFinalOnlyAndAcceptsLegalOrder(t *testing.T) {
	s := ServiceBudgetV1{Binding: 1, Capacity: []uint64{8}, Reserved: []uint64{2}, Lanes: [][]uint64{{2}, {4}}}
	bad := []ServiceEditV1{{Lane: 0, Demand: []uint64{4}}, {Lane: 1, Demand: []uint64{2}}}
	if ValidateServicePrefixesV1(s, 1, bad) == nil {
		t.Fatal("unsafe intermediate allocation accepted")
	}
	good := []ServiceEditV1{bad[1], bad[0]}
	if err := ValidateServicePrefixesV1(s, 1, good); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.Lanes, [][]uint64{{2}, {4}}) {
		t.Fatal("validation mutated live allocation")
	}
	partial := s
	partial.Lanes = [][]uint64{{2}, {2}}
	if err := ValidateServicePrefixesV1(partial, 1, good[1:]); err != nil {
		t.Fatal("legal retained prefix cannot continue", err)
	}
	partial.Binding = 2
	if ValidateServicePrefixesV1(partial, 1, good[1:]) == nil {
		t.Fatal("stale retry accepted")
	}
}

func TestServicePrefixV1CountsSharedReservationsAndRejectsOverflow(t *testing.T) {
	s := ServiceBudgetV1{Binding: 1, Capacity: []uint64{math.MaxUint64, 10}, Reserved: []uint64{1, 1}, Lanes: [][]uint64{{math.MaxUint64, 1}, {1, 1}}}
	if ValidateServicePrefixesV1(s, 1, nil) == nil {
		t.Fatal("overflow accepted")
	}
	s.Lanes = [][]uint64{{1, 4}, {1, 6}}
	if ValidateServicePrefixesV1(s, 1, nil) == nil {
		t.Fatal("control/return reservation ignored")
	}
	s.Lanes = [][]uint64{{1, 4}, {1, 5}}
	if err := ValidateServicePrefixesV1(s, 1, nil); err != nil {
		t.Fatal(err)
	}
	if ValidateServicePrefixesV1(s, 1, []ServiceEditV1{{Lane: 0, Demand: []uint64{1, 3}}, {Lane: 0, Demand: []uint64{1, 4}}}) == nil {
		t.Fatal("duplicate lane edit accepted")
	}
}
