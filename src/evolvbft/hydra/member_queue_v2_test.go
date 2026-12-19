package hydra

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
)

func queueFixtureV2() (*TCM, MemberQueueContractV2, ed25519.PrivateKey) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	pub := key.Public().(ed25519.PublicKey)
	initial := &Configuration{ID: 1, Validators: map[uint64]*Validator{1: {ID: 1, PublicKey: pub, Power: 1, IsActive: true}}, QuorumSize: 1}
	c := MemberQueueContractV2{History: "isolated", Config: 1, Policy: 1, Initial: initial, Limit: 4, Submitters: map[uint64]ed25519.PublicKey{1: pub}, Candidates: map[uint64]*Validator{2: {ID: 2, PublicKey: pub, Power: 1, IsActive: true}}}
	return NewTemporaryConfigurationManager(initial), c, key
}
func queueOperationV2(c MemberQueueContractV2, key ed25519.PrivateKey, join bool) MemberQueueOperationV2 {
	r := &MemberRequest{Type: RequestLeave, ID: 1}
	if join {
		r = &MemberRequest{Type: RequestJoin, ID: 2, PublicKey: bytes.Clone(c.Candidates[2].PublicKey), Power: 1}
	}
	op := MemberQueueOperationV2{History: c.History, Config: c.Config, Policy: c.Policy, ActionPlan: "original-plan", Submitter: 1, Request: r}
	op.Signature = ed25519.Sign(key, MemberQueueSigningBytesV2(op))
	return op
}
func TestMemberQueueV2LostReturnRestartAndNoCompletionAuthority(t *testing.T) {
	m, c, key := queueFixtureV2()
	dir := filepath.Join(t.TempDir(), "queue")
	if err := m.AttachIsolatedMemberQueueV2(dir, c, true); err != nil {
		t.Fatal(err)
	}
	op := queueOperationV2(c, key, true)
	m.queueV2.afterAccept = func() error { return errors.New("lost acceptance return") }
	if _, err := m.AcceptMemberRequestV2("join-original", op); err == nil {
		t.Fatal("failure not injected")
	}
	if len(m.GetPendingJoins()) != 1 {
		t.Fatal("actual queue not reached")
	}
	if _, ok, err := m.QueryMemberRequestV2("join-original"); err != nil || ok {
		t.Fatal(ok, err)
	}
	_ = m.CloseMemberQueueV2()
	m, c, key = queueFixtureV2()
	if err := m.AttachIsolatedMemberQueueV2(dir, c, false); err != nil {
		t.Fatal(err)
	}
	r, err := m.AcceptMemberRequestV2("join-original", op)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := m.AcceptMemberRequestV2("join-original", op); err != nil || !reflect.DeepEqual(r, again) || len(m.GetPendingJoins()) != 1 {
		t.Fatal(again, err)
	}
	if _, err := m.AcceptMemberRequestV2("second-id-same-request", op); err == nil {
		t.Fatal("duplicated enqueue")
	}
	leave := queueOperationV2(c, key, false)
	if _, err := m.AcceptMemberRequestV2("leave-original", leave); err != nil {
		t.Fatal(err)
	}
	if len(m.GetPendingLeaves()) != 1 || !configsEqualHydra(m.GetMvalid(), c.Initial) {
		t.Fatal("enqueue changed membership")
	}
	if err := m.PromoteMhighToMvalid(); err == nil {
		t.Fatal("enqueue granted install authority")
	}
	if err := m.InstallCommittedConfig(c.Initial); err == nil {
		t.Fatal("missing durable consumption silently accepted")
	}
	m.RemoveJoinRequest(2)
	if len(m.GetPendingJoins()) != 1 {
		t.Fatal("legacy deletion lost durable obligation")
	}
	_ = m.CloseMemberQueueV2()
	m, c, _ = queueFixtureV2()
	if err := m.AttachIsolatedMemberQueueV2(dir, c, false); err != nil {
		t.Fatal(err)
	}
	defer m.CloseMemberQueueV2()
	if len(m.GetPendingJoins()) != 1 || len(m.GetPendingLeaves()) != 1 {
		t.Fatal("restart lost original requests")
	}
	got, ok, err := m.QueryMemberRequestV2("join-original")
	if err != nil || !ok || !reflect.DeepEqual(r, got) {
		t.Fatal(got, ok, err)
	}
}
func TestMemberQueueV2RejectsRebindingForgeryAndMutation(t *testing.T) {
	m, c, key := queueFixtureV2()
	dir := filepath.Join(t.TempDir(), "queue")
	if err := m.AttachIsolatedMemberQueueV2(dir, c, true); err != nil {
		t.Fatal(err)
	}
	defer m.CloseMemberQueueV2()
	op := queueOperationV2(c, key, true)
	op.Policy++
	if _, err := m.AcceptMemberRequestV2("stale", op); err == nil {
		t.Fatal("stale request accepted")
	}
	op = queueOperationV2(c, key, true)
	op.Request.Power++
	if _, err := m.AcceptMemberRequestV2("forged", op); err == nil {
		t.Fatal("modified original bytes accepted")
	}
	op = queueOperationV2(c, key, true)
	if _, err := m.AcceptMemberRequestV2("original", op); err != nil {
		t.Fatal(err)
	}
	op.Request.PublicKey[0] ^= 1
	if bytes.Equal(m.GetPendingJoins()[0].PublicKey, op.Request.PublicKey) {
		t.Fatal("caller mutated queue")
	}
	if err := m.AddLeaveRequest(&MemberRequest{ID: 1, Type: RequestLeave}); err == nil {
		t.Fatal("legacy bypass")
	}
}
