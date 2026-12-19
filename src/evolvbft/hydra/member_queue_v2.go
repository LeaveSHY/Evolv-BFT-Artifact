package hydra

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"

	"evolvbft/internal/durable"
)

var ErrMemberQueueV2 = errors.New("hydra: invalid original queue request or unavailable durable consumption adapter")

// This isolated contract is saved before acceptance. It authorizes requests,
// not membership or voting. A production credential contract is not inferred.
type MemberQueueContractV2 struct {
	History        string
	Config, Policy uint64
	Initial        *Configuration
	Submitters     map[uint64]ed25519.PublicKey
	Candidates     map[uint64]*Validator
	Limit          uint64
}
type MemberQueueOperationV2 struct {
	History, ActionPlan       string
	Config, Policy, Submitter uint64
	Request                   *MemberRequest
	Signature                 []byte
}
type MemberQueueReceiptV2 struct {
	Identity  string
	Sequence  uint64
	Operation MemberQueueOperationV2
}
type memberQueueBoundaryV2 struct {
	contract    MemberQueueContractV2
	journal     *durable.EffectJournalV2
	afterAccept func() error
}

func MemberQueueSigningBytesV2(op MemberQueueOperationV2) []byte {
	op.Signature = nil
	raw, _ := json.Marshal(struct {
		Domain    string
		Operation MemberQueueOperationV2
	}{"evolvbft.member-queue-request/v2", op})
	return raw
}
func (c MemberQueueContractV2) valid(op MemberQueueOperationV2) bool {
	if op.History != c.History || op.Config != c.Config || op.Policy != c.Policy || op.ActionPlan == "" || op.Request == nil || len(c.Submitters[op.Submitter]) != ed25519.PublicKeySize || !ed25519.Verify(c.Submitters[op.Submitter], MemberQueueSigningBytesV2(op), op.Signature) {
		return false
	}
	r := op.Request
	switch r.Type {
	case RequestJoin:
		v := c.Candidates[r.ID]
		return c.Initial.Validators[r.ID] == nil && v != nil && v.ID == r.ID && v.Power > 0 && v.Power == r.Power && len(v.PublicKey) == ed25519.PublicKeySize && bytes.Equal(v.PublicKey, r.PublicKey)
	case RequestLeave:
		return c.Initial.Validators[r.ID] != nil && len(r.PublicKey) == 0 && r.Power == 0
	}
	return false
}
func (tcm *TCM) AttachIsolatedMemberQueueV2(dir string, c MemberQueueContractV2, fresh bool) error {
	tcm.mu.Lock()
	defer tcm.mu.Unlock()
	if tcm.queueV2 != nil || len(tcm.pendingJoins) != 0 || len(tcm.pendingLeaves) != 0 || c.History == "" || c.Policy == 0 || c.Initial == nil || c.Config != c.Initial.ID || c.Limit == 0 || len(c.Submitters) == 0 || !configsEqualHydra(c.Initial, tcm.Mvalid) {
		return ErrMemberQueueV2
	}
	for _, key := range c.Submitters {
		if len(key) != ed25519.PublicKeySize {
			return ErrMemberQueueV2
		}
	}
	// Detach caller-owned maps, key bytes and request material.
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(raw, &c); err != nil {
		return err
	}
	j, err := durable.OpenEffectJournalV2(dir, raw, fresh)
	if err != nil {
		return err
	}
	entries, err := j.Entries()
	if err != nil {
		_ = j.Close()
		return err
	}
	if uint64(len(entries)) > c.Limit {
		_ = j.Close()
		return ErrMemberQueueV2
	}
	joins, leaves := map[uint64]*MemberRequest{}, map[uint64]*MemberRequest{}
	seen := map[uint64]bool{}
	for _, entry := range entries {
		var op MemberQueueOperationV2
		if json.Unmarshal(entry.Payload, &op) != nil || !c.valid(op) || seen[op.Request.ID] {
			_ = j.Close()
			return ErrMemberQueueV2
		}
		seen[op.Request.ID] = true
		if entry.Completed {
			if op.Request.Type == RequestJoin {
				joins[op.Request.ID] = cloneMemberRequest(op.Request)
			} else {
				leaves[op.Request.ID] = cloneMemberRequest(op.Request)
			}
		}
	}
	tcm.queueV2 = &memberQueueBoundaryV2{contract: c, journal: j}
	tcm.pendingJoins, tcm.pendingLeaves = joins, leaves
	return nil
}

// Acceptance and query run at the same queue lock as the legacy consumers.
// Errors after durable acceptance retain the original request and never create
// a second identity. The receipt says only that THIS request reached the queue.
func (tcm *TCM) AcceptMemberRequestV2(id string, op MemberQueueOperationV2) (MemberQueueReceiptV2, error) {
	tcm.mu.Lock()
	defer tcm.mu.Unlock()
	zero := MemberQueueReceiptV2{}
	b := tcm.queueV2
	if b == nil || !b.contract.valid(op) {
		return zero, ErrMemberQueueV2
	}
	raw, err := json.Marshal(op)
	if err != nil {
		return zero, err
	}
	// Retain owned bytes even when the caller later mutates its request.
	if err = json.Unmarshal(raw, &op); err != nil {
		return zero, err
	}
	entries, err := b.journal.Entries()
	if err != nil {
		return zero, err
	}
	var original *durable.EffectEntryV2
	for i := range entries {
		e := &entries[i]
		if e.Identity == id {
			if !bytes.Equal(raw, e.Payload) {
				return zero, ErrMemberQueueV2
			}
			if e.Completed {
				return MemberQueueReceiptV2{id, e.Sequence, op}, nil
			}
			original = e
		} else {
			var old MemberQueueOperationV2
			if json.Unmarshal(e.Payload, &old) != nil {
				return zero, ErrMemberQueueV2
			}
			if old.Request.ID == op.Request.ID {
				return zero, ErrMemberQueueV2
			}
		}
	}
	if !configsEqualHydra(tcm.Mvalid, b.contract.Initial) || (original == nil && uint64(len(entries)) >= b.contract.Limit) {
		return zero, ErrMemberQueueV2
	}
	entry, err := b.journal.Begin(id, raw)
	if err != nil {
		return zero, err
	}
	if op.Request.Type == RequestJoin {
		tcm.pendingJoins[op.Request.ID] = cloneMemberRequest(op.Request)
	} else {
		tcm.pendingLeaves[op.Request.ID] = cloneMemberRequest(op.Request)
	}
	if b.afterAccept != nil {
		if err = b.afterAccept(); err != nil {
			return zero, err
		}
	}
	if err = b.journal.Complete(id); err != nil {
		return zero, err
	}
	return MemberQueueReceiptV2{id, entry.Sequence, op}, nil
}
func (tcm *TCM) QueryMemberRequestV2(id string) (MemberQueueReceiptV2, bool, error) {
	tcm.mu.RLock()
	defer tcm.mu.RUnlock()
	zero := MemberQueueReceiptV2{}
	if tcm.queueV2 == nil {
		return zero, false, ErrMemberQueueV2
	}
	entries, err := tcm.queueV2.journal.Entries()
	if err != nil {
		return zero, false, err
	}
	for _, e := range entries {
		if e.Identity == id {
			var op MemberQueueOperationV2
			if json.Unmarshal(e.Payload, &op) != nil {
				return zero, false, ErrMemberQueueV2
			}
			return MemberQueueReceiptV2{id, e.Sequence, op}, e.Completed, nil
		}
	}
	return zero, false, nil
}
func (tcm *TCM) CloseMemberQueueV2() error {
	tcm.mu.Lock()
	defer tcm.mu.Unlock()
	if tcm.queueV2 == nil {
		return nil
	}
	return tcm.queueV2.journal.Close()
}
