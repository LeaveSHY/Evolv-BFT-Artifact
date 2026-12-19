package reconfig

import (
	"bytes"
	"fmt"

	"evolvbft/evolvbft/types"
)

// MigrationHistoryRecordV3 is the original journal encoding shared by the
// generator and independent verifier. An unsigned reservation is an intent,
// not a certificate. Its retained original body must remain retrievable.
type MigrationHistoryRecordV3 struct {
	Kind      string               `json:"kind"`
	Purpose   types.SigningPurpose `json:"purpose,omitempty"`
	View      types.ViewID         `json:"view"`
	Payload   []byte               `json:"payload"`
	Signature []byte               `json:"signature,omitempty"`
}

type migrationReportHistory struct {
	proposals       map[string]*types.Message
	qcs             []*types.QuorumCertificate
	businessCeiling uint64
}

func migrationMessagePurpose(t types.MessageType) (types.SigningPurpose, bool) {
	switch t {
	case types.MsgProposal:
		return types.SigningPurposeProposal, true
	case types.MsgVote:
		return types.SigningPurposeVote, true
	case types.MsgTimeout:
		return types.SigningPurposeTimeout, true
	case types.MsgNewView:
		return types.SigningPurposeNewView, true
	}
	return "", false
}

func inspectMigrationReportHistory(origin MigrationOriginV3, lane uint64, report MigrationLaneReportV3) (migrationReportHistory, error) {
	fail := func(reason string) (migrationReportHistory, error) {
		return migrationReportHistory{}, fmt.Errorf("%w: original report %s", ErrMigrationEvidence, reason)
	}
	var records []MigrationHistoryRecordV3
	if strictMigrationJSON(report.History, &records) != nil {
		return fail("encoding")
	}
	result := migrationReportHistory{proposals: map[string]*types.Message{}}
	reservations := map[string][]byte{}
	for _, record := range records {
		switch record.Kind {
		case "reservation":
			if record.View.IsZero() || record.View.Cmp(report.TargetView) >= 0 || len(record.Payload) == 0 || len(record.Signature) != 0 {
				return fail("reservation floor")
			}
			switch record.Purpose {
			case types.SigningPurposeProposal, types.SigningPurposeVote, types.SigningPurposeTimeout, types.SigningPurposeNewView:
			default:
				return fail("reservation purpose")
			}
			key := string(record.Purpose) + "/" + record.View.String()
			if old, ok := reservations[key]; ok && !bytes.Equal(old, record.Payload) {
				return fail("conflicting reservation")
			}
			reservations[key] = record.Payload
		case "signature":
			if verifyMigrationBody(origin.DataKeys[lane], report.Domain, record.Purpose, MigrationSignedBodyV3{Body: record.Payload, Signature: types.DomainSignature{SignerID: report.Node, Domain: report.Domain, Purpose: record.Purpose, Signature: record.Signature}}) != nil {
				return fail("signature")
			}
		case "qc":
			var qc types.QuorumCertificate
			if strictMigrationJSON(record.Payload, &qc) != nil || VerifyMigrationDataQC(origin, lane, &qc) != nil {
				return fail("certificate")
			}
			result.qcs = append(result.qcs, &qc)
		case "message":
			message, err := types.DecodeMessage(record.Payload)
			if err != nil || message == nil {
				return fail("message encoding")
			}
			purpose, ok := migrationMessagePurpose(message.Type)
			payload, err := message.SigningBytes()
			if !ok || err != nil || message.Instance != lane || message.Lane != lane || message.DeploymentVersion != report.Domain.DeploymentVersion || message.ConfigID != report.Domain.ConfigID || message.Epoch != report.Domain.Epoch || verifyMigrationBody(origin.DataKeys[lane], report.Domain, purpose, MigrationSignedBodyV3{Body: payload, Signature: types.DomainSignature{SignerID: message.SenderID, Domain: report.Domain, Purpose: purpose, Signature: message.Signature}}) != nil {
				return fail("message signature/domain")
			}
			// The receive journal also retains signed but semantically invalid
			// Byzantine messages. They are not eligible proposal evidence.
			if message.Type == types.MsgProposal && verifyMigrationProposal(origin, lane, message) == nil {
				result.proposals[string(message.Block.Hash)] = message
			}
		default:
			return fail("record class")
		}
	}
	// A reservation may precede its outward signature after a crash. Retain
	// and inspect that body rather than silently dropping an unreturned intent.
	for _, record := range records {
		if record.Kind != "reservation" {
			continue
		}
		switch record.Purpose {
		case types.SigningPurposeProposal:
			var message types.Message
			if strictMigrationJSON(record.Payload, &message) != nil || message.Type != types.MsgProposal || message.SenderID != report.Node || message.Block == nil || !message.GetViewID().Equal(record.View) || !message.Block.HasCanonicalHash() {
				return fail("proposal intent")
			}
			b := message.Block
			if b.LaneID != lane || b.DeploymentVersion != report.Domain.DeploymentVersion || b.ConfigID != report.Domain.ConfigID || b.Epoch != report.Domain.Epoch {
				return fail("proposal intent domain")
			}
			if len(b.Data) != 0 || len(b.Payload) != 0 || len(b.JoinRequests) != 0 || len(b.LeaveRequests) != 0 {
				if b.Height > result.businessCeiling {
					result.businessCeiling = b.Height
				}
			}
		case types.SigningPurposeVote:
			matched := false
			for _, message := range result.proposals {
				b := message.Block
				payload, _ := types.QCSigningBytesForDomain(b.Hash, record.View, report.Domain)
				if !b.GetViewID().Equal(record.View) || !bytes.Equal(payload, record.Payload) {
					continue
				}
				matched = true
				if len(b.Data) != 0 || len(b.Payload) != 0 || len(b.JoinRequests) != 0 || len(b.LeaveRequests) != 0 {
					if b.Height > result.businessCeiling {
						result.businessCeiling = b.Height
					}
				}
			}
			if !matched {
				return fail("vote body unavailable")
			}
		}
	}
	// The consumed cursor is justified by an entire original lane mapping,
	// not by a scalar maximum. Local execution qualification remains separate.
	first := origin.FirstRank / uint64(len(origin.Domains))
	if len(report.Consumed) == 0 {
		if report.ConsumedHeight != 0 {
			return fail("consumed mapping missing")
		}
	} else {
		for i, position := range report.Consumed {
			h := first + uint64(i)
			if h > (^uint64(0)-lane)/uint64(len(origin.Domains)) || position.Height != h || position.Rank != h*uint64(len(origin.Domains))+lane || position.Domain != report.Domain || len(position.EmptyAuthorization) != 0 {
				return fail("consumed mapping")
			}
			p := result.proposals[string(position.BlockHash)]
			if p == nil || p.Block.Height != h {
				return fail("consumed original body unavailable")
			}
		}
		if report.ConsumedHeight != report.Consumed[len(report.Consumed)-1].Height {
			return fail("consumed cursor")
		}
	}
	return result, nil
}
