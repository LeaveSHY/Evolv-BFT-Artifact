package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"evolvbft/evolvbft/consensus/hotstuff"
)

// The request's original open is retained through resolution and migration.
// This client journal identity does not replace any protocol signature/hash.
func originalOpenIdentity(open hotstuff.ReferenceOpen) string {
	raw, err := json.Marshal(struct {
		Domain string
		Open   hotstuff.ReferenceOpen
	}{"evolvbft.client.original-open/v1", open})
	if err != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

const logicalOriginalIdentityV1 = "evolvbft.client.logical-payload/v1"

// A not-yet-admitted business may refresh its reservation context. Cursor,
// root, deadline and challenge identify that attempt, not a new business.
// The original subject, ordinal, purpose and payload commitment stay fixed.
func logicalOriginalIdentity(open hotstuff.ReferenceOpen) string {
	raw, err := json.Marshal(struct {
		Domain        string
		Subject       hotstuff.ReferenceSubject
		Ordinal       uint64
		Purpose       string
		PayloadDigest []byte
	}{logicalOriginalIdentityV1, open.Subject, open.Ordinal, open.Purpose, open.PayloadDigest})
	if err != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func matchesOriginalIdentity(event requestEvent, open hotstuff.ReferenceOpen) bool {
	switch event.OriginalIdentitySchema {
	case "":
		// Retained v5 vectors predate logical retry grouping. Their original
		// opening identity and byte interpretation must remain verifiable.
		return event.OriginalRequestID == originalOpenIdentity(open)
	case logicalOriginalIdentityV1:
		return event.OriginalRequestID == logicalOriginalIdentity(open)
	default:
		return false
	}
}

func tagOriginalRequest(event *requestEvent, input []byte) {
	entry, err := hotstuff.DecodeReferenceEntry(input)
	if err == nil && entry.Open != nil && entry.Open.Purpose == "payload" && (entry.Kind == "open" || entry.Kind == "resolve") {
		event.OriginalRequestID = logicalOriginalIdentity(*entry.Open)
		event.OriginalPhase = entry.Kind
		event.OriginalIdentitySchema = logicalOriginalIdentityV1
	}
}
