package main

import (
	"bytes"
	"testing"

	"evolvbft/evolvbft/consensus/hotstuff"
)

func TestOriginalBusinessIdentitySurvivesReservationRetry(t *testing.T) {
	open := hotstuff.ReferenceOpen{Subject: hotstuff.ReferenceSubject{Domain: 7, Group: 1, Device: 3, Generation: 1, Credential: 1},
		Ordinal: 4, Purpose: "payload", Payload: []byte("same-original-request"), Root: bytes.Repeat([]byte{1}, 32), Cursor: 10, Deadline: 20}
	open.PayloadDigest = hotstuff.ReferencePayloadDigest(open.Payload)
	open.Challenge = hotstuff.ReferenceOpenChallenge(open)
	retry := open
	retry.Root, retry.Cursor, retry.Deadline = bytes.Repeat([]byte{2}, 32), 12, 22
	retry.Challenge = hotstuff.ReferenceOpenChallenge(retry)
	if logicalOriginalIdentity(open) != logicalOriginalIdentity(retry) || originalOpenIdentity(open) == originalOpenIdentity(retry) {
		t.Fatal("reservation refresh changed the business or relabeled an old opening")
	}
	for _, kind := range []string{"subject", "ordinal", "purpose", "payload"} {
		other := retry
		switch kind {
		case "subject":
			other.Subject.Device++
		case "ordinal":
			other.Ordinal++
		case "purpose":
			other.Purpose = "resume"
		case "payload":
			other.PayloadDigest = hotstuff.ReferencePayloadDigest([]byte("different-business"))
		}
		if logicalOriginalIdentity(open) == logicalOriginalIdentity(other) {
			t.Fatal("different business identities merged", kind)
		}
	}
	for _, attempt := range []hotstuff.ReferenceOpen{open, retry} {
		raw, err := hotstuff.EncodeReferenceEntry(hotstuff.ReferenceEntry{Version: 1, Kind: "open", Open: &attempt, Signature: bytes.Repeat([]byte{1}, 64)})
		if err != nil {
			t.Fatal(err)
		}
		var event requestEvent
		tagOriginalRequest(&event, raw)
		if event.OriginalRequestID != logicalOriginalIdentity(open) || event.OriginalIdentitySchema != logicalOriginalIdentityV1 || !matchesOriginalIdentity(event, attempt) {
			t.Fatal("submitted retry lost original identity")
		}
	}
	legacy := requestEvent{OriginalRequestID: originalOpenIdentity(open)}
	if !matchesOriginalIdentity(legacy, open) || matchesOriginalIdentity(legacy, retry) {
		t.Fatal("legacy opening identity reinterpreted")
	}
}
