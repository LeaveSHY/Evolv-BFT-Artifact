package types

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"
)

const qcBeaconTranscriptV1 = "evolvbft/qc-beacon/v1"

// CanonicalBeaconDigest derives a deterministic digest from the certificate
// fields whose signatures are verified by consensus. AggregatedSig is
// deliberately excluded: it is a legacy cache field and must never let a
// proposer choose the beacon input independently of the verified QC.
//
// Callers must verify the certificate before using this digest as randomness.
func (qc *QuorumCertificate) CanonicalBeaconDigest() []byte {
	if qc == nil {
		return nil
	}

	qc.mu.RLock()
	defer qc.mu.RUnlock()

	h := sha256.New()
	h.Write([]byte(qcBeaconTranscriptV1))
	writeQCDigestUint64(h, qc.DeploymentVersion)
	writeQCDigestUint64(h, qc.ConfigID)
	writeQCDigestUint64(h, qc.Epoch)
	writeQCDigestUint64(h, qc.Lane)
	writeQCDigestBytes(h, qc.GetViewID().CanonicalBytes())
	writeQCDigestUint64(h, uint64(qc.Phase))
	writeQCDigestBytes(h, qc.BlockHash)

	signerIDs := make([]uint64, 0, len(qc.Signatures))
	for signerID := range qc.Signatures {
		signerIDs = append(signerIDs, signerID)
	}
	sort.Slice(signerIDs, func(i, j int) bool { return signerIDs[i] < signerIDs[j] })
	writeQCDigestUint64(h, uint64(len(signerIDs)))
	for _, signerID := range signerIDs {
		writeQCDigestUint64(h, signerID)
		writeQCDigestBytes(h, qc.Signatures[signerID])
	}

	return h.Sum(nil)
}

type qcDigestWriter interface {
	Write([]byte) (int, error)
}

func writeQCDigestUint64(w qcDigestWriter, value uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, _ = w.Write(encoded[:])
}

func writeQCDigestBytes(w qcDigestWriter, value []byte) {
	writeQCDigestUint64(w, uint64(len(value)))
	_, _ = w.Write(value)
}
