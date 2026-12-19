package mempool

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"evolvbft/evolvbft/compress"
	"evolvbft/evolvbft/types"
)

var transactionBatchPrefix = []byte{'E', 'V', 'B', 'T', 'X', 1, 0}

const maxTransactionBatchWire = 1 << 20

type transactionBatch struct {
	Version      uint64
	Transactions []*types.Transaction
}

func encodeTransactionBatch(txs []*types.Transaction, threshold int) ([]byte, error) {
	raw, err := json.Marshal(transactionBatch{1, txs})
	if err != nil || len(raw) > 64<<20 {
		return nil, fmt.Errorf("transaction batch exceeds encoding limit")
	}
	wire := compress.Compress(raw, compress.CodecNone, 0)
	if threshold > 0 && len(raw) >= threshold {
		candidate := compress.Compress(raw, compress.CodecGzip, threshold)
		if len(candidate) < len(wire) {
			wire = candidate
		}
	}
	if len(transactionBatchPrefix)+len(wire) > maxTransactionBatchWire {
		return nil, fmt.Errorf("transaction batch exceeds wire limit")
	}
	return append(append([]byte(nil), transactionBatchPrefix...), wire...), nil
}

// acceptNetworkData treats an envelope as a finite ordered list of the same
// canonical transactions accepted by the single-message path. A lost envelope
// is a lost set of messages; it never grants application or voting authority.
func (mp *Mempool) acceptNetworkData(data []byte) error {
	if !bytes.HasPrefix(data, transactionBatchPrefix) {
		var tx types.Transaction
		if err := json.Unmarshal(data, &tx); err != nil {
			return err
		}
		return mp.submit(&tx, data, false)
	}
	if len(data) > maxTransactionBatchWire || len(data) < len(transactionBatchPrefix)+5 {
		return fmt.Errorf("invalid transaction batch wire size")
	}
	envelope := data[len(transactionBatchPrefix):]
	if uint64(binary.BigEndian.Uint32(envelope[1:5])) > uint64(mp.maxPoolBytes) {
		return fmt.Errorf("transaction batch exceeds receiver capacity")
	}
	raw, err := compress.Decompress(envelope)
	if err != nil {
		return err
	}
	var batch transactionBatch
	if json.Unmarshal(raw, &batch) != nil || batch.Version != 1 || len(batch.Transactions) == 0 {
		return fmt.Errorf("invalid transaction batch")
	}
	canonical, err := json.Marshal(batch)
	if err != nil || !bytes.Equal(canonical, raw) {
		return fmt.Errorf("noncanonical transaction batch")
	}
	return mp.submitTransactionBatch(batch.Transactions, false)
}

// SubmitTransactionBatch admits a bounded list atomically and publishes one
// lossless transport envelope. Every original transaction keeps its previous
// canonical hash, deduplication identity, contents and local admission rules.
func (mp *Mempool) SubmitTransactionBatch(txs []*types.Transaction) error {
	return mp.submitTransactionBatch(txs, true)
}

func (mp *Mempool) submitTransactionBatch(txs []*types.Transaction, publish bool) error {
	if len(txs) == 0 || len(txs) > mp.maxQueueLen {
		return fmt.Errorf("invalid transaction batch count")
	}
	now := time.Now()
	entries := make([]*mempoolTx, 0, len(txs))
	clones := make([]*types.Transaction, 0, len(txs))
	seen := make(map[string]bool, len(txs))
	total := 0
	for _, tx := range txs {
		if tx == nil {
			return fmt.Errorf("nil transaction in batch")
		}
		clone := &types.Transaction{Type: tx.Type, Payload: bytes.Clone(tx.Payload)}
		raw, err := json.Marshal(clone)
		if err != nil || len(raw) > mp.maxTxSize || len(raw) > mp.maxPoolBytes-total {
			return fmt.Errorf("transaction batch exceeds admission capacity")
		}
		digest := sha256.Sum256(raw)
		id := hex.EncodeToString(digest[:])
		if seen[id] {
			continue
		}
		seen[id] = true
		total += len(raw)
		entries = append(entries, &mempoolTx{tx: clone, txID: id, received: now, size: len(raw), raw: raw})
		clones = append(clones, clone)
	}
	// Encode before changing admission state so an oversize wire message cannot
	// leave an unreported partially admitted list. Receivers do not republish.
	var wire []byte
	var err error
	if publish && !isNilMempoolNetwork(mp.network) {
		wire, err = encodeTransactionBatch(clones, mp.compressMinBytes)
		if err != nil {
			return err
		}
	}
	mp.mu.Lock()
	mp.pruneExpiredLocked(now)
	fresh := entries[:0]
	total = 0
	for _, entry := range entries {
		if _, exists := mp.seenTx[entry.txID]; !exists {
			fresh = append(fresh, entry)
			total += entry.size
		}
	}
	for len(mp.txQueue) > 0 && (len(mp.txQueue)+len(fresh) > mp.maxQueueLen || mp.poolBytes+total > mp.maxPoolBytes) {
		mp.poolBytes -= mp.txQueue[0].size
		mp.txQueue = mp.txQueue[1:]
	}
	for _, entry := range fresh {
		mp.txQueue = append(mp.txQueue, entry)
		mp.seenTx[entry.txID] = now
		mp.poolBytes += entry.size
	}
	mp.mu.Unlock()
	if len(fresh) != 0 && wire != nil {
		if err := mp.network.PublishTopic(mp.topic, wire); err != nil {
			logger.Error("failed to publish mempool transaction batch: %v", err)
		}
	}
	return nil
}
