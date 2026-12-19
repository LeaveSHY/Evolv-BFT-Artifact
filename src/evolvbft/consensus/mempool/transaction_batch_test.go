package mempool

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"sync"
	"testing"

	"evolvbft/evolvbft/types"
)

func batchTransactions(count int) []*types.Transaction {
	txs := make([]*types.Transaction, count)
	for i := range txs {
		payload := bytes.Repeat([]byte{7}, 64)
		binary.BigEndian.PutUint64(payload[:8], uint64(i))
		txs[i] = &types.Transaction{Type: types.TxTypeNormal, Payload: payload}
	}
	return txs
}

func TestTransactionBatchLosslessTransportAndStableDedup(t *testing.T) {
	network := &fakeNetwork{}
	sender, receiver := buildTestMempool(network), buildTestMempool(nil)
	txs := batchTransactions(256)
	if err := sender.SubmitTransactionBatch(txs); err != nil {
		t.Fatal(err)
	}
	if len(network.published) != 1 || len(sender.txQueue) != len(txs) {
		t.Fatal("batch did not use one bounded publication")
	}
	canonical, _ := json.Marshal(transactionBatch{1, txs})
	if len(network.published[0]) >= len(canonical) {
		t.Fatal("compressible input was not sent through the configured compressor")
	}
	if err := receiver.acceptNetworkData(network.published[0]); err != nil {
		t.Fatal(err)
	}
	for i, entry := range receiver.txQueue {
		if entry.txID != sender.txQueue[i].txID || !bytes.Equal(entry.raw, sender.txQueue[i].raw) || !bytes.Equal(entry.tx.Payload, txs[i].Payload) {
			t.Fatal("receiver changed original identity, order or payload")
		}
	}
	if len(receiver.txQueue) != len(txs) || receiver.poolBytes != sender.poolBytes {
		t.Fatal("receiver did not admit the complete original list")
	}
	if err := receiver.acceptNetworkData(network.published[0]); err != nil || len(receiver.txQueue) != len(txs) {
		t.Fatal("retransmission duplicated transactions", err)
	}
	if err := sender.SubmitTransactionBatch(txs); err != nil || len(network.published) != 1 {
		t.Fatal("local retry was published again", err)
	}
	// Legacy individual transactions share the same identity and dedup table.
	if err := receiver.acceptNetworkData(sender.txQueue[0].raw); err != nil || len(receiver.txQueue) != len(txs) {
		t.Fatal("single/batch transport changed deduplication identity", err)
	}
	for i := range network.published[0] {
		if i < len(transactionBatchPrefix)+1 || i > len(transactionBatchPrefix)+4 {
			continue
		}
		bad := bytes.Clone(network.published[0])
		bad[i] ^= 0xff
		fresh := buildTestMempool(nil)
		if err := fresh.acceptNetworkData(bad); err == nil || len(fresh.txQueue) != 0 {
			t.Fatal("malformed compressed length caused partial admission")
		}
	}
}

func TestTransactionBatchAdmissionIsAtomicForInvalidMembers(t *testing.T) {
	for _, kind := range []string{"nil", "size", "count", "capacity"} {
		t.Run(kind, func(t *testing.T) {
			network := &fakeNetwork{}
			pool := buildTestMempool(network)
			txs := batchTransactions(3)
			switch kind {
			case "nil":
				txs[2] = nil
			case "size":
				pool.maxTxSize = 130
				txs[2].Payload = make([]byte, 1024)
			case "count":
				pool.maxQueueLen = 2
			case "capacity":
				pool.maxPoolBytes = 200
			}
			if err := pool.SubmitTransactionBatch(txs); err == nil || len(pool.txQueue) != 0 || pool.poolBytes != 0 || len(network.published) != 0 {
				t.Fatal("invalid batch partially admitted or published")
			}
		})
	}
}

type lockedBatchNetwork struct{ mu sync.Mutex }

func (network *lockedBatchNetwork) PublishTopic(string, []byte) error {
	network.mu.Lock()
	defer network.mu.Unlock()
	return nil
}
func (*lockedBatchNetwork) SubscribeTopic(string, int) (chan []byte, error) {
	return nil, nil
}

func TestTransactionBatchConcurrentSingleAndBatchAdmission(t *testing.T) {
	pool := buildTestMempool(&lockedBatchNetwork{})
	var workers sync.WaitGroup
	for n := 0; n < 8; n++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			txs := batchTransactions(100)
			if err := pool.SubmitTransactionBatch(txs); err != nil {
				t.Error(err)
			}
			for _, tx := range txs {
				if err := pool.SubmitTransaction(tx); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	workers.Wait()
	if len(pool.txQueue) != 100 || len(pool.seenTx) != 100 {
		t.Fatal("concurrent transport paths duplicated original identities")
	}
}
