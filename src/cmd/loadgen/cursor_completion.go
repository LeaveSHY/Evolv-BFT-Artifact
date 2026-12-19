package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"evolvbft/evolvbft/consensus/hotstuff"
)

// Only submitted inputs awaiting an original result remain in memory. Evidence
// is journaled once per page; result events refer to its ordered result index.
type cursorCompletionCollector struct {
	owner        *completionCollector
	limit        int
	mu           sync.Mutex
	pending      map[string]confirmationWork
	pendingBytes int
	closing      atomic.Bool
}

func (c *cursorCompletionCollector) register(event requestEvent, input []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.pending[event.RequestID]; exists {
		return
	}
	if len(c.pending) >= c.limit || c.pendingBytes+len(input) > 64<<20 {
		event.Kind, event.Failure = "confirmation-unobserved", "cursor collector pending bound reached"
		c.owner.unobserved.Add(1)
		_ = c.owner.journal.write(event)
		return
	}
	c.pending[event.RequestID] = confirmationWork{event: event, input: bytes.Clone(input)}
	c.pendingBytes += len(input)
}

func (c *cursorCompletionCollector) expire(all bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Since(c.owner.origin).Seconds()
	for id, task := range c.pending {
		if !all && now-task.event.SubmitTS < c.owner.timeout.Seconds() {
			continue
		}
		task.event.Kind, task.event.Failure = "confirmation-unobserved", "original batch result not observed before deadline"
		c.owner.unobserved.Add(1)
		_ = c.owner.journal.write(task.event)
		delete(c.pending, id)
		c.pendingBytes -= len(task.input)
	}
	return len(c.pending)
}

func fetchCursorJSON(ctx context.Context, client *http.Client, endpoint, path string, cursor hotstuff.BatchCursor, maxBytes int64, value any) error {
	url := fmt.Sprintf("%s%s?rank=%d&position=%d", endpoint, path, cursor.Rank, cursor.Position)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil || response.StatusCode != http.StatusOK || int64(len(raw)) > maxBytes {
		return fmt.Errorf("original cursor evidence unavailable")
	}
	return decodeConfirmationJSON(raw, value)
}

// First gather the small original attestations. Fetch a result body only once
// its descriptor has enough independent witnesses, then verify the whole root.
func (c *cursorCompletionCollector) collect(cursor hotstuff.BatchCursor) (hotstuff.OriginalBatchPage, error) {
	type candidate struct {
		descriptor hotstuff.BatchDescriptor
		shares     map[uint64]hotstuff.OriginalBatchDone
		sources    map[uint64]string
	}
	candidates := map[string]*candidate{}
	retained := map[uint64]bool{}
	for _, endpoint := range c.owner.endpoints {
		var attestation hotstuff.OriginalBatchAttestation
		if err := fetchCursorJSON(c.owner.ctx, c.owner.client, endpoint.URL, "/tx/batch-signature", cursor, 1<<20, &attestation); err != nil {
			continue
		}
		d := attestation.Descriptor
		if d.Begin != cursor || (!d.BlockEnd && d.End.Position <= cursor.Position) {
			continue
		}
		id := hex.EncodeToString(d.Digest())
		for _, share := range attestation.Shares {
			signer := share.Signature.SignerID
			if retained[signer] || c.owner.verifier.VerifyAttestationShare(d, share) != nil {
				continue
			}
			retained[signer] = true
			entry := candidates[id]
			if entry == nil {
				entry = &candidate{d, map[uint64]hotstuff.OriginalBatchDone{}, map[uint64]string{}}
				candidates[id] = entry
			}
			entry.shares[signer], entry.sources[signer] = share, endpoint.URL
			if uint64(len(entry.shares)) < c.owner.verifier.WitnessThreshold() {
				continue
			}
			shares := make([]hotstuff.OriginalBatchDone, 0, len(entry.shares))
			for _, value := range entry.shares {
				shares = append(shares, value)
			}
			sort.Slice(shares, func(i, j int) bool { return shares[i].Signature.SignerID < shares[j].Signature.SignerID })
			for _, witness := range shares {
				var page hotstuff.OriginalBatchPage
				if fetchCursorJSON(c.owner.ctx, c.owner.client, entry.sources[witness.Signature.SignerID], "/tx/batch", cursor, maxConfirmationBytes, &page) != nil || !bytes.Equal(page.Descriptor.Digest(), d.Digest()) {
					continue
				}
				page.Shares = shares
				if c.owner.verifier.VerifyPage(page) == nil {
					return page, nil
				}
			}
		}
	}
	return hotstuff.OriginalBatchPage{}, fmt.Errorf("original cursor witness threshold unavailable")
}

func (c *cursorCompletionCollector) consume(page hotstuff.OriginalBatchPage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := hex.EncodeToString(page.Descriptor.Digest())
	events := []requestEvent{{Kind: "batch-evidence", BatchID: id, BatchEvidence: &page}}
	matched := []string{}
	for i, result := range page.Results {
		requestID := requestIdentity(result.Input)
		task, exists := c.pending[requestID]
		if !exists || !bytes.Equal(task.input, result.Input) {
			continue
		}
		delete(c.pending, requestID)
		c.pendingBytes -= len(task.input)
		event := task.event
		if !hotstuff.SuccessfulPayloadResult(result) {
			event.Kind, event.Failure = "confirmation-unobserved", "certified application outcome is not a successful payload effect"
			c.owner.unobserved.Add(1)
			_ = c.owner.journal.write(event)
			continue
		}
		digest := sha256.Sum256(result.Output)
		index := uint64(i)
		event.Kind, event.CommitTS, event.ResultDigest = "client-completed", time.Since(c.owner.origin).Seconds(), hex.EncodeToString(digest[:])
		event.BatchID, event.BatchIndex = id, &index
		events = append(events, event)
		matched = append(matched, requestID)
	}
	if len(matched) != 0 && c.owner.journal.writeGroup(events) == nil {
		c.owner.completed.Add(uint64(len(matched)))
	}
}

func (c *cursorCompletionCollector) run() {
	cursor := c.owner.verifier.FirstCursor()
	for {
		if c.owner.ctx.Err() != nil {
			c.expire(true)
			return
		}
		if c.expire(false) == 0 && c.closing.Load() {
			return
		}
		page, err := c.collect(cursor)
		if err == nil {
			c.consume(page)
			if page.Descriptor.BlockEnd {
				if cursor.Rank == math.MaxUint64 {
					c.expire(true)
					return
				}
				cursor = hotstuff.BatchCursor{Rank: cursor.Rank + 1}
			} else {
				cursor = page.Descriptor.End
			}
			continue
		}
		timer := time.NewTimer(c.owner.interval)
		select {
		case <-c.owner.ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
		case <-timer.C:
		}
	}
}
