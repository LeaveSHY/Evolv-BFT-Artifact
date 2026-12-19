package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/types"
)

const maxConfirmationBytes = 8 << 20

func requestIdentity(body []byte) string {
	encoded, _ := json.Marshal(&types.Transaction{Type: types.TxTypeNormal, Payload: body})
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:])
}

func readClientTrust(path string) (*hotstuff.ClientBatchVerifier, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfirmationBytes+1))
	if err != nil || len(raw) > maxConfirmationBytes {
		return nil, "", fmt.Errorf("unavailable or oversized client trust file")
	}
	var trust hotstuff.ClientBatchTrust
	if err := decodeConfirmationJSON(raw, &trust); err != nil {
		return nil, "", err
	}
	verifier, err := hotstuff.NewClientBatchVerifier(trust)
	digest := sha256.Sum256(raw)
	return verifier, hex.EncodeToString(digest[:]), err
}

func decodeConfirmationJSON(raw []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("confirmation contains trailing JSON")
	}
	return nil
}

type confirmationWork struct {
	event requestEvent
	input []byte
}

type completionCollector struct {
	verifier              *hotstuff.ClientBatchVerifier
	trustDigest           string
	client                *http.Client
	endpoints             []target
	journal               *eventLog
	origin                time.Time
	interval, timeout     time.Duration
	ctx                   context.Context
	queue                 chan confirmationWork
	group                 sync.WaitGroup
	completed, unobserved atomic.Uint64
	cursor                *cursorCompletionCollector
}

func newCompletionCollector(ctx context.Context, c config, endpoints []target, client *http.Client, journal *eventLog, origin time.Time) (*completionCollector, error) {
	if c.CompletionTrust == "" {
		return nil, nil
	}
	if c.Events == "" || c.CompletionWorkers <= 0 || c.CompletionPoll <= 0 || c.CompletionTimeout <= 0 || c.CompletionDrain <= 0 {
		return nil, fmt.Errorf("completion collection requires an event file and positive workers/poll/timeout/drain")
	}
	v, digest, err := readClientTrust(c.CompletionTrust)
	if err != nil {
		return nil, err
	}
	collector := &completionCollector{verifier: v, trustDigest: digest, endpoints: endpoints, client: client,
		journal: journal, origin: origin, interval: c.CompletionPoll, timeout: c.CompletionTimeout,
		ctx: ctx, queue: make(chan confirmationWork, c.CompletionWorkers*4)}
	if c.CompletionMode != "" && c.CompletionMode != "request" && c.CompletionMode != "cursor" {
		return nil, fmt.Errorf("unknown completion collection mode")
	}
	if c.CompletionMode == "cursor" {
		limit := c.CompletionPending
		if limit == 0 {
			limit = 65536
		}
		if limit < 1 || limit > 1<<20 || len(endpoints) == 0 {
			return nil, fmt.Errorf("invalid cursor pending bound or endpoints")
		}
		collector.cursor = &cursorCompletionCollector{owner: collector, limit: limit, pending: map[string]confirmationWork{}}
		collector.group.Add(1)
		go func() { defer collector.group.Done(); collector.cursor.run() }()
		return collector, nil
	}
	for i := 0; i < c.CompletionWorkers; i++ {
		collector.group.Add(1)
		go func() {
			defer collector.group.Done()
			for task := range collector.queue {
				collector.poll(task)
			}
		}()
	}
	return collector, nil
}

func (c *completionCollector) enqueue(event requestEvent, input []byte) {
	if c == nil || c.cursor != nil {
		return
	}
	task := confirmationWork{event: event, input: bytes.Clone(input)}
	select {
	case c.queue <- task:
	default:
		event.Kind, event.Failure = "confirmation-unobserved", "completion collector queue full"
		c.unobserved.Add(1)
		_ = c.journal.write(event)
	}
}

func (c *completionCollector) close() {
	if c != nil {
		if c.cursor != nil {
			c.cursor.closing.Store(true)
		} else {
			close(c.queue)
		}
		c.group.Wait()
	}
}

func (c *completionCollector) registerSubmission(event requestEvent, input []byte) {
	if c != nil && c.cursor != nil {
		c.cursor.register(event, input)
	}
}

func (c *completionCollector) poll(task confirmationWork) {
	ctx, cancel := context.WithTimeout(c.ctx, c.timeout)
	defer cancel()
	type candidate struct {
		confirmation hotstuff.OriginalBatchConfirmation
		seen         map[uint64]bool
	}
	candidates := map[string]*candidate{}
	candidateBytes := 0
	for {
		for _, endpoint := range c.endpoints {
			if ctx.Err() != nil {
				break
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.URL+"/tx/confirmation?request_id="+task.event.RequestID, nil)
			if err != nil {
				continue
			}
			resp, err := c.client.Do(req)
			if err != nil {
				continue
			}
			raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxConfirmationBytes+1))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || readErr != nil || len(raw) > maxConfirmationBytes {
				continue
			}
			var bundle hotstuff.OriginalBatchConfirmation
			if decodeConfirmationJSON(raw, &bundle) != nil {
				continue
			}
			if !hotstuff.SuccessfulPayloadResult(bundle.Proof.Result) {
				continue
			}
			// A Byzantine response may include bad shares beside a valid one.
			// Validate and retain original shares independently, then require f+1.
			id := hex.EncodeToString(bundle.Descriptor.Digest())
			for _, share := range bundle.Shares {
				if c.verifier.VerifyShare(task.input, bundle, share) != nil {
					continue
				}
				entry := candidates[id]
				if entry == nil {
					if len(candidates) >= 1024 || candidateBytes+len(raw) > 16<<20 {
						continue
					}
					candidateBytes += len(raw)
					copy := bundle
					copy.Shares = nil
					entry = &candidate{confirmation: copy, seen: map[uint64]bool{}}
					candidates[id] = entry
				}
				if !entry.seen[share.Signature.SignerID] {
					entry.seen[share.Signature.SignerID] = true
					entry.confirmation.Shares = append(entry.confirmation.Shares, share)
				}
				result, err := c.verifier.Verify(task.input, entry.confirmation)
				if err != nil || !hotstuff.SuccessfulPayloadResult(result) {
					continue
				}
				sort.Slice(entry.confirmation.Shares, func(i, j int) bool {
					return entry.confirmation.Shares[i].Signature.SignerID < entry.confirmation.Shares[j].Signature.SignerID
				})
				event := task.event
				event.Kind, event.CommitTS = "client-completed", time.Since(c.origin).Seconds()
				digest := sha256.Sum256(result.Output)
				event.ResultDigest = hex.EncodeToString(digest[:])
				event.Confirmation = &entry.confirmation
				if c.journal.write(event) == nil {
					c.completed.Add(1)
				}
				return
			}
		}
		timer := time.NewTimer(c.interval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			event := task.event
			event.Kind, event.Failure = "confirmation-unobserved", ctx.Err().Error()
			c.unobserved.Add(1)
			_ = c.journal.write(event)
			return
		case <-timer.C:
		}
	}
}

// verifyCompletionEvents is an independent streaming replay of raw proofs.
// The caller supplies the trust file explicitly, not through untrusted events.
func verifyCompletionEvents(path, trustPath string) (uint64, string, error) {
	report, err := verifyCompletionEventFile(path, trustPath)
	return report.VerifiedCompletions, report.TrustSHA256, err
}

type completionReplayReport struct {
	VerifiedCompletions uint64 `json:"verified_completions"`
	TrustSHA256         string `json:"trust_sha256"`
	EventsSHA256        string `json:"events_sha256"`
	EventsBytes         int64  `json:"events_bytes"`
}

type countedEventReader struct {
	io.Reader
	bytes int64
}

func (r *countedEventReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.bytes += int64(n)
	return n, err
}

// The digest covers exactly the bytes scanned for proof validation, including
// original line endings. The metric replay checks this same
// digest while parsing, so a different file cannot reuse the validation.
func verifyCompletionEventFile(path, trustPath string) (completionReplayReport, error) {
	v, trustDigest, err := readClientTrust(trustPath)
	if err != nil {
		return completionReplayReport{}, err
	}
	f, err := os.Open(path)
	if err != nil {
		return completionReplayReport{}, err
	}
	defer f.Close()
	digest := sha256.New()
	input := &countedEventReader{Reader: io.TeeReader(f, digest)}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 65536), maxConfirmationBytes*2)
	var verified uint64
	var page *hotstuff.OriginalBatchPage
	var pageID string
	line := 0
	for scanner.Scan() {
		line++
		var event requestEvent
		if err := decodeConfirmationJSON(scanner.Bytes(), &event); err != nil {
			return completionReplayReport{}, fmt.Errorf("event line %d: %w", line, err)
		}
		if event.Kind == "batch-evidence" {
			var fields map[string]json.RawMessage
			if json.Unmarshal(scanner.Bytes(), &fields) != nil || event.BatchEvidence == nil || event.BatchIndex != nil ||
				fields["commit_ts"] != nil || fields["confirmation"] != nil || fields["result_digest"] != nil ||
				event.BatchID != hex.EncodeToString(event.BatchEvidence.Descriptor.Digest()) || v.VerifyPage(*event.BatchEvidence) != nil {
				return completionReplayReport{}, fmt.Errorf("event line %d: original batch evidence rejected", line)
			}
			page, pageID = event.BatchEvidence, event.BatchID
			continue
		}
		if event.Kind != "client-completed" {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(scanner.Bytes(), &fields); err != nil {
				return completionReplayReport{}, err
			}
			// Presence matters: a zero timestamp would otherwise look absent
			// here while the metrics parser counts it as a completion at zero.
			if fields["commit_ts"] != nil || fields["confirmation"] != nil || fields["result_digest"] != nil ||
				fields["batch_evidence"] != nil || fields["batch_id"] != nil || fields["batch_index"] != nil {
				return completionReplayReport{}, fmt.Errorf("event line %d: unverified completion fields", line)
			}
			if fields["original_request_id"] != nil || fields["original_phase"] != nil || fields["original_identity_schema"] != nil {
				decoded, err := hex.DecodeString(event.OriginalRequestID)
				if err != nil || len(decoded) != sha256.Size || (event.OriginalPhase != "open" && event.OriginalPhase != "resolve") ||
					(event.OriginalIdentitySchema != "" && event.OriginalIdentitySchema != logicalOriginalIdentityV1) {
					return completionReplayReport{}, fmt.Errorf("event line %d: malformed original request phase", line)
				}
			}
			continue
		}
		if math.IsNaN(event.SubmitTS) || math.IsInf(event.SubmitTS, 0) ||
			math.IsNaN(event.CommitTS) || math.IsInf(event.CommitTS, 0) || event.SubmitTS < 0 || event.CommitTS < event.SubmitTS ||
			event.ClientID == "" || event.Clock != event.ClientID+"/monotonic" {
			return completionReplayReport{}, fmt.Errorf("event line %d: incomplete completion event", line)
		}
		var result hotstuff.OriginalBatchResult
		if event.Confirmation != nil {
			if event.BatchID != "" || event.BatchIndex != nil || event.BatchEvidence != nil {
				return completionReplayReport{}, fmt.Errorf("event line %d: mixed completion evidence", line)
			}
			result, err = v.Verify(event.Confirmation.Proof.Result.Input, *event.Confirmation)
			if err != nil {
				return completionReplayReport{}, fmt.Errorf("event line %d: original completion proof rejected", line)
			}
		} else {
			if page == nil || event.BatchID == "" || event.BatchID != pageID || event.BatchIndex == nil ||
				*event.BatchIndex >= uint64(len(page.Results)) || event.BatchEvidence != nil {
				return completionReplayReport{}, fmt.Errorf("event line %d: original batch reference rejected", line)
			}
			result = page.Results[*event.BatchIndex]
		}
		input := result.Input
		if event.RequestID != requestIdentity(input) || event.InputDigest != event.RequestID {
			return completionReplayReport{}, fmt.Errorf("event line %d: original request identity mismatch", line)
		}
		digest := sha256.Sum256(result.Output)
		if !hotstuff.SuccessfulPayloadResult(result) || event.ResultDigest != hex.EncodeToString(digest[:]) {
			return completionReplayReport{}, fmt.Errorf("event line %d: original completion proof rejected", line)
		}
		if event.OriginalRequestID != "" || event.OriginalPhase != "" || event.OriginalIdentitySchema != "" {
			var output hotstuff.ReferenceResult
			entry, decodeErr := hotstuff.DecodeReferenceEntry(result.Input)
			if json.Unmarshal(result.Output, &output) != nil || output.Effect == nil ||
				event.OriginalPhase != "resolve" || decodeErr != nil || entry.Kind != "resolve" || entry.Open == nil ||
				!matchesOriginalIdentity(event, output.Effect.Open) ||
				!matchesOriginalIdentity(event, *entry.Open) {
				return completionReplayReport{}, fmt.Errorf("event line %d: original request lifecycle mismatch", line)
			}
		}
		verified++
	}
	if err := scanner.Err(); err != nil {
		return completionReplayReport{}, err
	}
	return completionReplayReport{VerifiedCompletions: verified, TrustSHA256: trustDigest,
		EventsSHA256: hex.EncodeToString(digest.Sum(nil)), EventsBytes: input.bytes}, nil
}
