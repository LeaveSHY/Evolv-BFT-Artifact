// loadgen records submission and HTTP receipt events. Execution completion is
// measured separately from authenticated original execution receipts.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"evolvbft/evolvbft/admincap"
	"evolvbft/evolvbft/consensus/hotstuff"
)

type config struct {
	Targets, TargetIDs, PrivateKey, Events             string
	RequestFile                                        string
	RatePerSec, PayloadBytes, Workers                  int
	BatchSize                                          int
	BatchWait                                          time.Duration
	Duration, Warmup, Ramp                             time.Duration
	CompletionTrust, VerifyEvents                      string
	CompletionMode                                     string
	CompletionPending                                  int
	CompletionWorkers                                  int
	CompletionPoll, CompletionTimeout, CompletionDrain time.Duration
}

// cumulativeOffered integrates a linear ramp followed by the fixed offered rate.
// A millisecond scheduler uses the cumulative budget, avoiding a timer per tx.
func cumulativeOffered(elapsed, ramp time.Duration, rate int) uint64 {
	seconds := math.Max(0, elapsed.Seconds())
	if ramp > 0 && elapsed < ramp {
		return uint64(float64(rate) * seconds * seconds / (2 * ramp.Seconds()))
	}
	return uint64(float64(rate) * math.Max(0, seconds-ramp.Seconds()/2))
}

func requestPayload(base []byte, sequence uint64) []byte {
	p := append([]byte(nil), base...)
	binary.BigEndian.PutUint64(p[8:16], sequence)
	return p
}

type requestEvent struct {
	OriginalRequestID      string                              `json:"original_request_id,omitempty"`
	OriginalPhase          string                              `json:"original_phase,omitempty"`
	OriginalIdentitySchema string                              `json:"original_identity_schema,omitempty"`
	RequestID              string                              `json:"request_id"`
	ClientID               string                              `json:"client_id"`
	Clock                  string                              `json:"clock_source"`
	InputDigest            string                              `json:"input_digest"`
	Kind                   string                              `json:"event_kind"`
	SubmitTS               float64                             `json:"submit_ts"`
	ReceivedTS             float64                             `json:"received_ts,omitempty"`
	HTTPStatus             int                                 `json:"http_status,omitempty"`
	Failure                string                              `json:"failure,omitempty"`
	CommitTS               float64                             `json:"commit_ts,omitempty"`
	ResultDigest           string                              `json:"result_digest,omitempty"`
	Confirmation           *hotstuff.OriginalBatchConfirmation `json:"confirmation,omitempty"`
	BatchEvidence          *hotstuff.OriginalBatchPage         `json:"batch_evidence,omitempty"`
	BatchID                string                              `json:"batch_id,omitempty"`
	BatchIndex             *uint64                             `json:"batch_index,omitempty"`
}

type eventLog struct {
	mu      sync.Mutex
	file    *os.File
	encoder *json.Encoder
	err     error
}

func openEventLog(path string) (*eventLog, error) {
	l := &eventLog{}
	if path == "" {
		return l, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	l.file, l.encoder = f, json.NewEncoder(f)
	return l, nil
}

func (l *eventLog) write(e requestEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err == nil && l.encoder != nil {
		l.err = l.encoder.Encode(e)
	}
	return l.err
}

// A page and its referring events form a contiguous segment. Independent
// replay needs only this page, even when submitters journal concurrently.
func (l *eventLog) writeGroup(events []requestEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, event := range events {
		if l.err == nil && l.encoder != nil {
			l.err = l.encoder.Encode(event)
		}
	}
	return l.err
}

func (l *eventLog) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		if err := l.file.Sync(); l.err == nil {
			l.err = err
		}
		if err := l.file.Close(); l.err == nil {
			l.err = err
		}
	}
	return l.err
}

type target struct {
	URL string
	ID  uint64
}

func targetsFor(c config) ([]target, ed25519.PrivateKey, error) {
	urls, ids := strings.Split(c.Targets, ","), strings.Split(c.TargetIDs, ",")
	var key ed25519.PrivateKey
	var err error
	if c.PrivateKey != "" {
		key, err = admincap.LoadPrivateKey(c.PrivateKey)
		if err != nil {
			return nil, nil, err
		}
		if len(ids) != len(urls) {
			return nil, nil, fmt.Errorf("one target node ID is required per signed endpoint")
		}
	}
	var result []target
	for i, raw := range urls {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, nil, fmt.Errorf("invalid endpoint %q", raw)
		}
		t := target{URL: strings.TrimRight(u.String(), "/")}
		if len(key) == 0 {
			ip := net.ParseIP(u.Hostname())
			if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
				return nil, nil, fmt.Errorf("remote submission requires an operator capability key and target IDs")
			}
		} else {
			t.ID, err = strconv.ParseUint(strings.TrimSpace(ids[i]), 10, 64)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid node ID: %w", err)
			}
		}
		result = append(result, t)
	}
	return result, key, nil
}

func submit(ctx context.Context, client *http.Client, endpoint target, key ed25519.PrivateKey, body []byte, sequence uint64, clientID string, origin time.Time, journal *eventLog, collectors ...*completionCollector) (bool, error) {
	// Match the mempool's canonical transaction identity, retaining all 64 bytes
	// of requested business payload (identity occupies part of that payload).
	id := requestIdentity(body)
	event := requestEvent{RequestID: id, ClientID: clientID,
		Clock: clientID + "/monotonic", InputDigest: id,
		Kind: "submitted", SubmitTS: time.Since(origin).Seconds()}
	tagOriginalRequest(&event, body)
	if err := journal.write(event); err != nil {
		return false, err
	}
	if len(collectors) > 0 {
		collectors[0].registerSubmission(event, body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.URL+"/tx", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if len(key) != 0 {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		nonce := fmt.Sprintf("%s-%016x", clientID, sequence)
		message := admincap.CanonicalMessage(endpoint.ID, req.Method, req.URL.RequestURI(), ts, nonce, body)
		req.Header.Set(admincap.TimestampHeader, ts)
		req.Header.Set(admincap.NonceHeader, nonce)
		req.Header.Set(admincap.SignatureHeader, base64.StdEncoding.EncodeToString(ed25519.Sign(key, message)))
	}
	resp, err := client.Do(req)
	event.Kind = "http-failed"
	if err != nil {
		event.Failure = err.Error()
	} else {
		_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		closeErr := resp.Body.Close()
		event.HTTPStatus = resp.StatusCode
		if resp.StatusCode == http.StatusOK && readErr == nil && closeErr == nil {
			event.Kind = "http-received"
		} else if readErr != nil {
			event.Failure = readErr.Error()
		} else if closeErr != nil {
			event.Failure = closeErr.Error()
		}
	}
	event.ReceivedTS = time.Since(origin).Seconds()
	if err := journal.write(event); err != nil {
		return false, err
	}
	if event.Kind == "http-received" && len(collectors) > 0 {
		collectors[0].enqueue(event, body)
	}
	return event.Kind == "http-received", nil
}

func run(c config) error {
	if c.CompletionTrust != "" && c.RequestFile == "" {
		return fmt.Errorf("the original reference completion contract requires signed business records; supply -request-file")
	}
	if c.BatchSize == 0 {
		c.BatchSize = 1
	}
	if c.BatchWait == 0 {
		c.BatchWait = time.Millisecond
	}
	if c.RatePerSec <= 0 || c.RatePerSec > 1000000000 || c.Workers <= 0 || c.PayloadBytes < 16 || c.PayloadBytes > 1<<20 || c.Duration <= 0 || c.Duration > 24*time.Hour || c.Warmup < 0 || c.Warmup >= c.Duration || c.Ramp < 0 {
		return fmt.Errorf("invalid rate, workers, payload, duration, warmup or ramp")
	}
	if c.BatchSize < 1 || c.BatchSize > 8192 || c.BatchWait <= 0 || c.BatchWait > time.Second || c.Workers > (1<<20)/max(4, c.BatchSize) ||
		(c.BatchSize > 1 && c.BatchSize*(4*((c.PayloadBytes+2)/3)+3)+2 > 1<<20) {
		return fmt.Errorf("invalid or oversized transport batch, wait or worker queue")
	}
	endpoints, key, err := targetsFor(c)
	if err != nil {
		return err
	}
	var source *originalRequestSource
	if c.RequestFile != "" {
		source, err = openOriginalRequestSource(c.RequestFile)
		if err != nil {
			return err
		}
		defer source.file.Close()
	}
	journal, err := openEventLog(c.Events)
	if err != nil {
		return err
	}
	base := make([]byte, c.PayloadBytes)
	if _, err = rand.Read(base); err != nil {
		_ = journal.close()
		return err
	}
	clientID := hex.EncodeToString(base[:8])
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: c.Workers, MaxConnsPerHost: c.Workers}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	type work struct {
		endpoint target
		sequence uint64
		body     []byte
	}
	queue := make(chan work, c.Workers*max(4, c.BatchSize))
	var received, failed, dropped, queued atomic.Uint64
	var batchSequence atomic.Uint64
	var queuedInputBytes atomic.Int64
	var workerErrMu sync.Mutex
	var workerErr error
	recordWorkerError := func(err error) {
		if err != nil {
			workerErrMu.Lock()
			if workerErr == nil {
				workerErr = err
			}
			workerErrMu.Unlock()
			cancel()
		}
	}
	origin := time.Now()
	completionCtx, stopCompletion := context.WithDeadline(ctx, origin.Add(c.Duration+c.CompletionDrain))
	defer stopCompletion()
	collector, err := newCompletionCollector(completionCtx, c, endpoints, client, journal, origin)
	if err != nil {
		_ = journal.close()
		return err
	}
	var group sync.WaitGroup
	for i := 0; i < c.Workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for w := range queue {
				if c.BatchSize > 1 {
					batch := []work{w}
					submitted := []float64{time.Since(origin).Seconds()}
					timer := time.NewTimer(c.BatchWait)
				collect:
					for len(batch) < c.BatchSize {
						select {
						case next, ok := <-queue:
							if !ok {
								break collect
							}
							batch = append(batch, next)
							submitted = append(submitted, time.Since(origin).Seconds())
						case <-timer.C:
							break collect
						case <-ctx.Done():
							break collect
						}
					}
					timer.Stop()
					bodies := make([][]byte, len(batch))
					for i, item := range batch {
						bodies[i] = item.body
						if bodies[i] == nil {
							bodies[i] = requestPayload(base, item.sequence)
						}
					}
					for begin := 0; begin < len(bodies); {
						end, encodedBytes := begin, 2
						for end < len(bodies) {
							nextBytes := 4*((len(bodies[end])+2)/3) + 3
							if end > begin && encodedBytes+nextBytes > 1<<20 {
								break
							}
							encodedBytes += nextBytes
							end++
						}
						sequence := batchSequence.Add(1)
						endpoint := endpoints[(sequence-1)%uint64(len(endpoints))]
						count, err := submitPayloadBatch(ctx, client, endpoint, key, bodies[begin:end], submitted[begin:end], sequence, clientID, origin, journal, collector)
						recordWorkerError(err)
						received.Add(uint64(count))
						failed.Add(uint64(end - begin - count))
						begin = end
					}
					for _, item := range batch {
						queuedInputBytes.Add(-int64(len(item.body)))
					}
					continue
				}
				body := w.body
				if body == nil {
					body = requestPayload(base, w.sequence)
				}
				ok, err := submit(ctx, client, w.endpoint, key, body, w.sequence, clientID, origin, journal, collector)
				if err != nil {
					recordWorkerError(err)
				}
				queuedInputBytes.Add(-int64(len(w.body)))
				if ok {
					received.Add(1)
				} else {
					failed.Add(1)
				}
			}
		}()
	}
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	var offered uint64
	var sourceErr error
	var sourceExhausted bool
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case now := <-ticker.C:
			elapsed := now.Sub(origin)
			if elapsed >= c.Duration {
				break loop
			}
			due := cumulativeOffered(elapsed, c.Ramp, c.RatePerSec)
			for offered < due {
				var body []byte
				if source != nil {
					body, sourceErr = source.next()
					if sourceErr == io.EOF {
						sourceExhausted = true
						sourceErr = nil
						break loop
					}
					if sourceErr != nil {
						cancel()
						break loop
					}
				}
				offered++
				w := work{endpoints[(offered-1)%uint64(len(endpoints))], offered, body}
				if queuedInputBytes.Load()+int64(len(body)) > 64<<20 {
					dropped.Add(1)
					continue
				}
				queuedInputBytes.Add(int64(len(body)))
				select {
				case queue <- w:
					queued.Add(1)
				default:
					dropped.Add(1)
					queuedInputBytes.Add(-int64(len(body)))
				}
			}
		}
	}
	injectionEnd := time.Since(origin)
	if sourceErr == nil && sourceExhausted {
		sourceErr = fmt.Errorf("original request source exhausted before the requested injection duration")
	}
	if sourceErr == nil && ctx.Err() != nil {
		sourceErr = ctx.Err()
	}
	injectionComplete := injectionEnd >= c.Duration && sourceErr == nil
	close(queue)
	group.Wait()
	if sourceErr == nil {
		sourceErr = workerErr
	}
	injectionComplete = injectionComplete && sourceErr == nil
	collector.close()
	if err := journal.close(); err != nil {
		return err
	}
	if c.Events != "" {
		metadata := map[string]any{"event_schema": "evolvbft-client-events/v2", "measurement_boundary": "http-received",
			"timing": map[string]any{"measurement_start_ts": c.Warmup.Seconds(), "measurement_end_ts": c.Duration.Seconds(), "duration_s": (c.Duration - c.Warmup).Seconds(), "injection_end_ts": injectionEnd.Seconds(), "clock_source": clientID + "/monotonic"},
			"load":   map[string]any{"offered_rate": c.RatePerSec, "payload_bytes": c.PayloadBytes, "workers": c.Workers, "transport_batch_limit": c.BatchSize, "batch_wait_seconds": c.BatchWait.Seconds(), "ramp_seconds": c.Ramp.Seconds(), "offered": offered, "queued": queued.Load(), "dropped": dropped.Load(), "http_received": received.Load(), "http_failed": failed.Load(), "input_exhausted": sourceExhausted, "injection_complete": injectionComplete}}
		if source != nil {
			load := metadata["load"].(map[string]any)
			delete(load, "payload_bytes")
			load["prepared_original_requests"] = source.metadata()
			if sourceErr != nil {
				load["input_error"] = sourceErr.Error()
			}
		}
		if collector != nil {
			metadata["event_schema"] = "evolvbft-client-events/v5"
			metadata["measurement_boundary"] = "client-verified-completion"
			metadata["completion_unit"] = "original-payload-open"
			metadata["latency_origin"] = "first-original-open-submission"
			metadata["original_identity_schema"] = logicalOriginalIdentityV1
			metadata["load"].(map[string]any)["offered_unit"] = "canonical-reference-record"
			metadata["completion_contract"] = "reference-local-ordered-list/v3"
			metadata["trust_sha256"] = collector.trustDigest
			metadata["client_completed"] = collector.completed.Load()
			metadata["confirmation_unobserved"] = collector.unobserved.Load()
			if collector.cursor != nil {
				metadata["completion_collection"] = "original-batch-cursor"
				metadata["max_pending_requests"] = collector.cursor.limit
			}
		}
		f, err := os.OpenFile(c.Events+".metadata.json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		err = json.NewEncoder(f).Encode(metadata)
		if syncErr := f.Sync(); err == nil {
			err = syncErr
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	log.Printf("offered=%d queued=%d dropped=%d http_received=%d http_failed=%d elapsed=%.3fs", offered, queued.Load(), dropped.Load(), received.Load(), failed.Load(), time.Since(origin).Seconds())
	return sourceErr
}

func main() {
	c := config{}
	flag.StringVar(&c.Targets, "targets", "http://127.0.0.1:9000", "Comma-separated replica endpoints")
	flag.StringVar(&c.TargetIDs, "target-node-ids", "", "Node IDs in endpoint order (required with signing key)")
	flag.StringVar(&c.PrivateKey, "operator-key", "", "Operator capability private-key file; never copied to replicas")
	flag.StringVar(&c.Events, "events", "", "New JSONL event file; existing files are never overwritten")
	flag.IntVar(&c.RatePerSec, "rate", 400000, "Offered requests per second after ramp")
	flag.IntVar(&c.PayloadBytes, "payload", 64, "Business payload bytes including stable request identity (minimum 16)")
	flag.StringVar(&c.RequestFile, "request-file", "", "Stream canonical signed ReferenceEntry JSONL without rewriting original inputs")
	flag.IntVar(&c.Workers, "workers", 128, "Concurrent HTTP workers")
	flag.IntVar(&c.BatchSize, "transport-batch", 1, "Maximum original payloads per authenticated HTTP/mempool transport envelope")
	flag.DurationVar(&c.BatchWait, "batch-wait", time.Millisecond, "Maximum transport coalescing wait; included in submission latency")
	flag.DurationVar(&c.Duration, "duration", 6*time.Minute, "Total injection duration including warmup")
	flag.DurationVar(&c.Warmup, "warmup", time.Minute, "Warmup excluded by the measurement manifest")
	flag.DurationVar(&c.Ramp, "ramp", 10*time.Second, "Linear offered-load ramp")
	flag.StringVar(&c.CompletionTrust, "completion-trust", "", "Client-installed original batch contract/roster; enables proof collection")
	flag.StringVar(&c.CompletionMode, "completion-mode", "cursor", "Original batch cursor collection or legacy request proof retrieval: cursor|request")
	flag.IntVar(&c.CompletionPending, "completion-pending", 65536, "Maximum pending original inputs in the cursor collector")
	flag.IntVar(&c.CompletionWorkers, "completion-workers", 4, "Concurrent proof collection workers")
	flag.DurationVar(&c.CompletionPoll, "completion-poll", 100*time.Millisecond, "Interval between confirmation retrieval attempts")
	flag.DurationVar(&c.CompletionTimeout, "completion-timeout", 30*time.Second, "Maximum confirmation wait per request")
	flag.DurationVar(&c.CompletionDrain, "completion-drain", 30*time.Second, "Maximum proof drain after injection ends")
	flag.StringVar(&c.VerifyEvents, "verify-events", "", "Offline proof replay of an existing JSONL; requires -completion-trust")
	flag.Parse()
	if c.VerifyEvents != "" {
		report, err := verifyCompletionEventFile(c.VerifyEvents, c.CompletionTrust)
		if err != nil {
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := run(c); err != nil {
		log.Fatal(err)
	}
}
