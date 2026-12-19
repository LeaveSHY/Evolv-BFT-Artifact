package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"

	"evolvbft/evolvbft/consensus/hotstuff"
)

// Prepared requests are canonical signed ReferenceEntry JSON objects, one per
// line. Reading never rewrites their identity, signature, cursor or payload.
type originalRequestSource struct {
	file    *os.File
	scanner *bufio.Scanner
	digest  hash.Hash
	rows    uint64
	bytes   uint64
}

const maxPreparedRequestBytes = 128 << 10

func openOriginalRequestSource(path string) (*originalRequestSource, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 65536), maxPreparedRequestBytes+2)
	return &originalRequestSource{file: file, scanner: scanner, digest: sha256.New()}, nil
}

func (s *originalRequestSource) next() ([]byte, error) {
	if !s.scanner.Scan() {
		if err := s.scanner.Err(); err != nil {
			return nil, err
		}
		return nil, io.EOF
	}
	raw := bytes.Clone(s.scanner.Bytes())
	if len(raw) > maxPreparedRequestBytes {
		return nil, fmt.Errorf("prepared request exceeds 128 KiB original input limit")
	}
	if _, err := hotstuff.DecodeReferenceEntry(raw); err != nil {
		return nil, fmt.Errorf("prepared request line %d is not an original canonical reference entry: %w", s.rows+1, err)
	}
	s.rows++
	s.bytes += uint64(len(raw))
	// This digest identifies the consumed canonical records and their order,
	// including dropped injection attempts, rather than host file line endings.
	s.digest.Write(raw)
	s.digest.Write([]byte{'\n'})
	return raw, nil
}

func (s *originalRequestSource) metadata() map[string]any {
	return map[string]any{"input_schema": "canonical-reference-entry-jsonl/v1", "read_records": s.rows,
		"read_input_bytes": s.bytes, "ordered_read_records_sha256": hex.EncodeToString(s.digest.Sum(nil))}
}
