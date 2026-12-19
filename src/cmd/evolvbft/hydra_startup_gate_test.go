package main

import (
	"encoding/json"
	"testing"
	"time"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/hydra"
)

func TestHydraInboundMessageIsDroppedBeforeStartupRelease(t *testing.T) {
	keyPairs := make([]*crypto.Keypair, 4)
	validators := make(map[uint64]*hydra.Validator, len(keyPairs))
	for id := uint64(0); id < uint64(len(keyPairs)); id++ {
		keyPair, err := crypto.GenerateKeyPair()
		if err != nil {
			t.Fatalf("generate validator key %d: %v", id, err)
		}
		keyPairs[id] = keyPair
		validators[id] = &hydra.Validator{ID: id, PublicKey: keyPair.PublicKey, Power: 1, IsActive: true}
	}
	hydraMgr, err := hydra.NewHydraManager(0, validators, nil)
	if err != nil {
		t.Fatalf("new hydra manager: %v", err)
	}
	before := hydraMgr.DiscoveryManager.GetHistory()
	message := hydra.DiscoveryResponseMessage{
		Type:     hydra.DiscoveryResponse,
		SenderID: 1,
		Configs: []*hydra.Configuration{{
			ID:         1,
			Validators: validators,
			QuorumSize: 3,
		}},
		Timestamp: time.Now(),
	}
	payload, err := json.Marshal(message)
	if err != nil {
		t.Fatalf("marshal discovery response: %v", err)
	}
	if err := handleHydraMessageBytesWhenReady(payload, hydraMgr, func() bool { return false }); err != nil {
		t.Fatalf("fenced hydra message returned an error: %v", err)
	}
	after := hydraMgr.DiscoveryManager.GetHistory()
	if len(after) != len(before) {
		t.Fatalf("fenced hydra message mutated discovery history: before=%d after=%d", len(before), len(after))
	}
}
