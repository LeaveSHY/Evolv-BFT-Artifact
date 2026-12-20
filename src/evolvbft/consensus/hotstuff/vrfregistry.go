// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

package hotstuff

import (
	"encoding/json"
	"fmt"

	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/suites"
)

// VRFRegistration is retained only as a decoder for historical experiment
// data. The production wire path is disabled below because this structure has
// no authority signature or configuration-domain binding.
type VRFRegistration struct {
	ValidatorID  uint64 `json:"validator_id"`
	VRFPubKeyRaw []byte `json:"vrf_pub_key"` // kyber.Point serialized bytes
}

// vrfSuite encodes and decodes VRF public keys.
var vrfSuite = suites.MustFind("Ed25519")

// EncodeVRFRegistration encodes a validator’s VRF registration.
func EncodeVRFRegistration(validatorID uint64, pubKey kyber.Point) ([]byte, error) {
	raw, err := pubKey.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal VRF public key: %w", err)
	}
	reg := &VRFRegistration{
		ValidatorID:  validatorID,
		VRFPubKeyRaw: raw,
	}
	return json.Marshal(reg)
}

// DecodeVRFRegistration returns the validator ID and VRF public key.
func DecodeVRFRegistration(data []byte) (uint64, kyber.Point, error) {
	var reg VRFRegistration
	if err := json.Unmarshal(data, &reg); err != nil {
		return 0, nil, fmt.Errorf("failed to unmarshal VRF registration: %w", err)
	}
	pubKey, err := DecodeVRFPublicKey(reg.VRFPubKeyRaw)
	if err != nil {
		return 0, nil, err
	}
	return reg.ValidatorID, pubKey, nil
}

func DecodeVRFPublicKey(raw []byte) (kyber.Point, error) {
	pubKey := vrfSuite.Point()
	if err := pubKey.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("failed to unmarshal VRF public key point: %w", err)
	}
	return pubKey, nil
}

// BroadcastVRFPubKey is intentionally disabled. Certified VRF public keys are
// installed from a signed genesis or successor authority bundle; unsigned
// gossip would let a peer overwrite another identity's key.
func (e *Engine) BroadcastVRFPubKey() error {
	if e.vrfPubKey == nil {
		return nil
	}
	return fmt.Errorf("hotstuff: unsigned VRF registration is disabled; install keys from a certified configuration")
}

// HandleVRFRegistration rejects the legacy unsigned registration wire path.
// Membership alone does not authenticate data claiming a ValidatorID.
func (e *Engine) HandleVRFRegistration(data []byte) error {
	return fmt.Errorf("hotstuff: unsigned VRF registration is disabled; received %d bytes", len(data))
}
