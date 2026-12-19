// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

package types

import (
	"crypto/ed25519"
	"errors"
	"math"
)

// Vote represents a vote for a block
type Vote struct {
	BlockID           Hash
	View              uint64
	ViewID            ViewID
	DeploymentVersion uint64
	Epoch             uint64
	ConfigID          uint64
	Lane              uint64
	Author            PublicKey
	Signature         Signature

	// Phase 5: VRF Proof for Committee Eligibility
	VRFProof []byte
}

func (v *Vote) GetViewID() ViewID {
	if v == nil {
		return ViewID{}
	}
	if !v.ViewID.IsZero() {
		if v.View != 0 && v.View != math.MaxUint64 {
			if u, err := v.ViewID.Uint64(); err == nil && u != v.View {
				return ViewIDFromUint64(v.View)
			}
		}
		return v.ViewID
	}
	return ViewIDFromUint64(v.View)
}

func (v *Vote) SetViewID(vid ViewID) {
	if v == nil {
		return
	}
	v.ViewID = vid
	if u, err := vid.Uint64(); err == nil {
		v.View = u
	} else {
		v.View = math.MaxUint64
	}
}

// NewVote creates a new vote
func NewVote(blockID Hash, view any, author PublicKey, priv PrivateKey, vrfProof []byte) (*Vote, error) {
	return NewVoteWithIdentity(blockID, view, 0, 0, 0, author, priv, vrfProof)
}

func NewVoteWithIdentity(blockID Hash, view any, epoch uint64, configID uint64, lane uint64, author PublicKey, priv PrivateKey, vrfProof []byte) (*Vote, error) {
	return NewVoteForDomain(blockID, view, SigningDomain{DeploymentVersion: 1, ConfigID: configID, Epoch: epoch, Lane: lane}, author, priv, vrfProof)
}

func NewVoteForDomain(blockID Hash, view any, domain SigningDomain, author PublicKey, priv PrivateKey, vrfProof []byte) (*Vote, error) {
	vID, ok := ToViewID(view)
	if !ok {
		return nil, errors.New("invalid view identifier")
	}
	msg, err := VoteSigningBytesForDomain(blockID, vID, domain)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, msg)
	u, _ := vID.Uint64()
	if vID.Cmp(ViewIDFromUint64(math.MaxUint64)) > 0 {
		u = math.MaxUint64
	}
	return &Vote{
		BlockID:           blockID,
		View:              u,
		ViewID:            vID,
		DeploymentVersion: domain.DeploymentVersion,
		Epoch:             domain.Epoch,
		ConfigID:          domain.ConfigID,
		Lane:              domain.Lane,
		Author:            author,
		Signature:         sig,
		VRFProof:          vrfProof,
	}, nil
}

// Verify verifies the vote signature
func (v *Vote) Verify() bool {
	msg, err := VoteSigningBytesForDomain(v.BlockID, v.GetViewID(), SigningDomain{DeploymentVersion: v.DeploymentVersion, ConfigID: v.ConfigID, Epoch: v.Epoch, Lane: v.Lane})
	if err != nil {
		return false
	}
	return ed25519.Verify(v.Author, msg, v.Signature)
}
