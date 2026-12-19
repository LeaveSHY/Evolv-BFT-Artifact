package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"

	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/types"
)

// The existing deployment authority authenticates this typed genesis. The
// signed bytes are stored as originally received and bind deployment, current
// configuration, issuer, every business key and the concrete reference policy.
type referenceApplicationGenesis struct {
	Version                          uint64
	DeploymentVersion, ConfigVersion uint64
	IssuerKeyID                      string
	Config                           hotstuff.ReferenceConfig
	Signature                        []byte
}

func referenceApplicationGenesisSigningBytes(genesis referenceApplicationGenesis) []byte {
	genesis.Signature = nil
	raw, _ := json.Marshal(struct {
		Purpose string
		Genesis referenceApplicationGenesis
	}{"evolvbft.application.genesis.v1", genesis})
	return raw
}
func openConfiguredDurableApplication(path, genesisPath string, manifest *bootstrap.GenesisManifest, deployment, configuration uint64) (*hotstuff.FileDurableApplication, error) {
	if genesisPath == "" {
		return hotstuff.NewFileDurableApplication(path)
	} // explicit root-only compatibility path
	if manifest == nil {
		return nil, errors.New("reference business genesis requires an installed deployment authority")
	}
	raw, err := os.ReadFile(genesisPath)
	if err != nil {
		return nil, err
	}
	// Freeze the configured trust roots; snapshot payloads and later caller
	// mutation of the manifest cannot select another deployment authority.
	trustedManifest := &bootstrap.GenesisManifest{DeploymentAuthorities: append([]bootstrap.DeploymentAuthorityManifest(nil), manifest.DeploymentAuthorities...)}
	resolver := func(raw []byte, domain types.SigningDomain) (hotstuff.ReferenceConfig, hotstuff.ReferencePolicy, error) {
		if domain.DeploymentVersion != deployment || domain.ConfigID == 0 || domain.Epoch != domain.ConfigID {
			return hotstuff.ReferenceConfig{}, hotstuff.ReferencePolicy{}, errors.New("reference business snapshot has the wrong deployment domain")
		}
		return resolveReferenceApplicationGenesis(raw, trustedManifest, deployment, domain.ConfigID)
	}
	domain := types.SigningDomain{DeploymentVersion: deployment, ConfigID: configuration, Epoch: configuration, Lane: 0}
	config, policy, err := resolver(raw, domain)
	if err != nil {
		return nil, err
	}
	app, err := hotstuff.NewFileReferenceApplication(path, config, policy)
	if err != nil {
		return nil, err
	}
	if err := app.ConfigureReferenceSnapshots(domain, raw, resolver); err != nil {
		return nil, err
	}
	return app, nil
}

func resolveReferenceApplicationGenesis(raw []byte, manifest *bootstrap.GenesisManifest, deployment, configuration uint64) (hotstuff.ReferenceConfig, hotstuff.ReferencePolicy, error) {
	fail := func(err error) (hotstuff.ReferenceConfig, hotstuff.ReferencePolicy, error) {
		return hotstuff.ReferenceConfig{}, hotstuff.ReferencePolicy{}, err
	}
	if manifest == nil || len(raw) == 0 || len(raw) > 1<<20 {
		return fail(errors.New("reference business configuration authority or bounded bytes unavailable"))
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var genesis referenceApplicationGenesis
	if err := decoder.Decode(&genesis); err != nil {
		return fail(err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fail(errors.New("reference business genesis has trailing input"))
	}
	canonical, err := json.Marshal(genesis)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fail(errors.New("reference business genesis is not canonical"))
	}
	if genesis.Version != 1 || deployment == 0 || configuration == 0 || genesis.DeploymentVersion != deployment || genesis.ConfigVersion != configuration || genesis.IssuerKeyID == "" {
		return fail(errors.New("reference business genesis has the wrong deployment context"))
	}
	var key []byte
	for _, authority := range manifest.DeploymentAuthorities {
		if authority.KeyID == genesis.IssuerKeyID {
			if key != nil {
				return fail(errors.New("duplicate reference genesis authority"))
			}
			key, err = hex.DecodeString(authority.PublicKeyHex)
			if err != nil {
				return fail(err)
			}
		}
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, referenceApplicationGenesisSigningBytes(genesis), genesis.Signature) {
		return fail(errors.New("reference business genesis authentication failed"))
	}
	policy, err := hotstuff.ReferenceDeterministicPolicy(genesis.Config)
	if err != nil {
		return fail(err)
	}
	return genesis.Config, policy, nil
}
