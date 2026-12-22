// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sign

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"

	pbrekor "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
)

// IdentityCredential represents credentials submitted to the transparency log.
type IdentityCredential interface {
	// ToIdentityRequestV001 constructs an IdentityRequestV001 for the given artifact digest.
	ToIdentityRequestV001(ctx context.Context, messageDigest []byte) (*pbrekor.IdentityRequestV001, error)
}

var _ IdentityCredential = (*OIDCCredential)(nil)
var _ IdentityCredential = (*PublicKeyCredential)(nil)

// OIDCCredential authenticates to the transparency log using an OpenID Connect identity token.
type OIDCCredential struct {
	Token string
}

// ToIdentityRequestV001 constructs an IdentityRequestV001 containing the OIDC identity token and artifact digest.
func (c *OIDCCredential) ToIdentityRequestV001(_ context.Context, messageDigest []byte) (*pbrekor.IdentityRequestV001, error) {
	if c.Token == "" {
		return nil, errors.New("OIDC token must not be empty")
	}
	if len(messageDigest) != sha256.Size {
		return nil, fmt.Errorf("message digest must be a %d-byte SHA-256 digest, got %d bytes", sha256.Size, len(messageDigest))
	}
	return &pbrekor.IdentityRequestV001{
		Credential: &pbrekor.IdentityRequestV001_Oidc{
			Oidc: &pbrekor.OidcCredential{
				Token: c.Token,
			},
		},
		Message: messageDigest, // First hash: SHA256(artifact)
	}, nil
}

// PublicKeyCredential authenticates to the transparency log using a public key and
// domain-separated signature over the identity leaf prefix.
type PublicKeyCredential struct {
	Keypair Keypair
	// Context is an optional 32-byte SHA-256 digest bound into the signature and log entry.
	Context []byte
}

// ToIdentityRequestV001 signs the domain-separated identity leaf prefix and constructs an IdentityRequestV001.
func (c *PublicKeyCredential) ToIdentityRequestV001(ctx context.Context, messageDigest []byte) (*pbrekor.IdentityRequestV001, error) {
	if c.Keypair == nil {
		return nil, errors.New("keypair must not be nil")
	}
	if len(messageDigest) != sha256.Size {
		return nil, fmt.Errorf("message digest must be a %d-byte SHA-256 digest, got %d bytes", sha256.Size, len(messageDigest))
	}
	if len(c.Context) > 0 && len(c.Context) != sha256.Size {
		return nil, fmt.Errorf("context must be a %d-byte SHA-256 digest, got %d bytes", sha256.Size, len(c.Context))
	}

	pubKey := c.Keypair.GetPublicKey()
	mldsaKey, ok := pubKey.(*mldsa.PublicKey)
	if !ok {
		return nil, errors.New("public key must be an ML-DSA-44 key")
	}
	params, err := cryptoutils.ValidateMLDSAPublicKey(mldsaKey)
	if err != nil || params != mldsa.MLDSA44() {
		return nil, errors.New("public key must be an ML-DSA-44 key")
	}

	rawPubKey := mldsaKey.Bytes()

	payload := identitySigningPayload(identityReceiptTypeMLDSA44, rawPubKey, messageDigest, c.Context)
	sig, _, err := c.Keypair.SignData(ctx, payload)
	if err != nil {
		return nil, fmt.Errorf("failed to sign data: %w", err)
	}
	if len(sig) != mldsa.MLDSA44().SignatureSize() {
		return nil, fmt.Errorf("signature must be %d bytes for ML-DSA-44, got %d bytes", mldsa.MLDSA44().SignatureSize(), len(sig))
	}

	return &pbrekor.IdentityRequestV001{
		Credential: &pbrekor.IdentityRequestV001_PublicKey{
			PublicKey: &pbrekor.PublicKeyCredential{
				PublicKey: rawPubKey,
				Algorithm: pbrekor.PublicKeyCredential_ML_DSA_44,
				Signature: sig,
				Context:   c.Context,
			},
		},
		Message: messageDigest, // First hash: SHA256(artifact)
	}, nil
}

const (
	identityTransparencyDomainSeparator = "c2sp.org/idleaf-tlog"
	identityLeafVersion                 = byte(0x01)
	identityReceiptTypeMLDSA44          = byte(0x06)
	contextClaimKey                     = "context"
)

// identitySigningPayload constructs:
// "c2sp.org/idleaf-tlog" || 0x00 || 0x01 || SHA256(ReceiptType || rawPubKey) ||
// SHA256(messageDigest) [|| SHA256(SHA256("context")) || SHA256(context)].
func identitySigningPayload(receiptType byte, rawPubKey, messageDigest, ctxDigest []byte) []byte {
	leafOwnerHash := sha256.Sum256(append([]byte{receiptType}, rawPubKey...))
	doubleHash := sha256.Sum256(messageDigest)
	capacity := len(identityTransparencyDomainSeparator) + 1 + 1 + 2*sha256.Size
	if len(ctxDigest) > 0 {
		capacity += 2 * sha256.Size
	}
	payload := make([]byte, 0, capacity)
	payload = append(payload, identityTransparencyDomainSeparator...)
	payload = append(payload, 0x00, identityLeafVersion)
	payload = append(payload, leafOwnerHash[:]...)
	payload = append(payload, doubleHash[:]...)
	if len(ctxDigest) > 0 {
		k1 := sha256.Sum256([]byte(contextClaimKey))
		kDoubleHash := sha256.Sum256(k1[:])
		vDoubleHash := sha256.Sum256(ctxDigest)
		payload = append(payload, kDoubleHash[:]...)
		payload = append(payload, vDoubleHash[:]...)
	}
	return payload
}
