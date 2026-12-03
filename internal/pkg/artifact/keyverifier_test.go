/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package artifact

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/options"
	"github.com/stretchr/testify/require"
)

// TestKeyVerifier accepts the signatures of cosign v3, which hashes with the
// default algorithm of the key, and of cosign v2, which hashed with SHA256 on
// every curve, for messages and for the digests of hashedrekord entries.
func TestKeyVerifier(t *testing.T) {
	t.Parallel()

	message := []byte("payload")

	for _, tc := range []struct {
		name        string
		curve       elliptic.Curve
		defaultHash crypto.Hash
	}{
		{"p256", elliptic.P256(), crypto.SHA256},
		{"p384", elliptic.P384(), crypto.SHA384},
		{"p521", elliptic.P521(), crypto.SHA512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)

			otherKey, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)

			verifier, err := keyVerifier(key.Public())
			require.NoError(t, err)

			for _, hash := range []crypto.Hash{tc.defaultHash, crypto.SHA256} {
				signer, err := signature.LoadECDSASignerVerifier(key, hash)
				require.NoError(t, err)

				sig, err := signer.SignMessage(bytes.NewReader(message))
				require.NoError(t, err, hash)
				require.NoError(t, verifier.VerifySignature(
					bytes.NewReader(sig), bytes.NewReader(message),
				), hash)

				digester := hash.New()
				digester.Write(message)
				require.NoError(t, verifier.VerifySignature(
					bytes.NewReader(
						sig,
					),
					bytes.NewReader(nil),
					options.WithDigest(digester.Sum(nil)),
				), hash)

				other, err := signature.LoadECDSASignerVerifier(otherKey, hash)
				require.NoError(t, err)

				otherSig, err := other.SignMessage(bytes.NewReader(message))
				require.NoError(t, err)
				require.Error(t, verifier.VerifySignature(
					bytes.NewReader(otherSig), bytes.NewReader(message),
				), hash)
			}
		})
	}
}
