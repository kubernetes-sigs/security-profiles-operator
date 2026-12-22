// Copyright 2024 The Sigstore Authors.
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
	"bytes"
	"errors"
	"fmt"
	"io"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
)

type Content interface {
	// Return the data to be signed
	PreAuthEncoding() []byte
	// Add something that satisfies protobundle.isBundle_Content to bundle
	Bundle(bundle *protobundle.Bundle, signature, digest []byte, hashAlgorithm protocommon.HashAlgorithm)
}

// TODO: Move PreAuthEncodingReader into Content and remove StreamingContent in v2.0.

// StreamingContent is an optional extension to Content for streaming
// pre-authentication encoding without buffering in memory.
type StreamingContent interface {
	Content
	// Return a reader for the data to be signed
	PreAuthEncodingReader() (io.Reader, error)
}

var (
	_ StreamingContent = (*PlainData)(nil)
	_ StreamingContent = (*DSSEData)(nil)
)

type PlainData struct {
	// Deprecated: Use DataReader instead.
	Data []byte
	// Streams the artifact bytes. Cannot be set together with Data.
	DataReader io.Reader
}

func (pd *PlainData) PreAuthEncoding() []byte {
	if pd.DataReader != nil {
		panic("PlainData with DataReader does not support PreAuthEncoding")
	}
	return pd.Data
}

func (pd *PlainData) PreAuthEncodingReader() (io.Reader, error) {
	if pd.Data != nil && pd.DataReader != nil {
		return nil, errors.New("PlainData cannot specify both Data and DataReader")
	}
	if pd.DataReader != nil {
		return pd.DataReader, nil
	}
	return bytes.NewReader(pd.Data), nil
}

func (pd *PlainData) Bundle(bundle *protobundle.Bundle, signature, digest []byte, hashAlgorithm protocommon.HashAlgorithm) {
	bundle.Content = &protobundle.Bundle_MessageSignature{
		MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{
				Algorithm: hashAlgorithm,
				Digest:    digest,
			},
			Signature: signature,
		},
	}
}

type DSSEData struct {
	Data        []byte
	PayloadType string
}

func (d *DSSEData) PreAuthEncoding() []byte {
	pae := fmt.Sprintf("DSSEv1 %d %s %d %s", len(d.PayloadType), d.PayloadType, len(d.Data), d.Data)
	return []byte(pae)
}

func (d *DSSEData) PreAuthEncodingReader() (io.Reader, error) {
	return bytes.NewReader(d.PreAuthEncoding()), nil
}

func (d *DSSEData) Bundle(bundle *protobundle.Bundle, signature, _ []byte, _ protocommon.HashAlgorithm) {
	sig := &protodsse.Signature{
		Sig: signature,
	}

	bundle.Content = &protobundle.Bundle_DsseEnvelope{
		DsseEnvelope: &protodsse.Envelope{
			Payload:     []byte(d.Data),
			PayloadType: d.PayloadType,
			Signatures:  []*protodsse.Signature{sig},
		},
	}
}
