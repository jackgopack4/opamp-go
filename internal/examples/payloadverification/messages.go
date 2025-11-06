// Copyright The OpenTelemetry Authors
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

package payloadverification

import (
	"crypto/x509"
	"fmt"

	payloadverificationproto "github.com/open-telemetry/opamp-go/internal/examples/payloadverification/proto"
	"github.com/open-telemetry/opamp-go/protobufs"
	"google.golang.org/protobuf/proto"
)

const (
	// MessageTypeTrustChainResponse identifies a TrustChainResponse custom message
	MessageTypeTrustChainResponse = "trust-chain-response"

	// MessageTypeDetachedSignature identifies a DetachedSignature custom message
	MessageTypeDetachedSignature = "detached-signature"
)

// NewTrustChainResponseMessage creates a CustomMessage containing the certificate chain.
// This is sent by the server to the agent after the agent declares the payload-verification capability.
func NewTrustChainResponseMessage(chain []*x509.Certificate) (*protobufs.CustomMessage, error) {
	if len(chain) == 0 {
		return nil, fmt.Errorf("certificate chain cannot be empty")
	}

	// Convert certificates to DER format
	certChainDER := make([][]byte, len(chain))
	for i, cert := range chain {
		certChainDER[i] = cert.Raw
	}

	// Create the TrustChainResponse protobuf message
	trustChainResp := &payloadverificationproto.TrustChainResponse{
		CertificateChain: certChainDER,
	}

	// Marshal to bytes
	data, err := proto.Marshal(trustChainResp)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal TrustChainResponse: %w", err)
	}

	// Wrap in CustomMessage
	return &protobufs.CustomMessage{
		Capability: CapabilityPayloadVerification,
		Type:       MessageTypeTrustChainResponse,
		Data:       data,
	}, nil
}

// NewTrustChainErrorMessage creates a CustomMessage containing an error response.
// This is sent by the server if it cannot provide a valid certificate chain.
func NewTrustChainErrorMessage(errMsg string) (*protobufs.CustomMessage, error) {
	trustChainResp := &payloadverificationproto.TrustChainResponse{
		ErrorMessage: errMsg,
	}

	data, err := proto.Marshal(trustChainResp)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal TrustChainResponse error: %w", err)
	}

	return &protobufs.CustomMessage{
		Capability: CapabilityPayloadVerification,
		Type:       MessageTypeTrustChainResponse,
		Data:       data,
	}, nil
}

// NewDetachedSignatureMessage creates a CustomMessage containing a detached signature.
// This is attached to every ServerToAgent message after trust establishment.
func NewDetachedSignatureMessage(signature []byte) (*protobufs.CustomMessage, error) {
	if len(signature) == 0 {
		return nil, fmt.Errorf("signature cannot be empty")
	}

	detachedSig := &payloadverificationproto.DetachedSignature{
		Signature: signature,
		Algorithm: "SHA256withRSA",
	}

	data, err := proto.Marshal(detachedSig)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal DetachedSignature: %w", err)
	}

	return &protobufs.CustomMessage{
		Capability: CapabilityPayloadVerification,
		Type:       MessageTypeDetachedSignature,
		Data:       data,
	}, nil
}

// ParseTrustChainResponse extracts and parses a TrustChainResponse from a CustomMessage.
func ParseTrustChainResponse(msg *protobufs.CustomMessage) (*payloadverificationproto.TrustChainResponse, error) {
	if msg == nil {
		return nil, fmt.Errorf("custom message is nil")
	}

	if msg.Capability != CapabilityPayloadVerification {
		return nil, fmt.Errorf("unexpected capability: %s", msg.Capability)
	}

	if msg.Type != MessageTypeTrustChainResponse {
		return nil, fmt.Errorf("unexpected message type: %s", msg.Type)
	}

	var trustChain payloadverificationproto.TrustChainResponse
	if err := proto.Unmarshal(msg.Data, &trustChain); err != nil {
		return nil, fmt.Errorf("failed to unmarshal TrustChainResponse: %w", err)
	}

	return &trustChain, nil
}

// ParseDetachedSignature extracts and parses a DetachedSignature from a CustomMessage.
func ParseDetachedSignature(msg *protobufs.CustomMessage) (*payloadverificationproto.DetachedSignature, error) {
	if msg == nil {
		return nil, fmt.Errorf("custom message is nil")
	}

	if msg.Capability != CapabilityPayloadVerification {
		return nil, fmt.Errorf("unexpected capability: %s", msg.Capability)
	}

	if msg.Type != MessageTypeDetachedSignature {
		return nil, fmt.Errorf("unexpected message type: %s", msg.Type)
	}

	var detachedSig payloadverificationproto.DetachedSignature
	if err := proto.Unmarshal(msg.Data, &detachedSig); err != nil {
		return nil, fmt.Errorf("failed to unmarshal DetachedSignature: %w", err)
	}

	return &detachedSig, nil
}

