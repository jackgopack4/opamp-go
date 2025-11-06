package payloadverification

import (
	"crypto/x509"

	pvproto "github.com/open-telemetry/opamp-go/internal/examples/sharedinternal/payloadverification/proto"
	"github.com/open-telemetry/opamp-go/protobufs"
	"google.golang.org/protobuf/proto"
)

// Custom message types
const (
	MessageTypeTrustChainResponse = "trust-chain-response"
	MessageTypeDetachedSignature  = "detached-signature"
)

// Re-export proto types for convenience
type (
	TrustChainResponse = pvproto.TrustChainResponse
	DetachedSignature  = pvproto.DetachedSignature
)

// NewTrustChainResponseMessage creates a CustomMessage containing the certificate chain
func NewTrustChainResponseMessage(chain []*x509.Certificate) (*protobufs.CustomMessage, error) {
	resp := &pvproto.TrustChainResponse{
		CertificateChain: make([][]byte, len(chain)),
	}

	for i, cert := range chain {
		resp.CertificateChain[i] = cert.Raw
	}

	data, err := proto.Marshal(resp)
	if err != nil {
		return nil, err
	}

	return &protobufs.CustomMessage{
		Capability: CapabilityPayloadVerification,
		Type:       MessageTypeTrustChainResponse,
		Data:       data,
	}, nil
}

// NewTrustChainErrorMessage creates an error response
func NewTrustChainErrorMessage(errMsg string) (*protobufs.CustomMessage, error) {
	resp := &pvproto.TrustChainResponse{
		ErrorMessage: errMsg,
	}

	data, err := proto.Marshal(resp)
	if err != nil {
		return nil, err
	}

	return &protobufs.CustomMessage{
		Capability: CapabilityPayloadVerification,
		Type:       MessageTypeTrustChainResponse,
		Data:       data,
	}, nil
}

// NewDetachedSignatureMessage creates a CustomMessage containing a detached signature
func NewDetachedSignatureMessage(signature []byte) (*protobufs.CustomMessage, error) {
	detached := &pvproto.DetachedSignature{
		Signature: signature,
		Algorithm: "SHA256withRSA",
	}

	data, err := proto.Marshal(detached)
	if err != nil {
		return nil, err
	}

	return &protobufs.CustomMessage{
		Capability: CapabilityPayloadVerification,
		Type:       MessageTypeDetachedSignature,
		Data:       data,
	}, nil
}
