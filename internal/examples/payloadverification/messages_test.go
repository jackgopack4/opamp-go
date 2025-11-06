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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createTestCertificate creates a test X.509 certificate for testing purposes
func createTestCertificate(t *testing.T) *x509.Certificate {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test Org"},
			CommonName:   "Test Certificate",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert
}

func TestNewTrustChainResponseMessage(t *testing.T) {
	t.Run("valid certificate chain", func(t *testing.T) {
		cert := createTestCertificate(t)
		chain := []*x509.Certificate{cert}

		msg, err := NewTrustChainResponseMessage(chain)
		require.NoError(t, err)
		assert.NotNil(t, msg)
		assert.Equal(t, CapabilityPayloadVerification, msg.Capability)
		assert.Equal(t, MessageTypeTrustChainResponse, msg.Type)
		assert.NotEmpty(t, msg.Data)
	})

	t.Run("empty certificate chain", func(t *testing.T) {
		chain := []*x509.Certificate{}

		msg, err := NewTrustChainResponseMessage(chain)
		assert.Error(t, err)
		assert.Nil(t, msg)
		assert.Contains(t, err.Error(), "certificate chain cannot be empty")
	})

	t.Run("multiple certificates", func(t *testing.T) {
		cert1 := createTestCertificate(t)
		cert2 := createTestCertificate(t)
		chain := []*x509.Certificate{cert1, cert2}

		msg, err := NewTrustChainResponseMessage(chain)
		require.NoError(t, err)
		assert.NotNil(t, msg)
		assert.Equal(t, CapabilityPayloadVerification, msg.Capability)
		assert.Equal(t, MessageTypeTrustChainResponse, msg.Type)

		// Parse it back
		parsed, err := ParseTrustChainResponse(msg)
		require.NoError(t, err)
		assert.Len(t, parsed.CertificateChain, 2)
	})
}

func TestNewTrustChainErrorMessage(t *testing.T) {
	t.Run("valid error message", func(t *testing.T) {
		errorText := "certificate chain unavailable"

		msg, err := NewTrustChainErrorMessage(errorText)
		require.NoError(t, err)
		assert.NotNil(t, msg)
		assert.Equal(t, CapabilityPayloadVerification, msg.Capability)
		assert.Equal(t, MessageTypeTrustChainResponse, msg.Type)

		// Parse it back
		parsed, err := ParseTrustChainResponse(msg)
		require.NoError(t, err)
		assert.Equal(t, errorText, parsed.ErrorMessage)
		assert.Empty(t, parsed.CertificateChain)
	})

	t.Run("empty error message", func(t *testing.T) {
		msg, err := NewTrustChainErrorMessage("")
		require.NoError(t, err)
		assert.NotNil(t, msg)
	})
}

func TestNewDetachedSignatureMessage(t *testing.T) {
	t.Run("valid signature", func(t *testing.T) {
		signature := []byte("test-signature-bytes")

		msg, err := NewDetachedSignatureMessage(signature)
		require.NoError(t, err)
		assert.NotNil(t, msg)
		assert.Equal(t, CapabilityPayloadVerification, msg.Capability)
		assert.Equal(t, MessageTypeDetachedSignature, msg.Type)
		assert.NotEmpty(t, msg.Data)

		// Parse it back
		parsed, err := ParseDetachedSignature(msg)
		require.NoError(t, err)
		assert.Equal(t, signature, parsed.Signature)
		assert.Equal(t, "SHA256withRSA", parsed.Algorithm)
	})

	t.Run("empty signature", func(t *testing.T) {
		signature := []byte{}

		msg, err := NewDetachedSignatureMessage(signature)
		assert.Error(t, err)
		assert.Nil(t, msg)
		assert.Contains(t, err.Error(), "signature cannot be empty")
	})
}

func TestParseTrustChainResponse(t *testing.T) {
	t.Run("valid message", func(t *testing.T) {
		cert := createTestCertificate(t)
		chain := []*x509.Certificate{cert}

		msg, err := NewTrustChainResponseMessage(chain)
		require.NoError(t, err)

		parsed, err := ParseTrustChainResponse(msg)
		require.NoError(t, err)
		assert.NotNil(t, parsed)
		assert.Len(t, parsed.CertificateChain, 1)
		assert.Equal(t, cert.Raw, parsed.CertificateChain[0])
	})

	t.Run("nil message", func(t *testing.T) {
		parsed, err := ParseTrustChainResponse(nil)
		assert.Error(t, err)
		assert.Nil(t, parsed)
		assert.Contains(t, err.Error(), "custom message is nil")
	})

	t.Run("wrong capability", func(t *testing.T) {
		cert := createTestCertificate(t)
		chain := []*x509.Certificate{cert}

		msg, err := NewTrustChainResponseMessage(chain)
		require.NoError(t, err)
		msg.Capability = "wrong.capability"

		parsed, err := ParseTrustChainResponse(msg)
		assert.Error(t, err)
		assert.Nil(t, parsed)
		assert.Contains(t, err.Error(), "unexpected capability")
	})

	t.Run("wrong message type", func(t *testing.T) {
		cert := createTestCertificate(t)
		chain := []*x509.Certificate{cert}

		msg, err := NewTrustChainResponseMessage(chain)
		require.NoError(t, err)
		msg.Type = "wrong-type"

		parsed, err := ParseTrustChainResponse(msg)
		assert.Error(t, err)
		assert.Nil(t, parsed)
		assert.Contains(t, err.Error(), "unexpected message type")
	})

	t.Run("invalid protobuf data", func(t *testing.T) {
		cert := createTestCertificate(t)
		chain := []*x509.Certificate{cert}

		msg, err := NewTrustChainResponseMessage(chain)
		require.NoError(t, err)
		msg.Data = []byte("invalid protobuf data")

		parsed, err := ParseTrustChainResponse(msg)
		assert.Error(t, err)
		assert.Nil(t, parsed)
		assert.Contains(t, err.Error(), "failed to unmarshal")
	})
}

func TestParseDetachedSignature(t *testing.T) {
	t.Run("valid message", func(t *testing.T) {
		signature := []byte("test-signature-bytes")

		msg, err := NewDetachedSignatureMessage(signature)
		require.NoError(t, err)

		parsed, err := ParseDetachedSignature(msg)
		require.NoError(t, err)
		assert.NotNil(t, parsed)
		assert.Equal(t, signature, parsed.Signature)
		assert.Equal(t, "SHA256withRSA", parsed.Algorithm)
	})

	t.Run("nil message", func(t *testing.T) {
		parsed, err := ParseDetachedSignature(nil)
		assert.Error(t, err)
		assert.Nil(t, parsed)
		assert.Contains(t, err.Error(), "custom message is nil")
	})

	t.Run("wrong capability", func(t *testing.T) {
		signature := []byte("test-signature-bytes")

		msg, err := NewDetachedSignatureMessage(signature)
		require.NoError(t, err)
		msg.Capability = "wrong.capability"

		parsed, err := ParseDetachedSignature(msg)
		assert.Error(t, err)
		assert.Nil(t, parsed)
		assert.Contains(t, err.Error(), "unexpected capability")
	})

	t.Run("wrong message type", func(t *testing.T) {
		signature := []byte("test-signature-bytes")

		msg, err := NewDetachedSignatureMessage(signature)
		require.NoError(t, err)
		msg.Type = "wrong-type"

		parsed, err := ParseDetachedSignature(msg)
		assert.Error(t, err)
		assert.Nil(t, parsed)
		assert.Contains(t, err.Error(), "unexpected message type")
	})

	t.Run("invalid protobuf data", func(t *testing.T) {
		signature := []byte("test-signature-bytes")

		msg, err := NewDetachedSignatureMessage(signature)
		require.NoError(t, err)
		msg.Data = []byte("invalid protobuf data")

		parsed, err := ParseDetachedSignature(msg)
		assert.Error(t, err)
		assert.Nil(t, parsed)
		assert.Contains(t, err.Error(), "failed to unmarshal")
	})
}

func TestRoundTripTrustChainResponse(t *testing.T) {
	cert := createTestCertificate(t)
	chain := []*x509.Certificate{cert}

	// Create message
	msg, err := NewTrustChainResponseMessage(chain)
	require.NoError(t, err)

	// Parse it back
	parsed, err := ParseTrustChainResponse(msg)
	require.NoError(t, err)

	// Verify data integrity
	assert.Len(t, parsed.CertificateChain, 1)
	assert.Equal(t, cert.Raw, parsed.CertificateChain[0])
	assert.Empty(t, parsed.ErrorMessage)
}

func TestRoundTripDetachedSignature(t *testing.T) {
	signature := []byte("test-signature-data-12345")

	// Create message
	msg, err := NewDetachedSignatureMessage(signature)
	require.NoError(t, err)

	// Parse it back
	parsed, err := ParseDetachedSignature(msg)
	require.NoError(t, err)

	// Verify data integrity
	assert.Equal(t, signature, parsed.Signature)
	assert.Equal(t, "SHA256withRSA", parsed.Algorithm)
}

