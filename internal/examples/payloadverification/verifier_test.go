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
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createTestCA(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test CA"},
			CommonName:   "Test Root CA",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return priv, cert
}

func createTestLeafCert(t *testing.T, caKey *rsa.PrivateKey, caCert *x509.Certificate) (*rsa.PrivateKey, *x509.Certificate) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			Organization: []string{"Test Org"},
			CommonName:   "Test Leaf",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, caCert, &priv.PublicKey, caKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return priv, cert
}

func TestNewVerifier(t *testing.T) {
	t.Run("valid root CA", func(t *testing.T) {
		tmpDir := t.TempDir()
		caPath := filepath.Join(tmpDir, "ca.cert")

		_, caCert := createTestCA(t)
		writeCertToFile(t, caCert, caPath)

		verifier, err := NewVerifier(caPath)
		require.NoError(t, err)
		assert.NotNil(t, verifier)
		assert.NotNil(t, verifier.rootCA)
		assert.NotNil(t, verifier.trustPool)
	})

	t.Run("missing CA file", func(t *testing.T) {
		verifier, err := NewVerifier("/nonexistent/ca.cert")
		assert.Error(t, err)
		assert.Nil(t, verifier)
		assert.Contains(t, err.Error(), "failed to read root CA")
	})

	t.Run("invalid CA format", func(t *testing.T) {
		tmpDir := t.TempDir()
		caPath := filepath.Join(tmpDir, "invalid.cert")

		err := os.WriteFile(caPath, []byte("invalid cert data"), 0644)
		require.NoError(t, err)

		verifier, err := NewVerifier(caPath)
		assert.Error(t, err)
		assert.Nil(t, verifier)
		assert.Contains(t, err.Error(), "failed to parse root CA")
	})
}

func TestVerifyTrustChain(t *testing.T) {
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.cert")

	caKey, caCert := createTestCA(t)
	writeCertToFile(t, caCert, caPath)

	verifier, err := NewVerifier(caPath)
	require.NoError(t, err)

	t.Run("valid chain", func(t *testing.T) {
		_, leafCert := createTestLeafCert(t, caKey, caCert)

		chain := [][]byte{leafCert.Raw}
		err := verifier.VerifyTrustChain(chain)
		require.NoError(t, err)
		assert.NotNil(t, verifier.publicKey)
		assert.True(t, verifier.HasEstablishedTrust())
	})

	t.Run("empty chain", func(t *testing.T) {
		v2, err := NewVerifier(caPath)
		require.NoError(t, err)

		chain := [][]byte{}
		err = v2.VerifyTrustChain(chain)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "certificate chain is empty")
		assert.False(t, v2.HasEstablishedTrust())
	})

	t.Run("invalid certificate DER", func(t *testing.T) {
		v2, err := NewVerifier(caPath)
		require.NoError(t, err)

		chain := [][]byte{[]byte("invalid DER data")}
		err = v2.VerifyTrustChain(chain)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse certificate")
		assert.False(t, v2.HasEstablishedTrust())
	})

	t.Run("untrusted chain", func(t *testing.T) {
		v2, err := NewVerifier(caPath)
		require.NoError(t, err)

		// Create a certificate signed by a different CA
		otherCAKey, otherCACert := createTestCA(t)
		_, leafCert := createTestLeafCert(t, otherCAKey, otherCACert)

		chain := [][]byte{leafCert.Raw}
		err = v2.VerifyTrustChain(chain)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "certificate chain verification failed")
		assert.False(t, v2.HasEstablishedTrust())
	})

	t.Run("chain with intermediate", func(t *testing.T) {
		v2, err := NewVerifier(caPath)
		require.NoError(t, err)

		// Create intermediate CA
		intermediateKey, intermediateCert := createTestLeafCert(t, caKey, caCert)
		// Modify to make it a CA
		intermediateCert.IsCA = true
		intermediateCert.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		intermediateCertDER, err := x509.CreateCertificate(rand.Reader, intermediateCert, caCert, &intermediateKey.PublicKey, caKey)
		require.NoError(t, err)
		intermediateCert, err = x509.ParseCertificate(intermediateCertDER)
		require.NoError(t, err)

		// Create leaf signed by intermediate
		_, leafCert := createTestLeafCert(t, intermediateKey, intermediateCert)

		chain := [][]byte{leafCert.Raw, intermediateCert.Raw}
		err = v2.VerifyTrustChain(chain)
		require.NoError(t, err)
		assert.True(t, v2.HasEstablishedTrust())
	})
}

func TestVerifySignature(t *testing.T) {
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.cert")
	keyPath := filepath.Join(tmpDir, "leaf.key")

	caKey, caCert := createTestCA(t)
	writeCertToFile(t, caCert, caPath)

	leafKey, leafCert := createTestLeafCert(t, caKey, caCert)
	writeKeyToFile(t, leafKey, keyPath)

	verifier, err := NewVerifier(caPath)
	require.NoError(t, err)

	// Establish trust
	chain := [][]byte{leafCert.Raw}
	err = verifier.VerifyTrustChain(chain)
	require.NoError(t, err)

	t.Run("valid signature", func(t *testing.T) {
		payload := []byte("test message")

		// Create signer with same key
		certPath := filepath.Join(tmpDir, "leaf.cert")
		writeCertToFile(t, leafCert, certPath)

		signer, err := NewSigner(keyPath, certPath)
		require.NoError(t, err)

		signature, err := signer.Sign(payload)
		require.NoError(t, err)

		err = verifier.VerifySignature(payload, signature)
		require.NoError(t, err)
	})

	t.Run("invalid signature", func(t *testing.T) {
		payload := []byte("test message")
		signature := []byte("invalid signature")

		err := verifier.VerifySignature(payload, signature)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "signature verification failed")
	})

	t.Run("empty signature", func(t *testing.T) {
		payload := []byte("test message")
		signature := []byte{}

		err := verifier.VerifySignature(payload, signature)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "signature is empty")
	})

	t.Run("wrong payload", func(t *testing.T) {
		originalPayload := []byte("original message")
		tamperedPayload := []byte("tampered message")

		certPath := filepath.Join(tmpDir, "leaf.cert")
		writeCertToFile(t, leafCert, certPath)

		signer, err := NewSigner(keyPath, certPath)
		require.NoError(t, err)

		signature, err := signer.Sign(originalPayload)
		require.NoError(t, err)

		err = verifier.VerifySignature(tamperedPayload, signature)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "signature verification failed")
	})

	t.Run("trust not established", func(t *testing.T) {
		v2, err := NewVerifier(caPath)
		require.NoError(t, err)

		payload := []byte("test message")
		signature := []byte("some signature")

		err = v2.VerifySignature(payload, signature)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "trust chain not established")
		assert.False(t, v2.HasEstablishedTrust())
	})
}

func TestHasEstablishedTrust(t *testing.T) {
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.cert")

	caKey, caCert := createTestCA(t)
	writeCertToFile(t, caCert, caPath)

	verifier, err := NewVerifier(caPath)
	require.NoError(t, err)

	t.Run("before trust establishment", func(t *testing.T) {
		assert.False(t, verifier.HasEstablishedTrust())
	})

	t.Run("after trust establishment", func(t *testing.T) {
		_, leafCert := createTestLeafCert(t, caKey, caCert)

		chain := [][]byte{leafCert.Raw}
		err := verifier.VerifyTrustChain(chain)
		require.NoError(t, err)

		assert.True(t, verifier.HasEstablishedTrust())
	})
}

func TestEndToEndSigningAndVerification(t *testing.T) {
	tmpDir := t.TempDir()

	// Setup CA
	caKey, caCert := createTestCA(t)
	caPath := filepath.Join(tmpDir, "ca.cert")
	writeCertToFile(t, caCert, caPath)

	// Setup leaf certificate and key
	leafKey, leafCert := createTestLeafCert(t, caKey, caCert)
	keyPath := filepath.Join(tmpDir, "leaf.key")
	certPath := filepath.Join(tmpDir, "leaf.cert")
	writeKeyToFile(t, leafKey, keyPath)
	writeCertToFile(t, leafCert, certPath)

	// Create signer
	signer, err := NewSigner(keyPath, certPath)
	require.NoError(t, err)

	// Create verifier
	verifier, err := NewVerifier(caPath)
	require.NoError(t, err)

	// Establish trust
	chain := signer.GetCertificateChain()
	chainDER := make([][]byte, len(chain))
	for i, cert := range chain {
		chainDER[i] = cert.Raw
	}
	err = verifier.VerifyTrustChain(chainDER)
	require.NoError(t, err)

	// Sign and verify multiple messages
	messages := [][]byte{
		[]byte("message 1"),
		[]byte("message 2"),
		[]byte(""),
		[]byte("a very long message that contains many bytes and characters"),
	}

	for i, msg := range messages {
		t.Run("message_"+string(rune(i)), func(t *testing.T) {
			signature, err := signer.Sign(msg)
			require.NoError(t, err)

			err = verifier.VerifySignature(msg, signature)
			require.NoError(t, err)
		})
	}
}
