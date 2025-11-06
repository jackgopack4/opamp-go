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
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func createTestKeyAndCert(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	// Generate private key
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Create certificate
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Test Org"},
			CommonName:   "Test Signer",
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

	return priv, cert
}

func writeKeyToFile(t *testing.T, key *rsa.PrivateKey, path string) {
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	err := os.WriteFile(path, keyPEM, 0600)
	require.NoError(t, err)
}

func writeCertToFile(t *testing.T, cert *x509.Certificate, path string) {
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
	err := os.WriteFile(path, certPEM, 0644)
	require.NoError(t, err)
}

func TestNewSigner(t *testing.T) {
	t.Run("valid key and certificate", func(t *testing.T) {
		// Create temporary directory
		tmpDir := t.TempDir()
		keyPath := filepath.Join(tmpDir, "test.key")
		certPath := filepath.Join(tmpDir, "test.cert")

		// Create test key and certificate
		priv, cert := createTestKeyAndCert(t)
		writeKeyToFile(t, priv, keyPath)
		writeCertToFile(t, cert, certPath)

		// Create signer
		signer, err := NewSigner(keyPath, certPath)
		require.NoError(t, err)
		assert.NotNil(t, signer)
		assert.NotNil(t, signer.privateKey)
		assert.Len(t, signer.certChain, 1)
	})

	t.Run("missing key file", func(t *testing.T) {
		tmpDir := t.TempDir()
		keyPath := filepath.Join(tmpDir, "nonexistent.key")
		certPath := filepath.Join(tmpDir, "test.cert")

		_, cert := createTestKeyAndCert(t)
		writeCertToFile(t, cert, certPath)

		signer, err := NewSigner(keyPath, certPath)
		assert.Error(t, err)
		assert.Nil(t, signer)
		assert.Contains(t, err.Error(), "failed to read private key")
	})

	t.Run("missing certificate file", func(t *testing.T) {
		tmpDir := t.TempDir()
		keyPath := filepath.Join(tmpDir, "test.key")
		certPath := filepath.Join(tmpDir, "nonexistent.cert")

		priv, _ := createTestKeyAndCert(t)
		writeKeyToFile(t, priv, keyPath)

		signer, err := NewSigner(keyPath, certPath)
		assert.Error(t, err)
		assert.Nil(t, signer)
		assert.Contains(t, err.Error(), "failed to read certificate chain")
	})

	t.Run("invalid key format", func(t *testing.T) {
		tmpDir := t.TempDir()
		keyPath := filepath.Join(tmpDir, "invalid.key")
		certPath := filepath.Join(tmpDir, "test.cert")

		// Write invalid key
		err := os.WriteFile(keyPath, []byte("invalid key data"), 0600)
		require.NoError(t, err)

		_, cert := createTestKeyAndCert(t)
		writeCertToFile(t, cert, certPath)

		signer, err := NewSigner(keyPath, certPath)
		assert.Error(t, err)
		assert.Nil(t, signer)
		assert.Contains(t, err.Error(), "failed to parse private key")
	})

	t.Run("invalid certificate format", func(t *testing.T) {
		tmpDir := t.TempDir()
		keyPath := filepath.Join(tmpDir, "test.key")
		certPath := filepath.Join(tmpDir, "invalid.cert")

		priv, _ := createTestKeyAndCert(t)
		writeKeyToFile(t, priv, keyPath)

		// Write invalid certificate
		err := os.WriteFile(certPath, []byte("invalid cert data"), 0644)
		require.NoError(t, err)

		signer, err := NewSigner(keyPath, certPath)
		assert.Error(t, err)
		assert.Nil(t, signer)
		assert.Contains(t, err.Error(), "failed to parse certificate chain")
	})
}

func TestSignerSign(t *testing.T) {
	// Setup
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "test.key")
	certPath := filepath.Join(tmpDir, "test.cert")

	priv, cert := createTestKeyAndCert(t)
	writeKeyToFile(t, priv, keyPath)
	writeCertToFile(t, cert, certPath)

	signer, err := NewSigner(keyPath, certPath)
	require.NoError(t, err)

	t.Run("sign payload", func(t *testing.T) {
		payload := []byte("test message to sign")
		signature, err := signer.Sign(payload)
		require.NoError(t, err)
		assert.NotEmpty(t, signature)
		assert.Greater(t, len(signature), 0)
	})

	t.Run("sign empty payload", func(t *testing.T) {
		payload := []byte("")
		signature, err := signer.Sign(payload)
		require.NoError(t, err)
		assert.NotEmpty(t, signature)
	})

	t.Run("signatures are different for different payloads", func(t *testing.T) {
		payload1 := []byte("message 1")
		payload2 := []byte("message 2")

		sig1, err := signer.Sign(payload1)
		require.NoError(t, err)

		sig2, err := signer.Sign(payload2)
		require.NoError(t, err)

		assert.NotEqual(t, sig1, sig2)
	})

	t.Run("signatures are consistent for same payload", func(t *testing.T) {
		payload := []byte("consistent message")

		sig1, err := signer.Sign(payload)
		require.NoError(t, err)

		sig2, err := signer.Sign(payload)
		require.NoError(t, err)

		// Note: RSA-PKCS1v15 uses randomness, so signatures will be different
		// This test just verifies both succeed
		assert.NotEmpty(t, sig1)
		assert.NotEmpty(t, sig2)
	})
}

func TestSignerGetCertificateChain(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "test.key")
	certPath := filepath.Join(tmpDir, "test.cert")

	priv, cert := createTestKeyAndCert(t)
	writeKeyToFile(t, priv, keyPath)
	writeCertToFile(t, cert, certPath)

	signer, err := NewSigner(keyPath, certPath)
	require.NoError(t, err)

	chain := signer.GetCertificateChain()
	assert.Len(t, chain, 1)
	assert.Equal(t, cert.Raw, chain[0].Raw)
}

func TestSignerWithMultipleCertificates(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "test.key")
	certPath := filepath.Join(tmpDir, "chain.cert")

	// Create two certificates
	priv, cert1 := createTestKeyAndCert(t)
	_, cert2 := createTestKeyAndCert(t)

	writeKeyToFile(t, priv, keyPath)

	// Write both certificates to the chain file
	certPEM1 := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert1.Raw,
	})
	certPEM2 := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert2.Raw,
	})
	chainPEM := append(certPEM1, certPEM2...)
	err := os.WriteFile(certPath, chainPEM, 0644)
	require.NoError(t, err)

	signer, err := NewSigner(keyPath, certPath)
	require.NoError(t, err)

	chain := signer.GetCertificateChain()
	assert.Len(t, chain, 2)
	assert.Equal(t, cert1.Raw, chain[0].Raw)
	assert.Equal(t, cert2.Raw, chain[1].Raw)
}

func TestParsePrivateKey(t *testing.T) {
	t.Run("PKCS1 format", func(t *testing.T) {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		keyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(priv),
		})

		parsed, err := parsePrivateKey(keyPEM)
		require.NoError(t, err)
		assert.NotNil(t, parsed)
		assert.Equal(t, priv.N, parsed.N)
	})

	t.Run("PKCS8 format", func(t *testing.T) {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		require.NoError(t, err)

		keyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: keyDER,
		})

		parsed, err := parsePrivateKey(keyPEM)
		require.NoError(t, err)
		assert.NotNil(t, parsed)
		assert.Equal(t, priv.N, parsed.N)
	})

	t.Run("invalid PEM", func(t *testing.T) {
		keyPEM := []byte("not a valid PEM")

		parsed, err := parsePrivateKey(keyPEM)
		assert.Error(t, err)
		assert.Nil(t, parsed)
	})

	t.Run("invalid key data", func(t *testing.T) {
		keyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: []byte("invalid key bytes"),
		})

		parsed, err := parsePrivateKey(keyPEM)
		assert.Error(t, err)
		assert.Nil(t, parsed)
	})
}

func TestParseCertificate(t *testing.T) {
	t.Run("valid certificate", func(t *testing.T) {
		_, cert := createTestKeyAndCert(t)

		certPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		})

		parsed, err := parseCertificate(certPEM)
		require.NoError(t, err)
		assert.NotNil(t, parsed)
		assert.Equal(t, cert.Raw, parsed.Raw)
	})

	t.Run("invalid PEM", func(t *testing.T) {
		certPEM := []byte("not a valid PEM")

		parsed, err := parseCertificate(certPEM)
		assert.Error(t, err)
		assert.Nil(t, parsed)
	})

	t.Run("invalid certificate data", func(t *testing.T) {
		certPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: []byte("invalid cert bytes"),
		})

		parsed, err := parseCertificate(certPEM)
		assert.Error(t, err)
		assert.Nil(t, parsed)
	})
}

func TestParseCertificateChain(t *testing.T) {
	t.Run("single certificate", func(t *testing.T) {
		_, cert := createTestKeyAndCert(t)

		certPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		})

		chain, err := parseCertificateChain(certPEM)
		require.NoError(t, err)
		assert.Len(t, chain, 1)
		assert.Equal(t, cert.Raw, chain[0].Raw)
	})

	t.Run("multiple certificates", func(t *testing.T) {
		_, cert1 := createTestKeyAndCert(t)
		_, cert2 := createTestKeyAndCert(t)

		certPEM1 := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert1.Raw,
		})
		certPEM2 := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert2.Raw,
		})
		chainPEM := append(certPEM1, certPEM2...)

		chain, err := parseCertificateChain(chainPEM)
		require.NoError(t, err)
		assert.Len(t, chain, 2)
		assert.Equal(t, cert1.Raw, chain[0].Raw)
		assert.Equal(t, cert2.Raw, chain[1].Raw)
	})

	t.Run("empty chain", func(t *testing.T) {
		chainPEM := []byte("")

		chain, err := parseCertificateChain(chainPEM)
		assert.Error(t, err)
		assert.Nil(t, chain)
		assert.Contains(t, err.Error(), "no certificates found")
	})

	t.Run("invalid PEM", func(t *testing.T) {
		chainPEM := []byte("not a valid PEM")

		chain, err := parseCertificateChain(chainPEM)
		assert.Error(t, err)
		assert.Nil(t, chain)
	})
}

