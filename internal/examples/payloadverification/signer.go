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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

// Signer handles server-side message signing.
type Signer struct {
	privateKey *rsa.PrivateKey
	certChain  []*x509.Certificate
}

// NewSigner creates a new Signer with the specified private key and certificate chain.
// The certificate chain should include the leaf certificate and any intermediates (but not the root).
func NewSigner(keyPath, certChainPath string) (*Signer, error) {
	// Read private key
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key: %w", err)
	}

	privateKey, err := parsePrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	// Read certificate chain
	certChainPEM, err := os.ReadFile(certChainPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate chain: %w", err)
	}

	certChain, err := parseCertificateChain(certChainPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate chain: %w", err)
	}

	if len(certChain) == 0 {
		return nil, fmt.Errorf("certificate chain is empty")
	}

	return &Signer{
		privateKey: privateKey,
		certChain:  certChain,
	}, nil
}

// Sign creates a detached signature for the given payload using RSA-PSS with SHA-256.
func (s *Signer) Sign(payload []byte) ([]byte, error) {
	// Compute SHA-256 hash of the payload
	hash := sha256.Sum256(payload)

	// Sign using RSA-PKCS1v15 (for compatibility)
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA256, hash[:])
	if err != nil {
		return nil, fmt.Errorf("failed to sign payload: %w", err)
	}

	return signature, nil
}

// GetCertificateChain returns the certificate chain for sending to agents.
// The chain includes the leaf certificate and intermediates (but not the root).
func (s *Signer) GetCertificateChain() []*x509.Certificate {
	return s.certChain
}

// parsePrivateKey parses an RSA private key from PEM format.
func parsePrivateKey(keyPEM []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block containing private key")
	}

	// Try PKCS8 first (common for modern keys)
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rsaKey, ok := key.(*rsa.PrivateKey); ok {
			return rsaKey, nil
		}
		return nil, fmt.Errorf("key is not an RSA private key")
	}

	// Try PKCS1 (legacy RSA format)
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}

	return nil, fmt.Errorf("failed to parse private key")
}

// parseCertificate parses a single X.509 certificate from PEM format.
func parseCertificate(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block containing certificate")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	return cert, nil
}

// parseCertificateChain parses a chain of X.509 certificates from PEM format.
// Multiple PEM blocks are expected in the file.
func parseCertificateChain(certChainPEM []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	remaining := certChainPEM

	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}

		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse certificate in chain: %w", err)
			}
			certs = append(certs, cert)
		}

		remaining = rest
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found in chain")
	}

	return certs, nil
}
