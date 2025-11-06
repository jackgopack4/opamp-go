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
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"os"
)

// Verifier handles client-side verification of server messages.
type Verifier struct {
	rootCA    *x509.Certificate
	publicKey *rsa.PublicKey
	trustPool *x509.CertPool
}

// NewVerifier creates a new Verifier with the specified root CA certificate.
// The root CA is used to verify the server's certificate chain.
func NewVerifier(rootCAPath string) (*Verifier, error) {
	// Read root CA certificate
	rootCAPEM, err := os.ReadFile(rootCAPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read root CA: %w", err)
	}

	rootCA, err := parseCertificate(rootCAPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse root CA: %w", err)
	}

	// Create a certificate pool with the root CA
	trustPool := x509.NewCertPool()
	trustPool.AddCert(rootCA)

	return &Verifier{
		rootCA:    rootCA,
		trustPool: trustPool,
	}, nil
}

// VerifyTrustChain verifies a certificate chain against the trusted root CA.
// The chain should be in DER format with the leaf certificate first.
// After successful verification, the leaf certificate's public key is stored for signature verification.
func (v *Verifier) VerifyTrustChain(chainDER [][]byte) error {
	if len(chainDER) == 0 {
		return fmt.Errorf("certificate chain is empty")
	}

	// Parse all certificates in the chain
	certs := make([]*x509.Certificate, len(chainDER))
	for i, certDER := range chainDER {
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			return fmt.Errorf("failed to parse certificate %d: %w", i, err)
		}
		certs[i] = cert
	}

	// The first certificate should be the leaf (signing) certificate
	leafCert := certs[0]

	// Build intermediate pool (all certificates except leaf)
	intermediates := x509.NewCertPool()
	for i := 1; i < len(certs); i++ {
		intermediates.AddCert(certs[i])
	}

	// Verify the certificate chain
	opts := x509.VerifyOptions{
		Roots:         v.trustPool,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}

	if _, err := leafCert.Verify(opts); err != nil {
		return fmt.Errorf("certificate chain verification failed: %w", err)
	}

	// Extract and store the public key for signature verification
	publicKey, ok := leafCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("leaf certificate does not contain an RSA public key")
	}

	v.publicKey = publicKey
	return nil
}

// VerifySignature verifies a detached signature on the given payload.
// The public key must have been established via VerifyTrustChain before calling this method.
func (v *Verifier) VerifySignature(payload, signature []byte) error {
	if v.publicKey == nil {
		return fmt.Errorf("trust chain not established; call VerifyTrustChain first")
	}

	if len(signature) == 0 {
		return fmt.Errorf("signature is empty")
	}

	// Compute SHA-256 hash of the payload
	hash := sha256.Sum256(payload)

	// Verify the signature using RSA-PSS
	err := rsa.VerifyPKCS1v15(v.publicKey, crypto.SHA256, hash[:], signature)
	if err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	return nil
}

// HasEstablishedTrust returns true if the trust chain has been verified
// and the verifier is ready to verify signatures.
func (v *Verifier) HasEstablishedTrust() bool {
	return v.publicKey != nil
}
