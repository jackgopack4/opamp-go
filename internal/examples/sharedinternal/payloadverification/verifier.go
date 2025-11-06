package payloadverification

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

// Verifier verifies message signatures
type Verifier struct {
	rootCA        *x509.Certificate
	leafCert      *x509.Certificate
	trustVerified bool
}

// NewVerifier creates a new message verifier with a root CA
func NewVerifier(rootCAPath string) (*Verifier, error) {
	rootCA, err := loadCertificate(rootCAPath)
	if err != nil {
		return nil, fmt.Errorf("load root CA: %w", err)
	}

	return &Verifier{
		rootCA: rootCA,
	}, nil
}

// VerifyTrustChain verifies the certificate chain and stores the leaf cert
func (v *Verifier) VerifyTrustChain(chainDER [][]byte) error {
	// Parse certificates from DER
	chain := make([]*x509.Certificate, len(chainDER))
	for i, der := range chainDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("parse certificate %d: %w", i, err)
		}
		chain[i] = cert
	}

	if len(chain) == 0 {
		return fmt.Errorf("empty certificate chain")
	}

	// Build verification options
	roots := x509.NewCertPool()
	roots.AddCert(v.rootCA)

	intermediates := x509.NewCertPool()
	for i := 1; i < len(chain); i++ {
		intermediates.AddCert(chain[i])
	}

	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}

	// Verify the leaf certificate
	leafCert := chain[0]
	if _, err := leafCert.Verify(opts); err != nil {
		return fmt.Errorf("verify certificate chain: %w", err)
	}

	// Store verified leaf certificate
	v.leafCert = leafCert
	v.trustVerified = true

	return nil
}

// VerifySignature verifies a detached signature on a payload
func (v *Verifier) VerifySignature(payload, signature []byte) error {
	if !v.trustVerified {
		return fmt.Errorf("trust chain not verified")
	}

	// Hash the payload
	hashed := sha256.Sum256(payload)

	// Get public key from leaf cert
	publicKey, ok := v.leafCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("certificate does not contain RSA public key")
	}

	// Verify signature
	err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, hashed[:], signature)
	if err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	return nil
}

// loadCertificate loads a single certificate from a PEM file
func loadCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read cert file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}

	return cert, nil
}
