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

// Signer signs messages using a private key
type Signer struct {
	privateKey       *rsa.PrivateKey
	certificateChain []*x509.Certificate
	leafCert         *x509.Certificate
}

// NewSigner creates a new message signer from private key and certificate files
func NewSigner(keyPath, certChainPath string) (*Signer, error) {
	// Load private key
	privateKey, err := loadPrivateKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("load private key: %w", err)
	}

	// Load certificate chain
	chain, err := loadCertificateChain(certChainPath)
	if err != nil {
		return nil, fmt.Errorf("load cert chain: %w", err)
	}

	if len(chain) == 0 {
		return nil, fmt.Errorf("certificate chain is empty")
	}

	return &Signer{
		privateKey:       privateKey,
		certificateChain: chain,
		leafCert:         chain[0], // First cert is leaf
	}, nil
}

// Sign creates a detached signature for the given payload
func (s *Signer) Sign(payload []byte) ([]byte, error) {
	// Hash the payload
	hashed := sha256.Sum256(payload)

	// Sign the hash
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA256, hashed[:])
	if err != nil {
		return nil, fmt.Errorf("sign payload: %w", err)
	}

	return signature, nil
}

// GetCertificateChain returns the certificate chain (excluding root)
func (s *Signer) GetCertificateChain() []*x509.Certificate {
	return s.certificateChain
}

// loadPrivateKey loads an RSA private key from a PEM file
func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	// Try PKCS8 first
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err == nil {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key is not RSA")
		}
		return rsaKey, nil
	}

	// Try PKCS1
	rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	return rsaKey, nil
}

// loadCertificateChain loads a certificate chain from a PEM file
func loadCertificateChain(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read cert file: %w", err)
	}

	var certs []*x509.Certificate
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}

		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse certificate: %w", err)
			}
			certs = append(certs, cert)
		}

		data = rest
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found in file")
	}

	return certs, nil
}
