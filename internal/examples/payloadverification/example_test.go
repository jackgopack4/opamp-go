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

package payloadverification_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/open-telemetry/opamp-go/internal/examples/payloadverification"
	"github.com/open-telemetry/opamp-go/protobufs"
	"google.golang.org/protobuf/proto"
)

// Example demonstrates the complete payload verification flow:
// 1. Agent declares capability
// 2. Server sends trust chain
// 3. Agent verifies trust chain
// 4. Server signs messages
// 5. Agent verifies signatures
func Example_completeFlow() {
	// Setup: Create test certificates
	tmpDir := setupTestEnvironment()
	defer os.RemoveAll(tmpDir)

	// ============================================
	// SERVER SIDE: Initialize signer
	// ============================================
	keyPath := filepath.Join(tmpDir, "signing.key")
	certPath := filepath.Join(tmpDir, "signing.cert")
	caPath := filepath.Join(tmpDir, "ca.cert")

	signer, err := payloadverification.NewSigner(keyPath, certPath)
	if err != nil {
		fmt.Printf("Failed to create signer: %v\n", err)
		return
	}

	// ============================================
	// AGENT SIDE: Initialize verifier
	// ============================================
	verifier, err := payloadverification.NewVerifier(caPath)
	if err != nil {
		fmt.Printf("Failed to create verifier: %v\n", err)
		return
	}

	// ============================================
	// STEP 1: Agent declares capability
	// ============================================
	agentCapabilities := &protobufs.CustomCapabilities{
		Capabilities: []string{
			payloadverification.CapabilityPayloadVerification,
		},
	}
	fmt.Printf("Agent declares capability: %s\n", agentCapabilities.Capabilities[0])

	// ============================================
	// STEP 2: Server sends trust chain response
	// ============================================
	trustChainMsg, err := payloadverification.NewTrustChainResponseMessage(
		signer.GetCertificateChain(),
	)
	if err != nil {
		fmt.Printf("Failed to create trust chain message: %v\n", err)
		return
	}

	trustChainResponse := &protobufs.ServerToAgent{
		InstanceUid:   []byte("test-agent-123"),
		CustomMessage: trustChainMsg,
	}

	fmt.Printf("Server sends trust chain response (type: %s)\n", trustChainMsg.Type)

	// ============================================
	// STEP 3: Agent receives and verifies trust chain
	// ============================================
	parsedTrustChain, err := payloadverification.ParseTrustChainResponse(trustChainResponse.CustomMessage)
	if err != nil {
		fmt.Printf("Failed to parse trust chain: %v\n", err)
		return
	}

	if parsedTrustChain.ErrorMessage != "" {
		fmt.Printf("Server returned error: %s\n", parsedTrustChain.ErrorMessage)
		return
	}

	err = verifier.VerifyTrustChain(parsedTrustChain.CertificateChain)
	if err != nil {
		fmt.Printf("Trust chain verification failed: %v\n", err)
		return
	}

	fmt.Printf("Agent verified trust chain: %d certificate(s)\n", len(parsedTrustChain.CertificateChain))

	// ============================================
	// STEP 4: Server creates and signs a regular message
	// ============================================
	regularMessage := &protobufs.ServerToAgent{
		InstanceUid: []byte("test-agent-123"),
		RemoteConfig: &protobufs.AgentRemoteConfig{
			Config: &protobufs.AgentConfigMap{
				ConfigMap: map[string]*protobufs.AgentConfigFile{
					"config.yaml": {
						Body: []byte("key: value"),
					},
				},
			},
		},
	}

	// Create a copy for signing (without custom_message)
	msgToSign := proto.Clone(regularMessage).(*protobufs.ServerToAgent)
	msgToSign.CustomMessage = nil

	// Marshal and sign
	msgBytes, _ := proto.Marshal(msgToSign)
	signature, err := signer.Sign(msgBytes)
	if err != nil {
		fmt.Printf("Failed to sign message: %v\n", err)
		return
	}

	// Attach signature to original message
	sigMsg, err := payloadverification.NewDetachedSignatureMessage(signature)
	if err != nil {
		fmt.Printf("Failed to create signature message: %v\n", err)
		return
	}
	regularMessage.CustomMessage = sigMsg

	fmt.Printf("Server signs message (signature size: %d bytes)\n", len(signature))

	// ============================================
	// STEP 5: Agent receives and verifies signature
	// ============================================
	if regularMessage.CustomMessage == nil {
		fmt.Println("Error: Message missing signature")
		return
	}

	detachedSig, err := payloadverification.ParseDetachedSignature(regularMessage.CustomMessage)
	if err != nil {
		fmt.Printf("Failed to parse signature: %v\n", err)
		return
	}

	// Extract message for verification (without custom_message)
	msgToVerify := proto.Clone(regularMessage).(*protobufs.ServerToAgent)
	msgToVerify.CustomMessage = nil
	msgBytes, _ = proto.Marshal(msgToVerify)

	err = verifier.VerifySignature(msgBytes, detachedSig.Signature)
	if err != nil {
		fmt.Printf("Signature verification failed: %v\n", err)
		return
	}

	fmt.Printf("Agent verified signature successfully (algorithm: %s)\n", detachedSig.Algorithm)

	// Output:
	// Agent declares capability: io.opentelemetry.payload-verification.v1
	// Server sends trust chain response (type: trust-chain-response)
	// Agent verified trust chain: 1 certificate(s)
	// Server signs message (signature size: 256 bytes)
	// Agent verified signature successfully (algorithm: SHA256withRSA)
}

// setupTestEnvironment creates temporary certificates for the example
func setupTestEnvironment() string {
	tmpDir, _ := os.MkdirTemp("", "payload-verification-example")

	// Create CA
	caKey, caCert := createCA()
	caPath := filepath.Join(tmpDir, "ca.cert")
	writeCert(caCert, caPath)

	// Create signing certificate
	signingKey, signingCert := createSigningCert(caKey, caCert)
	keyPath := filepath.Join(tmpDir, "signing.key")
	certPath := filepath.Join(tmpDir, "signing.cert")
	writeKey(signingKey, keyPath)
	writeCert(signingCert, certPath)

	return tmpDir
}

func createCA() (*rsa.PrivateKey, *x509.Certificate) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Example CA"},
			CommonName:   "Example Root CA",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	cert, _ := x509.ParseCertificate(certDER)
	return priv, cert
}

func createSigningCert(caKey *rsa.PrivateKey, caCert *x509.Certificate) (*rsa.PrivateKey, *x509.Certificate) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	template := x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			Organization: []string{"Example Org"},
			CommonName:   "Example Signing Cert",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, &template, caCert, &priv.PublicKey, caKey)
	cert, _ := x509.ParseCertificate(certDER)
	return priv, cert
}

func writeKey(key *rsa.PrivateKey, path string) {
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	os.WriteFile(path, keyPEM, 0600)
}

func writeCert(cert *x509.Certificate, path string) {
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
	os.WriteFile(path, certPEM, 0644)
}

