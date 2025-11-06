# OpAMP Payload Verification Library

This package provides cryptographic signature verification for OpAMP messages using Custom Messages and Custom Capabilities.

## Quick Start

### Agent Side
```go
import "github.com/open-telemetry/opamp-go/internal/examples/sharedinternal/payloadverification"

// Create verifier with root CA
verifier, err := payloadverification.NewVerifier("/path/to/signing-ca.cert.pem")

// Declare capability
client.SetCustomCapabilities(&protobufs.CustomCapabilities{
    Capabilities: []string{payloadverification.CapabilityPayloadVerification},
})

// Verify trust chain when received
err = verifier.VerifyTrustChain(response.CertificateChain)

// Verify detached signatures on messages
err = verifier.VerifySignature(messageBytes, signature)
```

### Server Side
```go
// Create signer with private key and cert chain
signer, err := payloadverification.NewSigner(
    "/path/to/signing-leaf.key.pem",
    "/path/to/signing-chain.cert.pem",
)

// Get certificate chain to send to agent
chain := signer.GetCertificateChain()

// Sign a message
signature, err := signer.Sign(messageBytes)
```

## Core API

### Types
- **`Verifier`** - Client-side signature verification
  - `NewVerifier(rootCAPath string) (*Verifier, error)`
  - `VerifyTrustChain(chainDER [][]byte) error`
  - `VerifySignature(payload, signature []byte) error`

- **`Signer`** - Server-side message signing
  - `NewSigner(keyPath, certChainPath string) (*Signer, error)`
  - `Sign(payload []byte) ([]byte, error)`
  - `GetCertificateChain() []*x509.Certificate`

### Helper Functions
- `NewTrustChainResponseMessage(chain []*x509.Certificate) (*protobufs.CustomMessage, error)`
- `NewTrustChainErrorMessage(errMsg string) (*protobufs.CustomMessage, error)`
- `NewDetachedSignatureMessage(signature []byte) (*protobufs.CustomMessage, error)`

### Constants
```go
const CapabilityPayloadVerification = "io.opentelemetry.payload-verification.v1"
const MessageTypeTrustChainResponse = "trust-chain-response"
const MessageTypeDetachedSignature  = "detached-signature"
```

## Complete Documentation

For complete documentation including:
- Architecture and design
- Complete integration examples
- Security model and best practices
- Certificate generation
- Performance considerations
- Message flow diagrams

See: **[../../PAYLOAD_VERIFICATION.md](../../PAYLOAD_VERIFICATION.md)**

## Usage with Example Agent/Server

For usage instructions with the example agent and server implementations, see: **[../../PAYLOAD_VERIFICATION_USAGE.md](../../PAYLOAD_VERIFICATION_USAGE.md)**

## Protobuf Schema

For details about the protobuf message definitions, see: **[proto/README.md](proto/README.md)**
