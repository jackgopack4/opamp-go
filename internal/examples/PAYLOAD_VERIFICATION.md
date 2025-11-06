# OpAMP Payload Verification Feature

This directory contains a proof-of-concept implementation of cryptographic message verification for OpAMP using Custom Messages and Custom Capabilities.

## Overview

The payload verification feature provides end-to-end message authentication, allowing agents to cryptographically verify that messages from the OpAMP server are authentic and untampered.

### Key Benefits

- **Separate Trust Root**: Message signing uses a separate certificate chain from TLS
- **End-to-End Integrity**: Messages are signed by an authoritative source, not just the distribution server
- **Backwards Compatible**: Uses existing OpAMP extensibility (CustomMessage/CustomCapabilities)
- **Reduced Attack Surface**: Even if the OpAMP server is compromised, attackers cannot forge signed messages

## Architecture

```
┌─────────────┐                                    ┌─────────────┐
│   Agent     │                                    │   Server    │
│             │                                    │             │
│  Declares   │──── CustomCapabilities ─────────-->│             │
│  Capability │                                    │             │
│             │<──── TrustChainResponse ──────────-│  Sends      │
│  Verifies   │      (CustomMessage)               │  Cert Chain │
│  Cert Chain │                                    │             │
│             │                                    │             │
│             │<──── ServerToAgent ────────────────│  Attaches   │
│  Verifies   │      + DetachedSignature           │  Signature  │
│  Signature  │      (custom_message field)        │  to Message │
└─────────────┘                                    └─────────────┘
```

## Components

### 1. Shared Library

**Location**: `sharedinternal/payloadverification/`

Reusable package providing:
- `Verifier` - Client-side signature verification
- `Signer` - Server-side message signing
- Message type definitions (Protocol Buffers in `proto/`)
- Certificate chain handling

**Protocol Buffers**: Custom messages are defined in `proto/payload_verification.proto` and compiled to Go using `protoc-gen-go`. This ensures efficient binary encoding and type safety, consistent with the OpAMP core protocol.

See [payloadverification/README.md](sharedinternal/payloadverification/README.md) for API documentation and [payloadverification/proto/README.md](sharedinternal/payloadverification/proto/README.md) for protobuf schema details.

### 2. Certificate Generation

**Location**: `certs-signing/`

Script to generate a **separate** signing certificate chain:
```bash
cd certs-signing
./generate-signing-certs.sh
```

Generates:
- `signing-ca.cert.pem` - Root CA for message signing
- `signing-leaf.key.pem` - Server's signing private key
- `signing-chain.cert.pem` - Full certificate chain

**Important**: This is separate from TLS certificates to ensure that compromising the TLS layer doesn't allow message forgery.

## Running the Examples

The example agent and server have been **pre-integrated** with payload verification support. The feature is disabled by default and can be enabled with command-line flags.

### Quick Start

1. **Generate signing certificates**:
```bash
cd certs-signing
./generate-signing-certs.sh
```

2. **Start the server with verification enabled**:
```bash
cd server
go run main.go \
  --enable-payload-verification \
  --signing-key=../certs-signing/signing-leaf.key.pem \
  --signing-cert=../certs-signing/signing-chain.cert.pem
```

3. **Start the agent with verification enabled**:
```bash
cd agent
go run main.go \
  --enable-payload-verification \
  --payload-verification-ca=../certs-signing/signing-ca.cert.pem
```

For detailed usage instructions, see **[PAYLOAD_VERIFICATION_USAGE.md](PAYLOAD_VERIFICATION_USAGE.md)**.

### Implementation Reference

The example implementations serve as reference code for integrating payload verification into your own OpAMP applications.

#### Agent Implementation
- **Main entry point**: [`agent/main.go`](agent/main.go)
  - Command-line flag handling
  - Agent initialization with verification

- **Core logic**: [`agent/agent/agent.go`](agent/agent/agent.go)
  - Verifier initialization
  - Capability declaration
  - Message handling with verification

- **Verification handlers**: [`agent/agent/payload_verification.go`](agent/agent/payload_verification.go)
  - Trust chain verification
  - Detached signature verification
  - Error handling and disconnection logic

#### Server Implementation
- **Main entry point**: [`server/main.go`](server/main.go)
  - Command-line flag handling
  - Server initialization with signing

- **Core logic**: [`server/opampsrv/opampsrv.go`](server/opampsrv/opampsrv.go)
  - Signer initialization
  - Connection state tracking
  - Capability detection

- **Signing handlers**: [`server/opampsrv/payload_verification.go`](server/opampsrv/payload_verification.go)
  - Trust chain response generation
  - Detached signature creation
  - Message signing logic

## Custom Capability

```
io.opentelemetry.payload-verification.v1
```

This capability indicates that:
- **Agent**: Requires all server messages to be cryptographically signed
- **Server**: Can provide signed messages and certificate chain

## Message Flow

1. **Connection**: Agent declares `io.opentelemetry.payload-verification.v1` capability
2. **Trust Handshake**: Server responds with `TrustChainResponse` containing certificate chain
3. **Verification**: Agent verifies chain against trusted root CA
4. **Signed Messages**: All subsequent `ServerToAgent` messages include `DetachedSignature` in the `custom_message` field
5. **Ongoing Verification**: Agent verifies detached signature on every message; disconnects if missing or invalid

## API Reference

### Core Types

#### `Verifier`
Client-side signature verification.

```go
// Create a new verifier with a root CA certificate
func NewVerifier(rootCAPath string) (*Verifier, error)

// Verify a certificate chain against the trusted root CA
func (v *Verifier) VerifyTrustChain(chainDER [][]byte) error

// Verify a detached signature on a payload
func (v *Verifier) VerifySignature(payload, signature []byte) error
```

**Usage:**
```go
verifier, err := payloadverification.NewVerifier("/path/to/signing-ca.cert.pem")
if err != nil {
    // Handle error
}

// Verify trust chain (from TrustChainResponse)
err = verifier.VerifyTrustChain(response.CertificateChain)

// Verify signature (from DetachedSignature)
err = verifier.VerifySignature(messageBytes, signature)
```

#### `Signer`
Server-side message signing.

```go
// Create a new signer with private key and certificate chain
func NewSigner(keyPath, certChainPath string) (*Signer, error)

// Sign a payload and return the signature
func (s *Signer) Sign(payload []byte) ([]byte, error)

// Get the certificate chain (for sending to agents)
func (s *Signer) GetCertificateChain() []*x509.Certificate
```

**Usage:**
```go
signer, err := payloadverification.NewSigner(
    "/path/to/signing-leaf.key.pem",
    "/path/to/signing-chain.cert.pem",
)
if err != nil {
    // Handle error
}

// Get certificate chain to send to agent
chain := signer.GetCertificateChain()

// Sign a message
messageBytes, _ := proto.Marshal(serverToAgentMsg)
signature, err := signer.Sign(messageBytes)
```

### Custom Message Types

#### `TrustChainResponse`
Protobuf message containing the certificate chain sent from server to agent during trust establishment.

```go
type TrustChainResponse struct {
    CertificateChain [][]byte  // DER-encoded certificates (leaf first)
    ErrorMessage     string    // Error message if trust establishment failed
}
```

#### `DetachedSignature`
Protobuf message containing the detached signature for a `ServerToAgent` message.

```go
type DetachedSignature struct {
    Signature []byte   // The signature bytes
    Algorithm string   // Signing algorithm (e.g., "SHA256withRSA")
}
```

### Helper Functions

#### `NewTrustChainResponseMessage`
Creates a `CustomMessage` containing the certificate chain.

```go
func NewTrustChainResponseMessage(chain []*x509.Certificate) (*protobufs.CustomMessage, error)
```

**Example:**
```go
trustChainMsg, err := payloadverification.NewTrustChainResponseMessage(
    signer.GetCertificateChain(),
)
return &protobufs.ServerToAgent{
    InstanceUid:   msg.InstanceUid,
    CustomMessage: trustChainMsg,
}
```

#### `NewTrustChainErrorMessage`
Creates a `CustomMessage` containing an error response for trust establishment.

```go
func NewTrustChainErrorMessage(errMsg string) (*protobufs.CustomMessage, error)
```

#### `NewDetachedSignatureMessage`
Creates a `CustomMessage` containing a detached signature.

```go
func NewDetachedSignatureMessage(signature []byte) (*protobufs.CustomMessage, error)
```

**Example:**
```go
signature, _ := signer.Sign(messageBytes)
sigMsg, _ := payloadverification.NewDetachedSignatureMessage(signature)
response.CustomMessage = sigMsg
```

### Constants

#### Custom Capability
```go
const CapabilityPayloadVerification = "io.opentelemetry.payload-verification.v1"
```

Declare this capability:
- **Agent**: To require cryptographic verification of all server messages
- **Server**: To indicate support for message signing

#### Message Types
```go
const MessageTypeTrustChainResponse = "trust-chain-response"
const MessageTypeDetachedSignature  = "detached-signature"
```

Used in `CustomMessage.Type` field to identify the message type.

## Security Model

### Trust Hierarchy

```
┌──────────────────────────┐
│  Root CA (Offline)       │  ← Kept offline, generates intermediate
│  signing-ca.cert.pem     │
└────────────┬─────────────┘
             │
┌────────────▼─────────────┐
│  Intermediate CA         │  ← Online, signs server certificates
│  signing-intermediate    │
└────────────┬─────────────┘
             │
┌────────────▼─────────────┐
│  Leaf Certificate        │  ← Used by OpAMP server for signing
│  signing-leaf            │
└──────────────────────────┘
```

### Why Separate from TLS?

- **Defense in Depth**: TLS protects transport; signing protects message content
- **Trust Separation**: Different CAs = different trust roots
- **Offline Root**: Signing root CA can be kept completely offline
- **Attack Isolation**: Compromising TLS doesn't grant ability to forge messages

## Performance

- **RSA-2048 Signing**: ~1-2ms per message (server)
- **RSA-2048 Verification**: ~0.1ms per message (agent)
- **Overhead**: ~2KB per message (signature + metadata)

For high-frequency scenarios, consider:
- Batching messages
- Using ECDSA (faster than RSA)
- Implementing message type whitelisting

## Implementation Details

### Detached Signature Approach

The signature is calculated on the **entire** `ServerToAgent` message with the `custom_message` field cleared (to exclude the signature itself). This approach:

✅ **Advantages**:
- No message wrapping overhead
- Signature covers all fields of the message
- Clean integration with existing message flow
- Uses standard protobuf field for signature
- Backwards compatible with non-verifying agents

### Proof-of-Concept Using CustomMessage

This is a **proof-of-concept** using CustomMessage/CustomCapabilities:

✅ **Benefits**:
- No core protocol changes needed
- Backwards compatible
- Validates the design
- Can be deployed immediately
- Uses detached signatures (efficient)

⚠️ **Considerations**:
- Agent must reconstruct message for verification
- Signature stored in custom_message field
- Should inform RFC for native implementation

## Next Steps

This is a **proof-of-concept** implementation. To advance it:

1. **Test**: Run the example agent and server with payload verification enabled
2. **Measure**: Collect performance metrics (signing/verification latency, message overhead)
3. **Integrate**: Use the example implementations as a reference to add payload verification to your own OpAMP applications
4. **Feedback**: Identify edge cases, security considerations, and improvements
5. **RFC**: Use findings to refine the protocol proposal for native OpAMP support
6. **Standardize**: Work towards native implementation in the OpAMP protocol specification

## Files Structure

```
internal/examples/
├── PAYLOAD_VERIFICATION.md          (this file - complete documentation)
├── PAYLOAD_VERIFICATION_USAGE.md    (usage guide for example agent/server)
├── sharedinternal/
│   └── payloadverification/         # Reusable library
│       ├── README.md                # Quick reference (points to this doc)
│       ├── capabilities.go          # Capability constants
│       ├── messages.go              # Custom message types
│       ├── signer.go                # Server-side signing
│       ├── verifier.go              # Client-side verification
│       └── proto/                   # Protobuf definitions
│           ├── payload_verification.proto
│           ├── payload_verification.pb.go
│           └── README.md            # Protobuf schema details
├── certs-signing/                   # Certificate generation
│   └── generate-signing-certs.sh    # Setup script
├── agent/                           # Example agent with verification
│   ├── main.go
│   └── agent/
│       ├── agent.go
│       └── payload_verification.go
└── server/                          # Example server with signing
    ├── main.go
    └── opampsrv/
        ├── opampsrv.go
        └── payload_verification.go
```

## Related Documentation

- [OpAMP Specification](../opamp-spec/specification.md)
- [Custom Capabilities](../opamp-spec/specification.md#custom-capabilities)
- [Protobuf Schema Details](sharedinternal/payloadverification/proto/README.md)
- [Usage with Example Agent/Server](PAYLOAD_VERIFICATION_USAGE.md)

## Contributing

This is an experimental feature. Feedback welcome!

