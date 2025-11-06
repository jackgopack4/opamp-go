# OpAMP Payload Verification Library

This package provides cryptographic verification capabilities for OpAMP (Open Agent Management Protocol) using custom messages and custom capabilities.

## Overview

The payload verification feature enables agents to cryptographically verify that messages from the OpAMP server are authentic and untampered. This is achieved through:

1. **Custom Capability Declaration**: Agent declares `io.opentelemetry.payload-verification.v1` capability
2. **Trust Chain Exchange**: Server sends its certificate chain to the agent
3. **Message Signing**: All subsequent server messages include detached signatures
4. **Signature Verification**: Agent verifies every message or disconnects

## Components

### 1. Capabilities

```go
const CapabilityPayloadVerification = "io.opentelemetry.payload-verification.v1"
```

This capability identifier is used by:
- **Agents**: To indicate they require cryptographic verification
- **Servers**: To detect agents that need signed messages

### 2. Message Types

#### TrustChainResponse

Contains the server's signing certificate chain. Defined in `proto/payload_verification.proto`:

```protobuf
message TrustChainResponse {
  repeated bytes certificate_chain = 1;  // DER-encoded certificates
  string error_message = 2;              // Optional error
}
```

#### DetachedSignature

Contains the cryptographic signature for a `ServerToAgent` message:

```protobuf
message DetachedSignature {
  bytes signature = 1;   // The signature bytes
  string algorithm = 2;  // Signing algorithm (e.g., "SHA256withRSA")
}
```

### 3. Verifier (Client-Side)

Used by agents to verify server messages.

```go
// Create verifier with root CA
verifier, err := payloadverification.NewVerifier("/path/to/root-ca.cert.pem")

// Verify certificate chain from server
err = verifier.VerifyTrustChain(trustChainResponse.CertificateChain)

// Verify signature on each message
err = verifier.VerifySignature(messageBytes, signature)
```

### 4. Signer (Server-Side)

Used by servers to sign messages.

```go
// Create signer with private key and certificate chain
signer, err := payloadverification.NewSigner(
    "/path/to/signing-key.pem",
    "/path/to/signing-chain.cert.pem",
)

// Get certificate chain to send to agents
chain := signer.GetCertificateChain()

// Sign a message
signature, err := signer.Sign(messageBytes)
```

## Message Flow

```
┌─────────────┐                                    ┌─────────────┐
│   Agent     │                                    │   Server    │
│             │                                    │             │
│  Declares   │──── CustomCapabilities ─────────>  │             │
│  Capability │                                    │             │
│             │  <──── TrustChainResponse ────────-│  Sends      │
│  Verifies   │        (CustomMessage)             │  Cert Chain │
│  Cert Chain │                                    │             │
│             │                                    │             │
│             │  <──── ServerToAgent ──────────────│  Attaches   │
│  Verifies   │        + DetachedSignature         │  Signature  │
│  Signature  │        (custom_message field)      │  to Message │
└─────────────┘                                    └─────────────┘
```

## API Reference

### Creating Custom Messages

#### NewTrustChainResponseMessage

Creates a `CustomMessage` containing the certificate chain:

```go
func NewTrustChainResponseMessage(chain []*x509.Certificate) (*protobufs.CustomMessage, error)
```

**Example:**
```go
trustChainMsg, err := payloadverification.NewTrustChainResponseMessage(
    signer.GetCertificateChain(),
)
```

#### NewTrustChainErrorMessage

Creates a `CustomMessage` with an error:

```go
func NewTrustChainErrorMessage(errMsg string) (*protobufs.CustomMessage, error)
```

#### NewDetachedSignatureMessage

Creates a `CustomMessage` containing a signature:

```go
func NewDetachedSignatureMessage(signature []byte) (*protobufs.CustomMessage, error)
```

**Example:**
```go
signature, _ := signer.Sign(messageBytes)
sigMsg, _ := payloadverification.NewDetachedSignatureMessage(signature)
response.CustomMessage = sigMsg
```

### Parsing Custom Messages

#### ParseTrustChainResponse

Extracts and parses a `TrustChainResponse`:

```go
func ParseTrustChainResponse(msg *protobufs.CustomMessage) (*proto.TrustChainResponse, error)
```

#### ParseDetachedSignature

Extracts and parses a `DetachedSignature`:

```go
func ParseDetachedSignature(msg *protobufs.CustomMessage) (*proto.DetachedSignature, error)
```

## Usage Examples

### Agent Implementation

```go
import "github.com/open-telemetry/opamp-go/internal/examples/payloadverification"

// 1. Create verifier
verifier, err := payloadverification.NewVerifier("/path/to/root-ca.cert")
if err != nil {
    log.Fatal(err)
}

// 2. Declare capability when connecting
agent.Start(ctx, types.StartSettings{
    OpAMPServerURL: "wss://server:4320/v1/opamp",
    Callbacks: types.CallbacksStruct{
        GetEffectiveConfig: func(ctx context.Context) (*protobufs.EffectiveConfig, error) {
            return &protobufs.EffectiveConfig{
                ConfigMap: &protobufs.AgentConfigMap{
                    ConfigMap: map[string]*protobufs.AgentConfigFile{},
                },
            }, nil
        },
        OnMessage: func(ctx context.Context, msg *types.MessageData) {
            // Handle trust chain response
            if msg.CustomMessage != nil && 
               msg.CustomMessage.Capability == payloadverification.CapabilityPayloadVerification {
                if msg.CustomMessage.Type == payloadverification.MessageTypeTrustChainResponse {
                    trustChain, err := payloadverification.ParseTrustChainResponse(msg.CustomMessage)
                    if err != nil {
                        log.Fatal(err)
                    }
                    
                    // Verify the certificate chain
                    err = verifier.VerifyTrustChain(trustChain.CertificateChain)
                    if err != nil {
                        log.Fatal(err)
                    }
                    return
                }
            }
            
            // Verify signature on all subsequent messages
            if msg.CustomMessage != nil && 
               msg.CustomMessage.Type == payloadverification.MessageTypeDetachedSignature {
                sig, err := payloadverification.ParseDetachedSignature(msg.CustomMessage)
                if err != nil {
                    log.Fatal(err)
                }
                
                // Verify signature
                err = verifier.VerifySignature(msg.Payload, sig.Signature)
                if err != nil {
                    log.Fatal("signature verification failed")
                }
            }
        },
    },
    Capabilities: protobufs.AgentCapabilities_AgentCapabilities_ReportsEffectiveConfig |
                  protobufs.AgentCapabilities_AgentCapabilities_AcceptsRemoteConfig,
    CustomCapabilities: &protobufs.CustomCapabilities{
        Capabilities: []string{
            payloadverification.CapabilityPayloadVerification,
        },
    },
})
```

### Server Implementation

```go
import "github.com/open-telemetry/opamp-go/internal/examples/payloadverification"

// 1. Create signer
signer, err := payloadverification.NewSigner(
    "/path/to/signing-key.pem",
    "/path/to/signing-chain.cert",
)
if err != nil {
    log.Fatal(err)
}

// 2. Check if agent requires verification
func (s *Server) onAgentConnected(conn types.Connection) {
    if conn.CustomCapabilities() != nil {
        for _, cap := range conn.CustomCapabilities().Capabilities {
            if cap == payloadverification.CapabilityPayloadVerification {
                // Send trust chain
                trustChainMsg, _ := payloadverification.NewTrustChainResponseMessage(
                    signer.GetCertificateChain(),
                )
                
                response := &protobufs.ServerToAgent{
                    InstanceUid:   conn.InstanceUid(),
                    CustomMessage: trustChainMsg,
                }
                
                conn.Send(ctx, response)
                break
            }
        }
    }
}

// 3. Sign all messages
func (s *Server) sendMessage(conn types.Connection, msg *protobufs.ServerToAgent) error {
    // Check if agent requires verification
    requiresVerification := false
    if conn.CustomCapabilities() != nil {
        for _, cap := range conn.CustomCapabilities().Capabilities {
            if cap == payloadverification.CapabilityPayloadVerification {
                requiresVerification = true
                break
            }
        }
    }
    
    if requiresVerification {
        // Create a copy for signing (without custom_message)
        msgCopy := proto.Clone(msg).(*protobufs.ServerToAgent)
        msgCopy.CustomMessage = nil
        
        // Marshal and sign
        msgBytes, _ := proto.Marshal(msgCopy)
        signature, _ := signer.Sign(msgBytes)
        
        // Attach signature
        sigMsg, _ := payloadverification.NewDetachedSignatureMessage(signature)
        msg.CustomMessage = sigMsg
    }
    
    return conn.Send(ctx, msg)
}
```

## Security Considerations

### Separate Trust Root

The signing certificate chain is separate from TLS certificates:
- **TLS**: Protects transport layer
- **Signing**: Protects message content

This defense-in-depth approach ensures that compromising TLS doesn't grant the ability to forge messages.

### Certificate Chain Verification

The verifier performs full X.509 certificate chain verification:
1. Validates certificate signatures
2. Checks certificate validity periods
3. Verifies chain to trusted root CA

### Signature Algorithm

Currently uses RSA-2048 with SHA-256 (PKCS1v15):
- **Signing**: ~1-2ms per message
- **Verification**: ~0.1ms per message
- **Overhead**: ~256 bytes per signature

## Testing

The package includes comprehensive unit tests:

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples/payloadverification
go test -v ./...
```

Tests cover:
- Message creation and parsing
- Certificate chain verification
- Signature creation and verification
- Error handling
- End-to-end signing and verification

## Protocol Buffer Schema

The message definitions are in `proto/payload_verification.proto`. To regenerate Go code:

```bash
cd proto
./generate.sh
```

This uses the same Docker-based protobuf compiler as the main OpAMP project.

## Constants

```go
// Capability identifier
const CapabilityPayloadVerification = "io.opentelemetry.payload-verification.v1"

// Message types
const MessageTypeTrustChainResponse = "trust-chain-response"
const MessageTypeDetachedSignature  = "detached-signature"
```

## Error Handling

All functions return descriptive errors. Common error cases:

- **Certificate errors**: Invalid format, expired, untrusted chain
- **Signature errors**: Invalid signature, wrong payload, trust not established
- **Message errors**: Wrong capability, wrong type, invalid protobuf data

## Performance

Typical performance characteristics:

| Operation | Time | Notes |
|-----------|------|-------|
| Create Verifier | ~1ms | One-time setup |
| Verify Trust Chain | ~5-10ms | One-time per connection |
| Sign Message | ~1-2ms | Per message (server) |
| Verify Signature | ~0.1ms | Per message (agent) |

The overhead is minimal for most use cases. For high-frequency scenarios, consider batching messages.

## Related Documentation

- [Protocol Buffer Schema](proto/README.md)
- [OpAMP Specification](https://github.com/open-telemetry/opamp-spec)

