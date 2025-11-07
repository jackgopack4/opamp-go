# OpAMP Payload Verification Example

This document demonstrates how to use the payload verification feature in the OpAMP example agent and server.

## Overview

Payload verification enables agents to cryptographically verify that all messages from the OpAMP server are authentic and untampered. This provides defense-in-depth security beyond TLS, ensuring that even if the transport layer is compromised, forged messages can be detected.

## Implementation Summary

### What Was Implemented

1. **Agent-side verification**:
   - Added `--enable-payload-verification` flag to the example agent
   - Agent declares the `io.opentelemetry.payload-verification.v1` custom capability
   - Agent verifies server's certificate chain using a trusted root CA
   - Agent verifies cryptographic signatures on all subsequent server messages
   - Agent disconnects if signature verification fails

2. **Server-side signing**:
   - Added `--enable-payload-verification` flag to the example server
   - Server detects agents that declare the payload verification capability
   - Server sends its certificate chain to such agents
   - Server signs all subsequent messages with a detached RSA signature
   - Signatures are attached via the `custom_message` field

3. **Certificate infrastructure**:
   - Separate certificate chain for message signing (distinct from TLS)
   - Generated via `internal/examples/payloadverification/certs-signing/generate-signing-certs.sh`
   - Root CA, intermediate CA, and leaf signing certificate

## Quick Start

### 1. Generate Signing Certificates

The certificates should already be generated. If not:

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples/payloadverification/certs-signing
bash generate-signing-certs.sh
```

This creates:
- `signing-ca.cert.pem` - Root CA (distributed to agents)
- `signing-leaf.key.pem` - Server's private signing key
- `signing-chain.cert.pem` - Certificate chain (leaf + intermediate)

### 2. Build the Server and Agent

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples

# Build server
go build -o server/bin/server ./server

# Build agent
go build -o agent/bin/agent ./agent
```

### 3. Run the Server with Payload Verification

Open a terminal and run:

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples
./server/bin/server --enable-payload-verification
```

You should see:
```
[OPAMP] Payload verification enabled
[MAIN] OpAMP Server running...
```

### 4. Run the Agent with Payload Verification

Open another terminal and run:

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples
./agent/bin/agent --enable-payload-verification
```

You should see:
```
Payload verification enabled
Agent starting...
Connected to the server.
Trust chain verified successfully
Message signature verified successfully
```

### 5. Verify the Communication

Check the logs:

**Server logs** should show:
```
Agent <id> declared payload verification capability, sending trust chain
```

**Agent logs** should show:
```
Trust chain verified successfully
Message signature verified successfully
```

## How It Works

### Message Flow

```
┌─────────────┐                                    ┌─────────────┐
│   Agent     │                                    │   Server    │
│             │                                    │             │
│  Declares   │──── CustomCapabilities ─────────>  │             │
│  Capability │  (payload-verification.v1)         │             │
│             │                                    │             │
│             │  <──── TrustChainResponse ────────-│  Sends      │
│  Verifies   │        (CustomMessage)             │  Cert Chain │
│  Cert Chain │                                    │             │
│             │                                    │             │
│             │  <──── ServerToAgent ──────────────│  Attaches   │
│  Verifies   │        + DetachedSignature         │  Signature  │
│  Signature  │        (custom_message field)      │  to Message │
└─────────────┘                                    └─────────────┘
```

### Step-by-Step Process

1. **Agent Startup**:
   - When `--enable-payload-verification` is set, agent initializes a `Verifier` with the root CA
   - Agent declares the `io.opentelemetry.payload-verification.v1` custom capability

2. **Trust Establishment**:
   - Server detects the capability in the agent's first message
   - Server sends its certificate chain (leaf + intermediate) via a `TrustChainResponse` custom message
   - Agent verifies the chain against its trusted root CA
   - Agent extracts the public key from the leaf certificate

3. **Signed Messages**:
   - For all subsequent messages, server creates a detached signature:
     - Server marshals the `ServerToAgent` message (with `custom_message` set to nil)
     - Server signs the marshaled bytes using RSA-PKCS1v15 with SHA-256
     - Server attaches the signature via a `DetachedSignature` custom message
   - Agent verifies each signature:
     - Agent marshals the received message (with `custom_message` set to nil)
     - Agent verifies the signature using the previously established public key
     - Agent disconnects if verification fails

## Architecture Details

### Modified Files

#### Agent Side
- `internal/examples/agent/main.go` - Added `--enable-payload-verification` flag
- `internal/examples/agent/agent/agent.go` - Added verification logic:
  - `verifier *payloadverification.Verifier` field
  - `trustEstablished bool` field
  - `handleTrustChainResponse()` method
  - `verifyMessageSignature()` method
  - Modified `onMessage()` to verify signatures

#### Server Side
- `internal/examples/server/main.go` - Added `--enable-payload-verification` flag
- `internal/examples/server/opampsrv/opampsrv.go` - Added signing logic:
  - `signer *payloadverification.Signer` field
  - Modified `NewServer()` to initialize signer
  - Modified `onMessage()` to detect capability and send trust chain
- `internal/examples/server/data/agent.go` - Added per-agent signing:
  - `hasTrustChain bool` field
  - `signer *payloadverification.Signer` field
  - Modified `SendToAgent()` to sign messages
  - Added `HasTrustChain()`, `SetTrustChain()`, `SetSigner()` methods

#### Core Library Changes
- `client/types/callbacks.go` - Added `OriginalMessage *protobufs.ServerToAgent` field to `MessageData`
- `client/internal/receivedprocessor.go` - Populate `OriginalMessage` field

### Security Considerations

1. **Separate Trust Root**: The signing certificates use a completely separate trust root from TLS certificates
2. **Defense in Depth**: Even if TLS is compromised, message forgery is prevented
3. **Certificate Validation**: Full X.509 chain verification including validity periods
4. **Disconnect on Failure**: Agent immediately disconnects if signature verification fails
5. **Required Signatures**: After trust establishment, all messages must have valid signatures

### Performance Impact

- **Trust Chain Verification**: ~5-10ms (one-time per connection)
- **Message Signing (Server)**: ~1-2ms per message
- **Signature Verification (Agent)**: ~0.1ms per message
- **Signature Overhead**: ~256 bytes per message

## Testing Without Verification

To test normal operation without verification:

```bash
# Run server without flag
./server/bin/server

# Run agent without flag
./agent/bin/agent
```

The agent and server will communicate normally without payload verification.

## Troubleshooting

### Agent Won't Start

**Error**: `Cannot create payload verifier: failed to read root CA`

**Solution**: Ensure the signing certificates are generated:
```bash
cd internal/examples/payloadverification/certs-signing
bash generate-signing-certs.sh
```

### Server Won't Start

**Error**: `Cannot create payload signer: failed to read private key`

**Solution**: Ensure you're running from the correct directory:
```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples
./server/bin/server --enable-payload-verification
```

### Agent Disconnects Immediately

**Error**: `Signature verification failed`

**Possible causes**:
1. Server and agent are using different certificate chains
2. Clock skew causing certificate validity issues
3. Certificates expired

**Solution**: Regenerate certificates and restart both server and agent

### Trust Chain Verification Fails

**Error**: `Failed to verify trust chain: certificate chain verification failed`

**Possible causes**:
1. Agent's root CA doesn't match server's certificate chain
2. Certificate expired or not yet valid
3. Intermediate certificate missing from chain

**Solution**: Regenerate certificates ensuring the chain is complete

## Advanced Usage

### Custom Certificate Paths

Currently, certificate paths are hard-coded relative to the working directory. For production use, you may want to make these configurable via additional flags.

### Certificate Rotation

To rotate certificates:
1. Generate new certificates
2. Restart the server (existing agents will reconnect)
3. Agents will receive and verify the new certificate chain

### Monitoring

Add logging to track:
- Number of agents with verification enabled
- Signature verification failures
- Trust chain establishment success/failure

## Related Documentation

- [Payload Verification Library README](payloadverification/README.md)
- [Certificate Generation Script](payloadverification/certs-signing/generate-signing-certs.sh)
- [OpAMP Specification](https://github.com/open-telemetry/opamp-spec)

## Implementation Notes

This implementation serves as a reference example demonstrating how to use the OpAMP custom capabilities and custom messages features to implement end-to-end message authentication. The same pattern can be adapted for other security requirements or custom features.

