# Payload Verification Protocol Buffers

This directory contains the Protocol Buffer definitions for OpAMP payload verification custom messages.

## Schema Definition

The `payload_verification.proto` file defines two message types used in the verification protocol:

### TrustChainResponse

Sent by the server to provide its signing certificate chain to the agent.

```protobuf
message TrustChainResponse {
  // Certificate chain in DER format (leaf to intermediate, excluding root).
  // The agent must already possess and trust the root certificate.
  // The first certificate in the chain is the leaf certificate used for signing.
  repeated bytes certificate_chain = 1;

  // Optional error message if server cannot provide chain.
  string error_message = 2;
}
```

**Fields:**
- `certificate_chain`: Array of DER-encoded X.509 certificates, ordered from leaf to intermediate (root CA is excluded)
- `error_message`: Optional error description if the server cannot provide a valid chain

### DetachedSignature

Provides a detached cryptographic signature for ServerToAgent messages after trust establishment.

```protobuf
message DetachedSignature {
  // Detached signature of the ServerToAgent message (excluding custom_message field).
  bytes signature = 1;

  // Signature algorithm used (e.g., "SHA256withRSA", "SHA256withECDSA").
  string algorithm = 2;
}
```

**Fields:**
- `signature`: Detached RSA signature calculated on the complete `ServerToAgent` message with the `custom_message` field cleared
- `algorithm`: Signature algorithm identifier (currently only "SHA256withRSA" is supported)

**How it works:**
1. Server creates the complete `ServerToAgent` message
2. Server creates a copy with `custom_message = nil` for signing
3. Server serializes the copy and calculates the signature
4. Server creates a `DetachedSignature` message containing the signature
5. Server attaches the `DetachedSignature` to the original message via the `custom_message` field
6. Agent receives the message, extracts the signature from `custom_message`
7. Agent creates a copy with `custom_message = nil` for verification
8. Agent verifies the signature against the copy

## Generating Go Code

To regenerate the Go code from the proto definition:

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples/sharedinternal/payloadverification/proto
./generate.sh
```

This uses the same Docker-based protobuf compiler as the main OpAMP project to ensure consistency.

## Wire Format

These messages are embedded in OpAMP `CustomMessage` with:

**For TrustChainResponse:**
```
CustomMessage {
  Capability: "io.opentelemetry.payload-verification.v1"
  Type: "trust-chain-response"
  Data: <marshaled TrustChainResponse>
}
```

**For DetachedSignature:**
```
ServerToAgent {
  instance_uid: <agent instance id>
  remote_config: <config data>
  // ... other fields ...
  custom_message: CustomMessage {
    Capability: "io.opentelemetry.payload-verification.v1"
    Type: "detached-signature"
    Data: <marshaled DetachedSignature>
  }
}
```
