# Using Payload Verification with Example Agent and Server

The payload verification feature has been integrated into the existing `agent` and `server` examples. It is disabled by default and can be enabled with command-line flags.

## Quick Start

### 1. Generate Signing Certificates

First, generate a separate certificate chain for message signing:

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples/certs-signing
./generate-signing-certs.sh
```

This creates:
- `signing-ca.cert.pem` - Root CA (distributed to agents)
- `signing-leaf.key.pem` - Server's signing private key
- `signing-chain.cert.pem` - Certificate chain (leaf + intermediate)

### 2. Start the Server with Payload Verification

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples/server
go run main.go \
  --enable-payload-verification \
  --signing-key=../certs-signing/signing-leaf.key.pem \
  --signing-cert=../certs-signing/signing-chain.cert.pem
```

**Server flags:**
- `--enable-payload-verification` - Enable signing of all messages (default: `false`)
- `--signing-key` - Path to signing private key (default: `../certs-signing/signing-leaf.key.pem`)
- `--signing-cert` - Path to signing certificate chain (default: `../certs-signing/signing-chain.cert.pem`)

### 3. Start the Agent with Payload Verification

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples/agent
go run main.go \
  --enable-payload-verification \
  --payload-verification-ca=../certs-signing/signing-ca.cert.pem
```

**Agent flags:**
- `--enable-payload-verification` - Enable signature verification of all messages (default: `false`)
- `--payload-verification-ca` - Path to signing root CA certificate (default: `../certs-signing/signing-ca.cert.pem`)
- Plus all existing agent flags (`-t`, `-v`, `--initial-insecure-connection`)

## Expected Output

### Server Output (with verification enabled)

```
[MAIN] OpAMP Server starting...
[SERVER] Payload verification enabled with key: ../certs-signing/signing-leaf.key.pem
[SERVER] OpAMP Server running...
[OPAMP] Client connected
[OPAMP] Client declared payload-verification capability
[OPAMP] Sending TrustChainResponse
[OPAMP] Message signed and wrapped
[OPAMP] Message signed and wrapped
...
```

### Agent Output (with verification enabled)

```
[AGENT] Agent starting, id=..., type=io.opentelemetry.collector, version=1.0.0.
[AGENT] Payload verification enabled with CA: ../certs-signing/signing-ca.cert.pem
[AGENT] Custom capability declared: io.opentelemetry.payload-verification.v1
[AGENT] Connected to the server.
[AGENT] Received TrustChainResponse
[AGENT] ✓ Trust chain verified successfully - connection secured
[AGENT] ✓ Signature verified (message #1)
[AGENT] Processing verified server message
[AGENT] ✓ Signature verified (message #2)
...
```

## Running Without Verification (Default)

To run the examples without payload verification (default behavior):

```bash
# Server - no extra flags needed
cd /Users/john.peterson/otel/opamp-go/internal/examples/server
go run main.go

# Agent - no extra flags needed
cd /Users/john.peterson/otel/opamp-go/internal/examples/agent
go run main.go
```

Both will work normally without the verification overhead.

## Mixed Mode

You can run combinations:
- **Server with verification, Agent without**: Server will not sign messages
- **Server without verification, Agent with**: Agent will fail to connect (no trust chain provided)
- **Both enabled**: Full end-to-end verification (recommended for testing)
- **Both disabled**: Normal operation (default)

## Testing Scenarios

### Test 1: Verify Trust Chain

Enable verification on both sides and confirm trust establishment:

```bash
# Terminal 1
cd server && go run main.go --enable-payload-verification

# Terminal 2
cd agent && go run main.go --enable-payload-verification
```

Look for: `✓ Trust chain verified successfully`

### Test 2: Invalid CA Certificate

Try using a different CA certificate on the agent side:

```bash
cd agent && go run main.go \
  --enable-payload-verification \
  --payload-verification-ca=../certs/certs/ca.cert.pem  # Wrong CA!
```

Expected: Certificate chain verification fails, agent disconnects

### Test 3: Server Without Capability

Run agent with verification but server without:

```bash
# Terminal 1
cd server && go run main.go  # No --enable-payload-verification

# Terminal 2
cd agent && go run main.go --enable-payload-verification
```

Expected: Agent receives no TrustChainResponse and stops processing messages

## Implementation Details

### Agent Changes

**Files modified:**
- `agent/main.go` - Added command-line flags
- `agent/agent/agent.go` - Added verification fields, capability declaration
- `agent/agent/payload_verification.go` - New file with verification logic

**Key additions:**
- Declares `io.opentelemetry.payload-verification.v1` custom capability
- Handles `TrustChainResponse` custom message and `DetachedSignature` verification
- Verifies detached signatures before processing messages
- Disconnects on verification failure or missing signature

### Server Changes

**Files modified:**
- `server/main.go` - Added command-line flags  
- `server/opampsrv/opampsrv.go` - Added signing fields, capability handling
- `server/opampsrv/payload_verification.go` - New file with signing logic

**Key additions:**
- Declares `io.opentelemetry.payload-verification.v1` custom capability
- Detects client capability declaration
- Sends trust chain on first message
- Wraps all subsequent messages in signed payloads

## Performance Impact

When enabled:
- **Agent**: ~0.1ms per message (signature verification)
- **Server**: ~1-2ms per message (signature generation)
- **Overhead**: ~2KB per message (signature + metadata)

For high-frequency scenarios, consider implementing message batching or using ECDSA instead of RSA.

## Security Considerations

### Separate Trust Roots

The signing certificates are **separate** from TLS certificates:
- **TLS CA**: Located in `certs/certs/ca.cert.pem` (transport security)
- **Signing CA**: Located in `certs-signing/signing-ca.cert.pem` (message authentication)

This separation ensures that compromising TLS doesn't grant the ability to forge signed messages.

### Root CA Security

In production:
- Keep `signing-ca.key.pem` **offline** and highly secured
- Only the leaf key (`signing-leaf.key.pem`) needs to be accessible to the server
- Rotate leaf certificates regularly
- Use hardware security modules (HSM) for key storage

## Troubleshooting

### "Cannot create payload verifier" or "Cannot create payload signer"

- Check that certificate files exist at the specified paths
- Verify certificates are in PEM format
- Ensure you ran `generate-signing-certs.sh`

### "Certificate chain verification failed"

- Agent and server must use matching certificate chains
- Agent's root CA must be the same one that signed the server's certificates
- Check certificate validity periods

### "Received signed payload before trust established"

- Agent received a signed message before TrustChainResponse
- Server logic error or network issue
- Should not happen in normal operation

## Custom Capability

Both agent and server now support:
```
io.opentelemetry.payload-verification.v1
```

This capability indicates that the agent requires (and server supports) cryptographic verification of all OpAMP messages.

## Further Reading

- [Full API Documentation](sharedinternal/payloadverification/README.md)
- [Integration Examples](sharedinternal/payloadverification/EXAMPLE.md)
- [Payload Verification Overview](PAYLOAD_VERIFICATION.md)

