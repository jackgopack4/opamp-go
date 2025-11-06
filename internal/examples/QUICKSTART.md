# Quick Start: Running OpAMP Agent and Server with Payload Verification

This guide will help you set up and run the example OpAMP agent and server with payload verification enabled, and observe the message exchange.

## Prerequisites

- Go 1.21 or later
- OpenSSL (for certificate generation)
- Terminal multiplexer (optional but recommended: `tmux` or multiple terminal windows)

## Step-by-Step Setup

### 1. Navigate to Examples Directory

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples
```

### 2. Generate Signing Certificates

First, generate the separate certificate chain used for message signing:

```bash
cd certs-signing
./generate-signing-certs.sh
cd ..
```

**Expected output:**
```
Generating OpAMP Message Signing Certificates
==============================================
...
Certificate generation complete!
```

**Verify certificates were created:**
```bash
ls -lh certs-signing/*.pem
```

You should see:
- `signing-ca.cert.pem` - Root CA (used by agent)
- `signing-ca.key.pem` - Root CA private key (keep secure!)
- `signing-intermediate.cert.pem` - Intermediate CA
- `signing-intermediate.key.pem` - Intermediate CA private key
- `signing-leaf.cert.pem` - Server signing certificate
- `signing-leaf.key.pem` - Server signing private key (used by server)
- `signing-chain.cert.pem` - Full chain (leaf + intermediate)

### 3. Start the OpAMP Server (Terminal 1)

Open a terminal window and run:

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples/server
go run main.go \
  --enable-payload-verification \
  --signing-key=../certs-signing/signing-leaf.key.pem \
  --signing-cert=../certs-signing/signing-chain.cert.pem
```

**Expected output:**
```
[MAIN] OpAMP Server starting...
[SERVER] Payload verification enabled with key: ../certs-signing/signing-leaf.key.pem
[SERVER] OpAMP Server running...
[OPAMP] Listening on ws://127.0.0.1:4320/v1/opamp
```

**Server Flags:**
- `--enable-payload-verification` - Enable cryptographic signing of all messages
- `--signing-key` - Path to signing private key
- `--signing-cert` - Path to signing certificate chain

### 4. Start the OpAMP Agent (Terminal 2)

Open a **second** terminal window and run:

```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples/agent
go run main.go \
  --enable-payload-verification \
  --payload-verification-ca=../certs-signing/signing-ca.cert.pem
```

**Expected output:**
```
[AGENT] Agent starting, id=01JBXYZ123..., type=io.opentelemetry.collector, version=1.0.0
[AGENT] Payload verification enabled with CA: ../certs-signing/signing-ca.cert.pem
[AGENT] Custom capability declared: io.opentelemetry.payload-verification.v1
[AGENT] Connected to the server.
[AGENT] Received TrustChainResponse
[AGENT] ✓ Trust chain verified successfully - connection secured
[AGENT] ✓ Detached signature verified (message #1)
[AGENT] ✓ Detached signature verified (message #2)
...
```

**Agent Flags:**
- `--enable-payload-verification` - Enable signature verification of all messages
- `--payload-verification-ca` - Path to signing root CA certificate
- `-t` (optional) - Agent type (default: `io.opentelemetry.collector`)
- `-v` (optional) - Agent version (default: `1.0.0`)

### 5. Observe the Message Exchange

#### Server Logs (Terminal 1)

Watch for these key messages:

```
[OPAMP] Client connected
[OPAMP] Client declared payload-verification capability
[OPAMP] Sending TrustChainResponse
[OPAMP] Message signed with detached signature
[OPAMP] Message signed with detached signature
...
```

#### Agent Logs (Terminal 2)

Watch for these key messages:

```
[AGENT] Custom capability declared: io.opentelemetry.payload-verification.v1
[AGENT] Connected to the server.
[AGENT] Received TrustChainResponse
[AGENT] ✓ Trust chain verified successfully - connection secured
[AGENT] ✓ Detached signature verified (message #1)
[AGENT] ✓ Detached signature verified (message #2)
```

## What You're Observing

### Message Flow

```
┌─────────────┐                                    ┌─────────────┐
│   Agent     │                                    │   Server    │
└──────┬──────┘                                    └──────┬──────┘
       │                                                  │
       │ 1. Connect + CustomCapabilities                 │
       │  (declares payload-verification capability)     │
       ├─────────────────────────────────────────────────>│
       │                                                  │
       │ 2. TrustChainResponse (CustomMessage)           │
       │  (contains certificate chain)                   │
       │<─────────────────────────────────────────────────┤
       │                                                  │
       │ Agent verifies cert chain                       │
       │ ✓ Trust established                             │
       │                                                  │
       │ 3. ServerToAgent + DetachedSignature            │
       │  (all subsequent messages are signed)           │
       │<─────────────────────────────────────────────────┤
       │                                                  │
       │ Agent verifies signature                         │
       │ ✓ Signature valid                               │
       │                                                  │
       │ 4. AgentToServer (response)                     │
       ├─────────────────────────────────────────────────>│
       │                                                  │
       │ 5. ServerToAgent + DetachedSignature            │
       │<─────────────────────────────────────────────────┤
       │                                                  │
```

### Security Features in Action

1. **Separate Trust Root** - Signing certificates are separate from TLS
2. **Trust Handshake** - Certificate chain verified before processing messages
3. **Detached Signatures** - Every message after trust establishment is signed
4. **Verification** - Agent verifies every signature; disconnects on failure

## Advanced Observation Techniques

### 1. Use tmux for Split Screen

```bash
# Install tmux if needed
brew install tmux  # macOS
# or: apt-get install tmux  # Linux

# Start tmux session
tmux new-session -s opamp

# Split window horizontally
Ctrl-b "

# Split top pane vertically
Ctrl-b %

# Navigate between panes
Ctrl-b <arrow keys>

# In top-left: run server
# In top-right: run agent
# In bottom: observe logs or run commands
```

### 2. Capture Network Traffic

To observe the actual WebSocket frames and protobuf messages:

```bash
# Install Wireshark (GUI) or tshark (CLI)
brew install wireshark  # macOS

# Capture WebSocket traffic on port 4320
tshark -i lo0 -f "tcp port 4320" -Y "websocket" -V

# Or save to file for later analysis
tshark -i lo0 -f "tcp port 4320" -w opamp-traffic.pcapng
```

### 3. Enable Debug Logging

For more verbose output, modify the logger in the code or use:

```bash
# Set environment variable before running
export OPAMP_DEBUG=1
go run main.go --enable-payload-verification ...
```

### 4. Monitor Message Counts

Watch for the message counter in agent logs:

```bash
# In a third terminal
tail -f /tmp/agent.log | grep "Detached signature verified"
```

## Running Without Verification (Compare)

To see the difference, run **without** payload verification:

**Server (Terminal 1):**
```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples/server
go run main.go
# No verification flags
```

**Agent (Terminal 2):**
```bash
cd /Users/john.peterson/otel/opamp-go/internal/examples/agent
go run main.go
# No verification flags
```

**Notice:**
- No trust chain exchange
- No signature verification messages
- Messages are processed immediately without verification

## Testing Scenarios

### Scenario 1: Normal Operation (Both Enabled)

✅ **Expected:** Trust established, all messages signed and verified

```bash
# Terminal 1
cd server && go run main.go --enable-payload-verification \
  --signing-key=../certs-signing/signing-leaf.key.pem \
  --signing-cert=../certs-signing/signing-chain.cert.pem

# Terminal 2
cd agent && go run main.go --enable-payload-verification \
  --payload-verification-ca=../certs-signing/signing-ca.cert.pem
```

### Scenario 2: Agent Requires, Server Doesn't Support

❌ **Expected:** Agent never establishes trust, rejects all messages

```bash
# Terminal 1
cd server && go run main.go
# No --enable-payload-verification

# Terminal 2
cd agent && go run main.go --enable-payload-verification \
  --payload-verification-ca=../certs-signing/signing-ca.cert.pem
```

**Agent logs:**
```
[AGENT] Received message before trust established - disconnecting
```

### Scenario 3: Wrong CA Certificate

❌ **Expected:** Certificate chain verification fails

```bash
# Terminal 1
cd server && go run main.go --enable-payload-verification \
  --signing-key=../certs-signing/signing-leaf.key.pem \
  --signing-cert=../certs-signing/signing-chain.cert.pem

# Terminal 2  
cd agent && go run main.go --enable-payload-verification \
  --payload-verification-ca=../certs/certs/ca.cert.pem  # Wrong CA!
```

**Agent logs:**
```
[AGENT] Certificate chain verification failed: x509: certificate signed by unknown authority
```

## Troubleshooting

### Problem: "Cannot create payload verifier" or "Cannot create payload signer"

**Cause:** Certificate files not found

**Solution:**
```bash
# Regenerate certificates
cd /Users/john.peterson/otel/opamp-go/internal/examples/certs-signing
./generate-signing-certs.sh

# Verify files exist
ls -lh *.pem
```

### Problem: "Certificate chain verification failed"

**Cause:** Mismatched certificates between agent and server

**Solution:**
- Ensure agent's CA matches the one that signed server's certificate chain
- Regenerate all certificates
- Check certificate validity: `openssl x509 -in signing-ca.cert.pem -text -noout`

### Problem: Agent keeps disconnecting

**Cause:** Server not sending trust chain or signatures

**Solution:**
- Ensure server has `--enable-payload-verification` flag
- Check server logs for "Sending TrustChainResponse"
- Verify server capability declaration

### Problem: "Received message before trust established"

**Cause:** Server sent data message before TrustChainResponse

**Solution:**
- This is a server bug - TrustChainResponse must be first
- Check server implementation in `opampsrv/payload_verification.go`

## Next Steps

1. **Modify Remote Config** - Use the Web UI (http://localhost:4321) to push config updates
2. **Monitor Performance** - Observe signing/verification latency in logs
3. **Test Failure Scenarios** - Intentionally break signatures to see disconnection
4. **Add Custom Messages** - Extend the example to send your own signed messages

## Web UI

The server includes a web UI for managing agents:

```
Open browser: http://localhost:4321
```

From the UI you can:
- View connected agents
- Push remote configuration
- Monitor agent status
- See message exchange statistics

All configuration updates will be cryptographically signed when verification is enabled!

## Clean Up

When done testing:

```bash
# Stop agent: Ctrl-C in Terminal 2
# Stop server: Ctrl-C in Terminal 1

# Optional: Remove generated certificates
rm -f certs-signing/*.pem
```

## Summary

You now have a working example of:
- ✅ Cryptographic message signing (server-side)
- ✅ Signature verification (agent-side)  
- ✅ Separate trust root from TLS
- ✅ Trust chain establishment
- ✅ Detached signatures on all messages
- ✅ Security enforcement (disconnect on failure)

For more details, see:
- [PAYLOAD_VERIFICATION.md](PAYLOAD_VERIFICATION.md) - Complete documentation
- [PAYLOAD_VERIFICATION_USAGE.md](PAYLOAD_VERIFICATION_USAGE.md) - Usage guide

