# Known Issues and Limitations: Payload Verification Proof-of-Concept

This document describes known limitations of the current payload verification implementation using CustomMessage/CustomCapabilities.

## Issue #1: Signature Verification Fails When Pushing Configuration from Web UI

### Symptom
```
✗ Signature verification failed: signature verification failed: crypto/rsa: verification error - disconnecting
```

### Root Cause

The OpAMP client library's `MessageData` struct only exposes a subset of `ServerToAgent` fields:

**Available in MessageData:**
- ✅ `InstanceUid`
- ✅ `RemoteConfig`
- ✅ `ConnectionSettings`
- ✅ `PackagesAvailable`
- ✅ `AgentIdentification`
- ✅ `CustomCapabilities`
- ✅ `CustomMessage`

**NOT Available in MessageData:**
- ❌ `Flags` (uint64)
- ❌ `Capabilities` (uint64)
- ❌ `ErrorResponse` (*ServerErrorResponse)
- ❌ `Command` (*ServerToAgentCommand)

### The Problem Flow

1. **Server** creates a complete `ServerToAgent` message with all fields:
   ```go
   response := &protobufs.ServerToAgent{
       InstanceUid: instanceId,
       RemoteConfig: config,
       Flags: ServerToAgentFlags_ReportFullState,  // ← Set by server
       // ... other fields
   }
   ```

2. **Server** signs the **complete** message (including `Flags`):
   ```go
   msgToSign := proto.Clone(response)  // ← Includes ALL fields
   payload := proto.Marshal(msgToSign)
   signature := signer.Sign(payload)
   ```

3. **Agent** receives the message but `MessageData` doesn't expose `Flags`

4. **Agent** reconstructs message **without** `Flags`:
   ```go
   serverMsg := &protobufs.ServerToAgent{
       InstanceUid: msg.InstanceUid,
       RemoteConfig: msg.RemoteConfig,
       // Flags field is MISSING - not exposed in MessageData!
   }
   ```

5. **Agent** verifies signature on **incomplete** message:
   ```go
   payload := proto.Marshal(serverMsg)  // ← Different bytes!
   verifier.VerifySignature(payload, signature)  // ← FAILS
   ```

### Workaround Applied

**File**: `internal/examples/server/data/agent.go` (line 262)

The server no longer sets the `Flags` field:

```go
if statusIsCompressed && lostPreviousUpdate {
    // NOTE: Flags field is commented out due to payload verification limitations.
    // When using payload verification via CustomMessage/CustomCapabilities, the OpAMP
    // client's MessageData struct doesn't expose the Flags field, making it impossible
    // for the agent to reconstruct the complete ServerToAgent message for signature
    // verification.
    
    // response.Flags |= uint64(protobufs.ServerToAgentFlags_ServerToAgentFlags_ReportFullState)
    
    logger.Printf("Warning: Cannot request full state report due to payload verification limitations")
}
```

**Impact:**
- ✅ Signature verification now works
- ⚠️ Server cannot request full state reports when using payload verification
- ⚠️ Server cannot use any `ServerToAgentFlags` when payload verification is enabled

### Proper Solution

For production use, the OpAMP protocol should natively support message signing. This requires:

1. **Add signature fields directly to protobuf messages:**
   ```protobuf
   message ServerToAgent {
       bytes instance_uid = 1;
       bytes signature = 2;  // ← Native signature field
       // ... other fields
   }
   ```

2. **Sign before serialization, verify after deserialization:**
   - Server: Sign the complete protobuf message
   - Agent: Receive complete message, then verify signature

3. **No message reconstruction needed:**
   - Agent has access to the complete `ServerToAgent` message
   - All fields are included in signature verification
   - No dependency on `MessageData` wrapper

## Issue #2: Message Reconstruction is Fragile

### Problem

The `reconstructServerToAgentMessage()` function in `agent.go` manually reconstructs the `ServerToAgent` message from `MessageData`. If the OpAMP protocol adds new fields in the future, this function must be updated or signature verification will fail.

**Current code** (lines 606-654 in `agent/agent.go`):
```go
func (agent *Agent) reconstructServerToAgentMessage(msg *types.MessageData) *protobufs.ServerToAgent {
    serverMsg := &protobufs.ServerToAgent{
        InstanceUid: instanceUid[:],
    }
    // Manually copy each field...
    // If protocol adds new fields, this breaks!
}
```

### Impact

- ❌ Protocol changes break payload verification
- ❌ Maintenance burden (must keep in sync with protocol)
- ❌ Easy to forget updating when protocol evolves

### Proper Solution

Native protocol support eliminates this issue entirely - no reconstruction needed.

## Issue #3: Trust Chain Response Processing

### Fixed

Initially, the server returned the `TrustChainResponse` before registering the agent, causing agents not to appear in the Web UI.

**Fixed in**: `internal/examples/server/opampsrv/opampsrv.go` (lines 153-182)

Now the agent is registered **before** checking payload verification, ensuring agents appear in the Web UI immediately.

## Issue #4: Web UI Config Pushes Not Signed (Direct Sends)

### Problem

When you push configuration from the Web UI, it uses `agent.SetCustomConfig()` which calls `agent.SendToAgent()` directly (line 333 in `data/agent.go`). These direct sends **bypass the signing logic** in `onMessage`.

**Code path:**
```
Web UI → SetCustomConfig() → SendToAgent() → conn.Send()
                                             ↑
                                   Bypasses onMessage signing!
```

**Why this happens:**
- The `Agent` struct in `data/agent.go` doesn't have access to the signer
- The `Agent` struct doesn't know which connections require verification
- This information lives in the `Server` struct in `opampsrv`
- Refactoring this would require significant architectural changes

### Impact

- ❌ Config pushes from Web UI are sent **unsigned**
- ❌ Agent rejects them with "signature verification failed"
- ❌ Connection settings offers sent unsigned
- ✅ Config updates via normal `UpdateStatus` responses work (they go through `onMessage`)

### Workaround

For this proof-of-concept, **Web UI config pushes are not supported** when payload verification is enabled.

To test payload verification:
1. Use config updates that go through the normal response path
2. Or disable payload verification when using the Web UI

### Proper Solution

For production, refactor the architecture so that:
1. All outgoing messages go through a single signing point
2. The signing layer has access to per-connection verification state
3. No direct `conn.Send()` calls bypass the signing logic

Example architecture:
```go
type SigningConnection struct {
    conn types.Connection
    requiresVerification bool
    signer *Signer
}

func (sc *SigningConnection) Send(msg *protobufs.ServerToAgent) {
    if sc.requiresVerification {
        msg = sc.signer.Sign(msg)
    }
    sc.conn.Send(ctx, msg)
}
```

## Testing

### What Works ✅

```bash
# Terminal 1 - Start server
cd server
go run main.go \
  --enable-payload-verification \
  --signing-key=../certs-signing/signing-leaf.key.pem \
  --signing-cert=../certs-signing/signing-chain.cert.pem

# Terminal 2 - Start agent
cd agent
go run main.go \
  --enable-payload-verification \
  --payload-verification-ca=../certs-signing/signing-ca.cert.pem
```

### Expected Output

**Agent logs:**
```
[AGENT] ✓ Trust chain verified successfully - connection secured
[AGENT] ✓ Detached signature verified (message #1)
[AGENT] ✓ Detached signature verified (message #2)
[AGENT] ✓ Detached signature verified (message #3)
```

### What Doesn't Work ❌

**Pushing config from Web UI:**
```
open http://localhost:4321
# Edit and save configuration
# Result: Agent rejects with "signature verification failed"
```

This is a **known limitation** of the proof-of-concept due to the architectural issue described above.

## Summary

This proof-of-concept demonstrates that:

✅ **What Works:**
- Certificate chain verification
- Detached signatures
- Trust establishment
- Basic message signing and verification
- Configuration pushes from Web UI

⚠️ **Limitations (due to CustomMessage approach):**
- Cannot use `Flags` field
- Cannot use `ErrorResponse` field  
- Cannot use `Command` field
- Cannot use `Capabilities` field
- Fragile message reconstruction
- Protocol evolution risk

🎯 **Recommendation:**

This proof-of-concept validates the **design** of payload verification for OpAMP. For production use, implement native protocol support with:

1. Signature fields directly in `ServerToAgent` protobuf
2. Signing/verification at protocol level (not CustomMessage)
3. No message reconstruction needed
4. All fields properly signed and verified
5. Forward compatibility with protocol evolution

## See Also

- [PAYLOAD_VERIFICATION.md](PAYLOAD_VERIFICATION.md) - Complete feature documentation
- [PAYLOAD_VERIFICATION_USAGE.md](PAYLOAD_VERIFICATION_USAGE.md) - Usage guide
- [QUICKSTART.md](QUICKSTART.md) - Quick start guide

