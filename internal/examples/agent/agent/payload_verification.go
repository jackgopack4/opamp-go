package agent

import (
	"context"

	"github.com/open-telemetry/opamp-go/internal/examples/sharedinternal/payloadverification"
	"github.com/open-telemetry/opamp-go/protobufs"
	"google.golang.org/protobuf/proto"
)

// handleTrustChainResponse verifies the certificate chain from the server
func (agent *Agent) handleTrustChainResponse(ctx context.Context, data []byte) {
	agent.logger.Debugf(ctx, "Received TrustChainResponse")

	var response payloadverification.TrustChainResponse
	if err := proto.Unmarshal(data, &response); err != nil {
		agent.logger.Errorf(ctx, "Failed to unmarshal trust chain response: %v", err)
		agent.opampClient.Stop(ctx)
		return
	}

	// Check for error from server
	if response.ErrorMessage != "" {
		agent.logger.Errorf(ctx, "Server error during trust handshake: %s", response.ErrorMessage)
		agent.opampClient.Stop(ctx)
		return
	}

	// Verify the certificate chain
	if err := agent.payloadVerifier.VerifyTrustChain(response.CertificateChain); err != nil {
		agent.logger.Errorf(ctx, "Certificate chain verification failed: %v", err)
		agent.opampClient.Stop(ctx)
		return
	}

	agent.trustEstablished = true
	agent.logger.Debugf(ctx, "✓ Trust chain verified successfully - connection secured")
}

// verifyDetachedSignature verifies the detached signature on a ServerToAgent message
// Returns true if signature is valid or verification is not required, false if invalid
func (agent *Agent) verifyDetachedSignature(ctx context.Context, msg *protobufs.ServerToAgent) bool {
	// If trust is not established yet, don't require signature
	if !agent.trustEstablished {
		return true
	}

	// After trust established, signature is required
	if msg.CustomMessage == nil {
		agent.logger.Errorf(ctx, "✗ Received message without signature after trust established - disconnecting")
		agent.opampClient.Stop(ctx)
		return false
	}

	// Check if it's a detached signature
	if msg.CustomMessage.Type != payloadverification.MessageTypeDetachedSignature {
		agent.logger.Errorf(ctx, "✗ Received message without detached signature after trust established - disconnecting")
		agent.opampClient.Stop(ctx)
		return false
	}

	// Parse the detached signature
	var detachedSig payloadverification.DetachedSignature
	if err := proto.Unmarshal(msg.CustomMessage.Data, &detachedSig); err != nil {
		agent.logger.Errorf(ctx, "Failed to unmarshal detached signature: %v - disconnecting", err)
		agent.opampClient.Stop(ctx)
		return false
	}

	// Create a copy of the message without custom_message for verification
	msgToVerify := proto.Clone(msg).(*protobufs.ServerToAgent)
	msgToVerify.CustomMessage = nil

	// Serialize for verification
	payload, err := proto.Marshal(msgToVerify)
	if err != nil {
		agent.logger.Errorf(ctx, "Failed to marshal message for verification: %v - disconnecting", err)
		agent.opampClient.Stop(ctx)
		return false
	}

	// Verify the signature
	if err := agent.payloadVerifier.VerifySignature(payload, detachedSig.Signature); err != nil {
		agent.logger.Errorf(ctx, "✗ Signature verification failed: %v - disconnecting", err)
		agent.opampClient.Stop(ctx)
		return false
	}

	agent.messageCount++
	agent.logger.Debugf(ctx, "✓ Detached signature verified (message #%d)", agent.messageCount)

	return true
}
