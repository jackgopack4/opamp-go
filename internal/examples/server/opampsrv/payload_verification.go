package opampsrv

import (
	"context"
	"fmt"

	"github.com/open-telemetry/opamp-go/internal/examples/sharedinternal/payloadverification"
	"github.com/open-telemetry/opamp-go/protobufs"
	"google.golang.org/protobuf/proto"
)

// sendTrustChainResponse sends the signing certificate chain to the client
func (srv *Server) sendTrustChainResponse(ctx context.Context, instanceId []byte) *protobufs.ServerToAgent {
	srv.logger.Debugf(ctx, "Sending TrustChainResponse")

	// Create trust chain response with our certificate chain
	trustChainMsg, err := payloadverification.NewTrustChainResponseMessage(srv.signer.GetCertificateChain())
	if err != nil {
		srv.logger.Errorf(ctx, "Failed to create trust chain response: %v", err)

		// Send error response
		errorMsg, _ := payloadverification.NewTrustChainErrorMessage(fmt.Sprintf("Failed to build certificate chain: %v", err))
		return &protobufs.ServerToAgent{
			InstanceUid:   instanceId,
			CustomMessage: errorMsg,
		}
	}

	return &protobufs.ServerToAgent{
		InstanceUid:   instanceId,
		CustomMessage: trustChainMsg,
	}
}

// attachDetachedSignature signs the ServerToAgent message and attaches the signature as a custom_message
func (srv *Server) attachDetachedSignature(ctx context.Context, msg *protobufs.ServerToAgent) *protobufs.ServerToAgent {
	// Create a copy of the message with custom_message cleared for signing
	msgToSign := proto.Clone(msg).(*protobufs.ServerToAgent)
	msgToSign.CustomMessage = nil

	// Serialize the message (without custom_message)
	payload, err := proto.Marshal(msgToSign)
	if err != nil {
		srv.logger.Errorf(ctx, "Failed to marshal message for signing: %v", err)
		return msg
	}

	// Sign it
	signature, err := srv.signer.Sign(payload)
	if err != nil {
		srv.logger.Errorf(ctx, "Failed to sign payload: %v", err)
		return msg
	}

	// Create detached signature custom message
	sigMsg, err := payloadverification.NewDetachedSignatureMessage(signature)
	if err != nil {
		srv.logger.Errorf(ctx, "Failed to create detached signature message: %v", err)
		return msg
	}

	srv.logger.Debugf(ctx, "Message signed with detached signature")

	// Attach the signature to the original message
	msg.CustomMessage = sigMsg
	return msg
}
