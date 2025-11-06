package opampsrv

import (
	"context"
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/oklog/ulid/v2"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/open-telemetry/opamp-go/internal"
	"github.com/open-telemetry/opamp-go/internal/examples/server/data"
	"github.com/open-telemetry/opamp-go/internal/examples/sharedinternal/payloadverification"
	"github.com/open-telemetry/opamp-go/protobufs"
	"github.com/open-telemetry/opamp-go/server"
	"github.com/open-telemetry/opamp-go/server/types"
)

type connectionState struct {
	requiresVerification bool
	trustChainSent       bool
}

type Server struct {
	opampSrv server.OpAMPServer
	agents   *data.Agents
	logger   *Logger

	// Payload verification fields
	signer              *payloadverification.Signer
	verificationEnabled bool
	mu                  sync.RWMutex
	connections         map[types.Connection]*connectionState
}

func NewServer(agents *data.Agents, enableVerification bool, signingKey, signingCert string) *Server {
	logger := &Logger{
		log.New(
			log.Default().Writer(),
			"[OPAMP] ",
			log.Default().Flags()|log.Lmsgprefix|log.Lmicroseconds,
		),
	}

	srv := &Server{
		agents:              agents,
		logger:              logger,
		verificationEnabled: enableVerification,
		connections:         make(map[types.Connection]*connectionState),
	}

	// Initialize payload verification if enabled
	if enableVerification {
		signer, err := payloadverification.NewSigner(signingKey, signingCert)
		if err != nil {
			logger.Errorf(context.Background(), "Cannot create payload signer: %v", err)
			return nil
		}
		srv.signer = signer
		logger.Debugf(context.Background(), "Payload verification enabled with key: %s", signingKey)
	}

	srv.opampSrv = server.New(logger)

	return srv
}

func (srv *Server) Start() {
	settings := server.StartSettings{
		Settings: server.Settings{
			Callbacks: types.Callbacks{
				OnConnecting: func(request *http.Request) types.ConnectionResponse {
					return types.ConnectionResponse{
						Accept: true,
						ConnectionCallbacks: types.ConnectionCallbacks{
							OnConnected:       srv.onConnected,
							OnMessage:         srv.onMessage,
							OnConnectionClose: srv.onDisconnect,
						},
					}
				},
			},
		},
		ListenEndpoint: "127.0.0.1:4320",
		HTTPMiddleware: otelhttp.NewMiddleware("/v1/opamp"),
	}

	// Declare custom capability if payload verification is enabled
	if srv.verificationEnabled {
		settings.Settings.CustomCapabilities = []string{payloadverification.CapabilityPayloadVerification}
	}
	tlsConfig, err := internal.CreateServerTLSConfig(
		"../../certs/certs/ca.cert.pem",
		"../../certs/server_certs/server.cert.pem",
		"../../certs/server_certs/server.key.pem",
	)
	if err != nil {
		srv.logger.Debugf(context.Background(), "Could not load TLS config, working without TLS: %v", err.Error())
	}
	settings.TLSConfig = tlsConfig

	if err := srv.opampSrv.Start(settings); err != nil {
		srv.logger.Errorf(context.Background(), "OpAMP server start fail: %v", err.Error())
		os.Exit(1)
	}
}

func (srv *Server) Stop() {
	srv.opampSrv.Stop(context.Background())
}

func (srv *Server) onConnected(ctx context.Context, conn types.Connection) {
	srv.mu.Lock()
	srv.connections[conn] = &connectionState{}
	srv.mu.Unlock()
	srv.logger.Debugf(ctx, "Client connected")
}

func (srv *Server) onDisconnect(conn types.Connection) {
	srv.agents.RemoveConnection(conn)

	// Cleanup verification state
	if srv.verificationEnabled {
		srv.mu.Lock()
		delete(srv.connections, conn)
		srv.mu.Unlock()
	}
}

func (srv *Server) onMessage(ctx context.Context, conn types.Connection, msg *protobufs.AgentToServer) *protobufs.ServerToAgent {
	// Helper function to return response (signed if verification enabled)
	returnResponse := func(resp *protobufs.ServerToAgent) *protobufs.ServerToAgent {
		if !srv.verificationEnabled {
			return resp
		}

		srv.mu.RLock()
		state := srv.connections[conn]
		srv.mu.RUnlock()

		// If verification is enabled and trust has been established, sign the message
		if state != nil && state.requiresVerification && state.trustChainSent {
			return srv.attachDetachedSignature(ctx, resp)
		}

		// If verification is enabled but trust not yet established, this should only
		// happen for error cases (parsing errors, etc.) - agent will reject these anyway
		return resp
	}

	// Start building the response.
	response := &protobufs.ServerToAgent{}

	var instanceId data.InstanceId
	if len(msg.InstanceUid) == 26 {
		// This is an old-style ULID.
		u, err := ulid.Parse(string(msg.InstanceUid))
		if err != nil {
			srv.logger.Errorf(ctx, "Cannot parse ULID %s: %v", string(msg.InstanceUid), err)
			return returnResponse(response) // Ensure response is signed if needed
		}
		instanceId = data.InstanceId(u.Bytes())
	} else if len(msg.InstanceUid) == 16 {
		// This is a 16 byte, new style UID.
		instanceId = data.InstanceId(msg.InstanceUid)
	} else {
		srv.logger.Errorf(ctx, "Invalid length of msg.InstanceUid")
		return returnResponse(response) // Ensure response is signed if needed
	}

	// Register agent BEFORE checking payload verification
	// This ensures agent shows up in Web UI even during trust handshake
	agent := srv.agents.FindOrCreateAgent(instanceId, conn)

	// Process the status report to update agent state
	agent.UpdateStatus(msg, response)

	// Check if client declared payload verification capability
	if srv.verificationEnabled {
		srv.mu.Lock()
		state := srv.connections[conn]

		if msg.CustomCapabilities != nil {
			for _, cap := range msg.CustomCapabilities.Capabilities {
				if cap == payloadverification.CapabilityPayloadVerification {
					srv.logger.Debugf(ctx, "Client declared payload-verification capability")
					state.requiresVerification = true

					// Send trust chain response on first message (unsigned - before trust)
					if !state.trustChainSent {
						state.trustChainSent = true
						srv.mu.Unlock()
						return srv.sendTrustChainResponse(ctx, msg.InstanceUid)
					}
					break
				}
			}
		}
		srv.mu.Unlock()
	}

	if msg.ConnectionSettingsStatus != nil {
		srv.logger.Debugf(ctx, "Connection settings for instance %x %s (err=%s) hash=%x", instanceId, msg.ConnectionSettingsStatus.Status.String(), msg.ConnectionSettingsStatus.ErrorMessage, msg.ConnectionSettingsStatus.LastConnectionSettingsHash)
	}

	// Return response (signed if verification is enabled and trust established)
	finalResponse := returnResponse(response)

	// Debug logging
	if srv.verificationEnabled {
		srv.mu.RLock()
		state := srv.connections[conn]
		srv.mu.RUnlock()
		if state != nil {
			srv.logger.Debugf(ctx, "Returning response: requiresVerification=%v, trustChainSent=%v, hasCustomMessage=%v",
				state.requiresVerification, state.trustChainSent, finalResponse.CustomMessage != nil)
		}
	}

	return finalResponse
}
