package opampsrv

import (
	"context"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/oklog/ulid/v2"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"

	"github.com/open-telemetry/opamp-go/internal/examples/certs"
	"github.com/open-telemetry/opamp-go/internal/examples/payloadverification"
	"github.com/open-telemetry/opamp-go/internal/examples/server/data"
	"github.com/open-telemetry/opamp-go/protobufs"
	"github.com/open-telemetry/opamp-go/server"
	"github.com/open-telemetry/opamp-go/server/types"
)

type Server struct {
	opampSrv                  server.OpAMPServer
	agents                    *data.Agents
	logger                    *Logger
	enablePayloadVerification bool
	signer                    *payloadverification.Signer
}

func NewServer(agents *data.Agents, enablePayloadVerification bool) *Server {
	logger := &Logger{
		log.New(
			log.Default().Writer(),
			"[OPAMP] ",
			log.Default().Flags()|log.Lmsgprefix|log.Lmicroseconds,
		),
	}

	srv := &Server{
		agents:                    agents,
		logger:                    logger,
		enablePayloadVerification: enablePayloadVerification,
	}

	// Initialize payload verification signer if enabled
	if enablePayloadVerification {
		curDir, err := os.Getwd()
		if err != nil {
			logger.Errorf(context.Background(), "Cannot get current directory: %v", err)
			return nil
		}

		keyPath := filepath.Join(curDir, "internal", "examples", "payloadverification", "certs-signing", "signing-leaf.key.pem")
		chainPath := filepath.Join(curDir, "internal", "examples", "payloadverification", "certs-signing", "signing-chain.cert.pem")

		signer, err := payloadverification.NewSigner(keyPath, chainPath)
		if err != nil {
			logger.Errorf(context.Background(), "Cannot create payload signer: %v", err)
			return nil
		}
		srv.signer = signer
		logger.Debugf(context.Background(), "Payload verification enabled")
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
	tlsConfig, err := certs.CreateServerTLSConfig(
		certs.CaCert,
		certs.ServerCert,
		certs.ServerKey,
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

func (srv *Server) onDisconnect(conn types.Connection) {
	srv.agents.RemoveConnection(conn)
}

func (srv *Server) onMessage(ctx context.Context, conn types.Connection, msg *protobufs.AgentToServer) *protobufs.ServerToAgent {
	// Start building the response.
	response := &protobufs.ServerToAgent{}

	var instanceId data.InstanceId
	if len(msg.InstanceUid) == 26 {
		// This is an old-style ULID.
		u, err := ulid.Parse(string(msg.InstanceUid))
		if err != nil {
			srv.logger.Errorf(ctx, "Cannot parse ULID %s: %v", string(msg.InstanceUid), err)
			return response
		}
		instanceId = data.InstanceId(u.Bytes())
	} else if len(msg.InstanceUid) == 16 {
		// This is a 16 byte, new style UID.
		instanceId = data.InstanceId(msg.InstanceUid)
	} else {
		srv.logger.Errorf(ctx, "Invalid length of msg.InstanceUid")
		return response
	}

	agent := srv.agents.FindOrCreateAgent(instanceId, conn)

	// Check if the agent declares payload verification capability
	if srv.enablePayloadVerification && msg.CustomCapabilities != nil {
		for _, cap := range msg.CustomCapabilities.Capabilities {
			if cap == payloadverification.CapabilityPayloadVerification {
				// Agent requests payload verification - send trust chain if not yet sent
				if !agent.HasTrustChain() {
					srv.logger.Debugf(ctx, "Agent %x declared payload verification capability, sending trust chain", instanceId)
					trustChainMsg, err := payloadverification.NewTrustChainResponseMessage(srv.signer.GetCertificateChain())
					if err != nil {
						srv.logger.Errorf(ctx, "Failed to create trust chain message: %v", err)
					} else {
						response.CustomMessage = trustChainMsg
						agent.SetTrustChain(true)
						agent.SetSigner(srv.signer)
						// Return early - trust chain is the only message to send
						return response
					}
				} else {
					// Agent already has trust chain, enable signing for this agent
					agent.SetSigner(srv.signer)
				}
				break
			}
		}
	}

	// Process the status report and continue building the response.
	agent.UpdateStatus(msg, response)

	if msg.ConnectionSettingsStatus != nil {
		srv.logger.Debugf(ctx, "Connection settings for instance %x %s (err=%s) hash=%x", instanceId, msg.ConnectionSettingsStatus.Status.String(), msg.ConnectionSettingsStatus.ErrorMessage, msg.ConnectionSettingsStatus.LastConnectionSettingsHash)
	}

	if len(response.InstanceUid) == 0 {
		response.InstanceUid = msg.InstanceUid
	}

	// Sign the message if payload verification is enabled and trust is established
	// Note: Trust chain messages are sent earlier and should not be signed
	if err := agent.SignMessageIfNeeded(response); err != nil {
		srv.logger.Errorf(ctx, "Failed to sign message for agent %x: %v", instanceId, err)
		// Continue anyway - don't break the connection, but log the error
	}

	// Send the response back to the Agent.
	return response
}
