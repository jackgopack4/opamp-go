package payloadverification

// Custom capability for payload verification
// Using OpenTelemetry namespace as this is an OTel project
const (
	// CapabilityPayloadVerification indicates the agent requires cryptographic
	// verification of all server messages. When declared by the agent, the server
	// MUST respond with a TrustChainResponse and sign all subsequent messages.
	CapabilityPayloadVerification = "io.opentelemetry.payload-verification.v1"
)
