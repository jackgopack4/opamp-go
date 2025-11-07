package main

import (
	"flag"
	"log"
	"os"
	"os/signal"

	"github.com/open-telemetry/opamp-go/internal/examples/agent/agent"
)

func main() {
	var agentType string
	flag.StringVar(&agentType, "t", "io.opentelemetry.collector", "Agent Type String")

	var agentVersion string
	flag.StringVar(&agentVersion, "v", "1.0.0", "Agent Version String")

	var initialInsecureConnection bool
	flag.BoolVar(&initialInsecureConnection, "initial-insecure-connection", false, "Set SkipInsecureVerify for the initial connection to the OpAMP server.")

	var enablePayloadVerification bool
	flag.BoolVar(&enablePayloadVerification, "enable-payload-verification", false, "Enable cryptographic payload verification for all server messages")

	flag.Parse()

	agent := agent.NewAgent(&agent.Logger{log.Default()}, agentType, agentVersion, initialInsecureConnection, enablePayloadVerification)

	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	<-interrupt
	agent.Shutdown()
}
