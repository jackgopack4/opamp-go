package main

import (
	"flag"
	"log"
	"os"
	"os/signal"

	"github.com/open-telemetry/opamp-go/internal/examples/server/data"
	"github.com/open-telemetry/opamp-go/internal/examples/server/opampsrv"
	"github.com/open-telemetry/opamp-go/internal/examples/server/uisrv"
)

var logger = log.New(log.Default().Writer(), "[MAIN] ", log.Default().Flags()|log.Lmsgprefix|log.Lmicroseconds)

func main() {
	var enablePayloadVerification bool
	flag.BoolVar(&enablePayloadVerification, "enable-payload-verification", false, "Enable cryptographic payload verification using custom capability")

	var signingKey string
	flag.StringVar(&signingKey, "signing-key", "../certs-signing/signing-leaf.key.pem", "Path to signing private key for payload verification")

	var signingCert string
	flag.StringVar(&signingCert, "signing-cert", "../certs-signing/signing-chain.cert.pem", "Path to signing certificate chain for payload verification")

	flag.Parse()

	curDir, err := os.Getwd()
	if err != nil {
		panic(err)
	}

	logger.Println("OpAMP Server starting...")

	uisrv.Start(curDir)
	opampSrv := opampsrv.NewServer(&data.AllAgents, enablePayloadVerification, signingKey, signingCert)
	if opampSrv == nil {
		log.Fatal("Failed to create server")
	}
	opampSrv.Start()

	logger.Println("OpAMP Server running...")

	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	<-interrupt

	logger.Println("OpAMP Server shutting down...")
	uisrv.Shutdown()
	opampSrv.Stop()
}
