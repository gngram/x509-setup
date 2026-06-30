package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"time"

	"certificate_provisioning/pkg/ca"
	"certificate_provisioning/pkg/server"
)

func main() {
	credsDir := flag.String("creds-dir", "./credentials", "Directory to store CA private key and certificate")
	bundleDir := flag.String("bundle-dir", "./bundle", "Directory to publish the trust bundle (CA certificate)")
	mtlsPort := flag.Int("mtls-port", 8443, "Port for mTLS client certificate provisioning")
	guiPort := flag.Int("gui-port", 8080, "Port for the HTTP operator GUI dashboard")
	caName := flag.String("ca-name", "TrustFlow Provisioning Root CA", "Common Name for the CA certificate")
	noPIN := flag.Bool("nopin", false, "Disable PIN verification requirement")
	useTPM := flag.Bool("usetpm", false, "Use TPM device for protecting CA private key")
	tpmSim := flag.Bool("tpmsim", false, "Force Software TPM Simulator fallback for testing")
	flag.Parse()

	// Ensure directories exist or attempt to create them (requires permissions)
	if err := os.MkdirAll(*credsDir, 0700); err != nil {
		log.Fatalf("Fatal: failed to access/create credentials directory: %v. Please run as root if directory requires root permissions.", err)
	}
	if err := os.MkdirAll(*bundleDir, 0755); err != nil {
		log.Fatalf("Fatal: failed to access/create bundle output directory: %v", err)
	}

	fmt.Println("==================================================")
	fmt.Println("       TRUSTFLOW SECURE PROVISIONING SERVER       ")
	fmt.Println("==================================================")

	// 1. Initialize CA
	caManager := ca.NewManager(*credsDir, *bundleDir)
	caManager.SetTPMConfig(*useTPM, *tpmSim)
	if err := caManager.LoadOrInitializeCA(*caName); err != nil {
		log.Fatalf("Fatal: failed to load or initialize CA: %v", err)
	}

	// 2. Start provisioning server
	mtlsAddr := fmt.Sprintf(":%d", *mtlsPort)
	guiAddr := fmt.Sprintf(":%d", *guiPort)
	srv := server.NewServer(caManager, mtlsAddr, guiAddr, *bundleDir, *noPIN)

	// Open browser automatically in a separate goroutine
	go func() {
		// Wait a brief moment for the HTTP server to bind
		time.Sleep(500 * time.Millisecond)
		url := fmt.Sprintf("http://localhost:%d", *guiPort)
		fmt.Printf("Operator Dashboard is available at: %s\n", url)
		openBrowser(url)
	}()

	// Start server (blocks)
	if err := srv.Start(); err != nil {
		log.Fatalf("Fatal: server stopped with error: %v", err)
	}
}

// openBrowser opens the default web browser to the given URL depending on the OS
func openBrowser(url string) {
	var err error
	switch runtime.GOOS {
	case "linux":
		err = exec.Command("xdg-open", url).Start()
	case "windows":
		err = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		err = exec.Command("open", url).Start()
	default:
		err = fmt.Errorf("unsupported platform")
	}
	if err != nil {
		log.Printf("Note: could not open browser automatically: %v", err)
	}
}
