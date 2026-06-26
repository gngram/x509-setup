package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

func main() {
	fmt.Println("=== CA CERTIFICATE ===")
	verifyCert("./client-out/ca.pem")
	fmt.Println("\n=== CLIENT CERTIFICATE ===")
	verifyCert("./client-out/cert.pem")
}

func verifyCert(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Printf("Error reading file: %v\n", err)
		return
	}
	block, _ := pem.Decode(b)
	if block == nil {
		fmt.Println("Error decoding PEM block")
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		fmt.Printf("Error parsing certificate: %v\n", err)
		return
	}

	fmt.Printf("Subject: %s\n", cert.Subject.String())
	fmt.Printf("Issuer: %s\n", cert.Issuer.String())
	fmt.Printf("IsCA: %v\n", cert.IsCA)
	fmt.Printf("MaxPathLen: %d (Valid: %v)\n", cert.MaxPathLen, cert.BasicConstraintsValid)
	fmt.Printf("PublicKeyAlgo: %s\n", cert.PublicKeyAlgorithm.String())

	fmt.Println("Extensions:")
	for _, ext := range cert.Extensions {
		fmt.Printf("  OID: %s, Critical: %v, ValueLen: %d\n", ext.Id.String(), ext.Critical, len(ext.Value))
	}

	fmt.Printf("KeyUsage: %d\n", cert.KeyUsage)
	fmt.Printf("ExtKeyUsage: %v\n", cert.ExtKeyUsage)
	if len(cert.DNSNames) > 0 {
		fmt.Printf("DNSNames: %v\n", cert.DNSNames)
	}
	if len(cert.IPAddresses) > 0 {
		fmt.Printf("IPAddresses: %v\n", cert.IPAddresses)
	}
}
