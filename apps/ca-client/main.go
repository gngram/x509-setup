package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"certificate_provisioning/pkg/certutil"
)

type ProvisionPayload struct {
	Name      string `json:"name"`
	CSR       string `json:"csr"`
	PIN       string `json:"pin"`
	Timestamp string `json:"timestamp"`
	Signature string `json:"signature"`
}

type ProvisionResponse struct {
	ID    string `json:"id"`
	Error string `json:"error"`
}

type StatusResponse struct {
	Status        string `json:"status"`
	Certificate   string `json:"certificate"`
	CACertificate string `json:"ca_certificate"`
	Error         string `json:"error"`
}

func main() {
	serverAddr := flag.String("server", "localhost:8443", "Server host:port")
	outDir := flag.String("out", "./client-out", "Output directory to save certificates and keys")
	customName := flag.String("name", "", "Override client name (default: system hostname or local IP)")
	ipsFlag := flag.String("ips", "", "Comma-separated list of additional IP addresses for SAN")
	noPIN := flag.Bool("nopin", false, "Disable PIN verification requirement")
	flag.Parse()

	// Ensure output directory exists
	if err := os.MkdirAll(*outDir, 0755); err != nil {
		log.Fatalf("Fatal: failed to create output directory: %v", err)
	}

	fmt.Println("==================================================")
	fmt.Println("       TRUSTFLOW CLIENT CERT PROVISIONING         ")
	fmt.Println("==================================================")

	// 1. Generate local key pair
	fmt.Println("Generating ECDSA P-256 (prime256v1) key pair...")
	privKey, err := certutil.GenerateECDSAKey()
	if err != nil {
		log.Fatalf("Fatal: failed to generate key pair: %v", err)
	}

	// 2. Determine Client Name
	name := *customName
	if name == "" {
		// Try hostname
		hostname, err := os.Hostname()
		if err == nil && hostname != "" {
			name = hostname
		} else {
			// Try local IP
			localIP := getLocalIP()
			if localIP != "" {
				name = localIP
			} else {
				name = "unknown-client"
			}
		}
	}
	fmt.Printf("Client identifier resolved as CN: %s\n", name)

	// 3. Resolve IP list for SAN (Subject Alternative Names)
	var ipList []string
	if *ipsFlag != "" {
		ipList = strings.Split(*ipsFlag, ",")
		for i, ip := range ipList {
			ipList[i] = strings.TrimSpace(ip)
		}
	}
	// Proactively add local outbound IP to alt-names if not already present
	localIP := getLocalIP()
	if localIP != "" {
		found := false
		for _, ip := range ipList {
			if ip == localIP {
				found = true
				break
			}
		}
		if !found {
			ipList = append(ipList, localIP)
		}
	}

	// 4. Generate 6-digit PIN if required
	var pin string
	if !*noPIN {
		n, err := rand.Int(rand.Reader, big.NewInt(900000))
		if err != nil {
			log.Fatalf("Fatal: failed to generate random pin: %v", err)
		}
		pin = fmt.Sprintf("%06d", n.Int64()+100000)

		fmt.Println()
		fmt.Println("--------------------------------------------------")
		fmt.Printf(" YOUR VERIFICATION PIN CODE: %s\n", pin)
		fmt.Println(" Give this PIN code to the provisioning administrator")
		fmt.Println(" to approve your certificate request.")
		fmt.Println("--------------------------------------------------")
		fmt.Println()
	} else {
		pin = ""
		fmt.Println()
		fmt.Println("PIN verification disabled via -nopin flag.")
		fmt.Println("Verification will rely solely on key ownership signature.")
		fmt.Println()
	}

	// 5. Generate CSR
	fmt.Println("Generating Certificate Signing Request (CSR)...")
	csrPEM, err := certutil.CreateCSR(name, ipList, privKey)
	if err != nil {
		log.Fatalf("Fatal: failed to generate CSR: %v", err)
	}

	// Save draft files locally immediately
	keyPEM, err := certutil.EncodePrivateKeyPEM(privKey)
	if err == nil {
		os.WriteFile(filepath.Join(*outDir, "key.pem"), keyPEM, 0600)
	}
	os.WriteFile(filepath.Join(*outDir, fmt.Sprintf("%s-csr.pem", name)), csrPEM, 0644)

	// 6. Sign PIN message for signature verification
	timestamp := time.Now().Format(time.RFC3339)
	var msg string
	if pin == "" {
		msg = fmt.Sprintf("%s::%s", name, timestamp)
	} else {
		msg = fmt.Sprintf("%s:%s:%s", name, pin, timestamp)
	}
	sigBytes, err := certutil.SignPayload(privKey, []byte(msg))
	if err != nil {
		log.Fatalf("Fatal: failed to sign challenge: %v", err)
	}
	sigBase64 := base64.StdEncoding.EncodeToString(sigBytes)

	// 7. Establish TLS Connection using a temporary self-signed client cert (bootstrapping mTLS)
	fmt.Println("Establishing bootstrap mTLS channel to server...")
	selfCert, err := generateSelfSignedCert(name, privKey)
	if err != nil {
		log.Fatalf("Fatal: failed to generate bootstrap cert: %v", err)
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates:       []tls.Certificate{selfCert},
			InsecureSkipVerify: true, // skip verification because the server's certificate is signed by the CA which the client doesn't trust yet
		},
	}
	httpClient := &http.Client{Transport: tr, Timeout: 10 * time.Second}

	// 8. Submit request
	payload := ProvisionPayload{
		Name:      name,
		CSR:       string(csrPEM),
		PIN:       pin,
		Timestamp: timestamp,
		Signature: sigBase64,
	}

	bodyBytes, _ := json.Marshal(payload)
	apiURL := fmt.Sprintf("https://%s/api/provision", *serverAddr)

	resp, err := httpClient.Post(apiURL, "application/json", bytes.NewBuffer(bodyBytes))
	if err != nil {
		log.Fatalf("Fatal: failed to connect to provisioning server: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		log.Fatalf("Fatal: server rejected provisioning request (Status %d): %s", resp.StatusCode, string(respBody))
	}

	var provResp ProvisionResponse
	if err := json.NewDecoder(resp.Body).Decode(&provResp); err != nil {
		log.Fatalf("Fatal: failed to decode server response: %v", err)
	}

	// 9. Poll for certificate approval
	statusURL := fmt.Sprintf("https://%s/api/provision/status?id=%s", *serverAddr, provResp.ID)
	fmt.Println("Request submitted successfully. Waiting for administrator approval...")

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		fmt.Print(".")
		sResp, err := httpClient.Get(statusURL)
		if err != nil {
			fmt.Printf("\nWarning: connection issue during polling: %v. Retrying...\n", err)
			continue
		}

		var status StatusResponse
		err = json.NewDecoder(sResp.Body).Decode(&status)
		sResp.Body.Close()
		if err != nil {
			continue
		}

		if status.Status == "approved" {
			fmt.Println("\nRequest APPROVED!")
			
			// Save certificate and CA cert
			certPath := filepath.Join(*outDir, "cert.pem")
			caPath := filepath.Join(*outDir, "ca.pem")

			if err := os.WriteFile(certPath, []byte(status.Certificate), 0644); err != nil {
				log.Fatalf("Fatal: failed to write cert.pem: %v", err)
			}
			if err := os.WriteFile(caPath, []byte(status.CACertificate), 0644); err != nil {
				log.Fatalf("Fatal: failed to write ca.pem: %v", err)
			}

			fmt.Printf("Successfully wrote client key, CSR, cert, and CA bundle to %s\n", *outDir)
			fmt.Println("Provisioning complete. Exiting.")
			return
		} else if status.Status == "rejected" {
			fmt.Println("\nRequest REJECTED by administrator.")
			if status.Error != "" {
				fmt.Printf("Reason: %s\n", status.Error)
			}
			os.Exit(1)
		}
	}
}

// getLocalIP returns the first non-loopback local IP address
func getLocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, address := range addrs {
		// check the address type and if it is not a loopback the display it
		if ipnet, ok := address.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ipnet.IP.To4() != nil {
				return ipnet.IP.String()
			}
		}
	}
	return ""
}

// generateSelfSignedCert creates a temporary self-signed certificate for the client's mTLS handshake bootstrap
func generateSelfSignedCert(name string, key *ecdsa.PrivateKey) (tls.Certificate, error) {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return tls.Certificate{}, err
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: name,
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour), // short-lived bootstrapper cert
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}

	certPEM := certutil.EncodeCertificatePEM(derBytes)
	keyPEM, err := certutil.EncodePrivateKeyPEM(key)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.X509KeyPair(certPEM, keyPEM)
}
