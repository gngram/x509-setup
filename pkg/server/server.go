package server

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"certificate_provisioning/pkg/ca"
	"certificate_provisioning/pkg/certutil"
	"certificate_provisioning/pkg/gui"
)

// ProvisionRequest represents a client's certificate signing request
type ProvisionRequest struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Subject           string    `json:"subject"`
	DNSNames          []string  `json:"dns_names"`
	IPAddresses       []string  `json:"ip_addresses"`
	PubkeyFingerprint string    `json:"pubkey_fingerprint"`
	CSR               []byte    `json:"-"`
	PIN               string    `json:"-"`
	Status            string    `json:"status"` // "pending", "approved", "rejected"
	RemoteAddr        string    `json:"remote_addr"`
	CreatedAt         time.Time `json:"created_at"`
	ClientCert        []byte    `json:"-"`
}

// LogMsg represents a log message broadcasted to the GUI
type LogMsg struct {
	Message string `json:"message"`
	Type    string `json:"type"` // "info", "success", "warn", "error"
}

// Server handles the mTLS certificate provisioning and the GUI dashboard
type Server struct {
	caManager  *ca.Manager
	mtlsAddr   string
	guiAddr    string
	bundleDir  string
	noPIN      bool
	requests   map[string]*ProvisionRequest
	mu         sync.RWMutex
	sseClients map[chan string]bool
	sseMu      sync.Mutex
	logChan    chan LogMsg
}

// NewServer creates a new Server instance
func NewServer(caManager *ca.Manager, mtlsAddr, guiAddr, bundleDir string, noPIN bool) *Server {
	return &Server{
		caManager:  caManager,
		mtlsAddr:   mtlsAddr,
		guiAddr:    guiAddr,
		bundleDir:  bundleDir,
		noPIN:      noPIN,
		requests:   make(map[string]*ProvisionRequest),
		sseClients: make(map[chan string]bool),
		logChan:    make(chan LogMsg, 100),
	}
}

// Log logs a message to stdout and sends it to active GUI clients
func (s *Server) Log(msg string, level string) {
	log.Printf("[%s] %s", level, msg)
	s.logChan <- LogMsg{Message: msg, Type: level}
}

// Start runs both the mTLS data plane listener and the GUI control plane listener
func (s *Server) Start() error {
	// Generate TLS certificate for the server signed by the CA
	serverTLSConfig, err := s.createServerTLSConfig()
	if err != nil {
		return fmt.Errorf("failed to create server TLS config: %w", err)
	}

	// 1. Start mTLS Listener (Client certificate requests)
	mtlsMux := http.NewServeMux()
	mtlsMux.HandleFunc("/api/provision", s.handleProvisionRequest)
	mtlsMux.HandleFunc("/api/provision/status", s.handleProvisionStatus)

	mtlsServer := &http.Server{
		Addr:      s.mtlsAddr,
		Handler:   mtlsMux,
		TLSConfig: serverTLSConfig,
	}

	go func() {
		s.Log(fmt.Sprintf("Starting mTLS Data Plane on %s", s.mtlsAddr), "info")
		if err := mtlsServer.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
			log.Fatalf("mTLS server error: %v", err)
		}
	}()

	// 2. Start GUI & API Listener
	guiMux := http.NewServeMux()
	guiMux.HandleFunc("/", gui.ServeIndex)
	guiMux.Handle("/static/", http.StripPrefix("/static/", gui.FileServer()))
	guiMux.HandleFunc("/api/info", s.handleCAInfo)
	guiMux.HandleFunc("/api/requests", s.handleListRequests)
	guiMux.HandleFunc("/api/requests/verify", s.handleVerifyRequest)
	guiMux.HandleFunc("/api/events", s.handleEvents)

	guiServer := &http.Server{
		Addr:    s.guiAddr,
		Handler: guiMux,
	}

	// Start SSE broadcaster loop
	go s.broadcastLoop()

	s.Log(fmt.Sprintf("Starting GUI Control Plane on http://%s", s.guiAddr), "info")
	return guiServer.ListenAndServe()
}

// createServerTLSConfig creates a TLS config using a server cert signed by our CA
func (s *Server) createServerTLSConfig() (*tls.Config, error) {
	// Generate server key
	serverKey, err := certutil.GenerateECDSAKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate server key: %w", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, err
	}

	// Server certificate constraints (standard TLS server)
	kuExt, err := certutil.MarshalKeyUsage(x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment)
	if err != nil {
		return nil, err
	}

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().AddDate(1, 0, 0), // 1 year
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost", "127.0.0.1"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		ExtraExtensions:       []pkix.Extension{kuExt},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	// Sign server cert with CA
	serverDer, err := s.caManager.SignServerCert(template, &serverKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign server TLS cert: %w", err)
	}

	serverCertPEM := certutil.EncodeCertificatePEM(serverDer)
	serverKeyPEM, err := certutil.EncodePrivateKeyPEM(serverKey)
	if err != nil {
		return nil, err
	}

	tlsCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse server keypair: %w", err)
	}

	// RequireAnyClientCert: Client must present a certificate during handshake.
	// Since clients initially use self-signed certs, we don't verify them against a trust store at the TLS level.
	// We will perform application-level verification inside our handlers.
	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		ClientAuth:   tls.RequireAnyClientCert,
	}, nil
}

// --- Client mTLS Endpoints ---

type ProvisionPayload struct {
	Name      string `json:"name"`
	CSR       string `json:"csr"`
	PIN       string `json:"pin"`
	Timestamp string `json:"timestamp"`
	Signature string `json:"signature"`
}

func (s *Server) handleProvisionRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var payload ProvisionPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Bad request payload", http.StatusBadRequest)
		return
	}

	// Verify the connection TLS peer certificates
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "Client certificate required (mTLS)", http.StatusBadRequest)
		return
	}
	clientPeerCert := r.TLS.PeerCertificates[0]

	// Parse CSR
	csrBlock, _ := certutil.DecodeCertificateRequestPEM([]byte(payload.CSR))
	if csrBlock == nil {
		http.Error(w, "Invalid CSR PEM", http.StatusBadRequest)
		return
	}

	// Ensure the public key in CSR matches the client TLS certificate's public key
	// This proves that the client making the request is the one who initiated the TLS connection
	pubKeyFromTLS, err := x509.MarshalPKIXPublicKey(clientPeerCert.PublicKey)
	if err != nil {
		http.Error(w, "Failed to marshal TLS public key", http.StatusInternalServerError)
		return
	}
	pubKeyFromCSR, err := x509.MarshalPKIXPublicKey(csrBlock.PublicKey)
	if err != nil {
		http.Error(w, "Failed to marshal CSR public key", http.StatusInternalServerError)
		return
	}

	if string(pubKeyFromTLS) != string(pubKeyFromCSR) {
		http.Error(w, "Public key in CSR does not match client TLS certificate", http.StatusBadRequest)
		return
	}

	if payload.PIN == "" && !s.noPIN {
		http.Error(w, "PIN validation is required by this server", http.StatusBadRequest)
		return
	}

	// Verify PIN signature
	// Signed message: if no PIN is used, name + "::" + timestamp. Otherwise: name + ":" + pin + ":" + timestamp
	var msg string
	if payload.PIN == "" {
		msg = fmt.Sprintf("%s::%s", payload.Name, payload.Timestamp)
	} else {
		msg = fmt.Sprintf("%s:%s:%s", payload.Name, payload.PIN, payload.Timestamp)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(payload.Signature)
	if err != nil {
		http.Error(w, "Invalid signature encoding", http.StatusBadRequest)
		return
	}

	// Verify client timestamp to prevent replay attacks (allow 5 min window)
	clientTime, err := time.Parse(time.RFC3339, payload.Timestamp)
	if err != nil {
		http.Error(w, "Invalid timestamp format", http.StatusBadRequest)
		return
	}
	if time.Since(clientTime).Abs() > 5*time.Minute {
		http.Error(w, "Request timestamp expired (clock skew too large)", http.StatusBadRequest)
		return
	}

	ecdsaPubKey, ok := csrBlock.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		http.Error(w, "Unsupported public key algorithm (must be ECDSA)", http.StatusBadRequest)
		return
	}

	if !certutil.VerifyPayloadSignature(ecdsaPubKey, []byte(msg), sigBytes) {
		s.Log(fmt.Sprintf("Failed signature verification for client %s", payload.Name), "error")
		http.Error(w, "Signature verification failed", http.StatusUnauthorized)
		return
	}

	// Generate request ID
	reqID := fmt.Sprintf("req-%x", time.Now().UnixNano())

	// Fingerprint of public key
	sha := sha256Fingerprint(pubKeyFromCSR)

	req := &ProvisionRequest{
		ID:                reqID,
		Name:              payload.Name,
		Subject:           csrBlock.Subject.CommonName,
		DNSNames:          csrBlock.DNSNames,
		IPAddresses:       mapIPToStrings(csrBlock.IPAddresses),
		PubkeyFingerprint: sha,
		CSR:               []byte(payload.CSR),
		PIN:               payload.PIN,
		Status:            "pending",
		RemoteAddr:        r.RemoteAddr,
		CreatedAt:         time.Now(),
	}

	s.mu.Lock()
	s.requests[reqID] = req
	s.mu.Unlock()

	s.Log(fmt.Sprintf("Received certificate request from %s (ID: %s)", req.Name, reqID), "info")
	s.triggerUpdate()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"id":     reqID,
		"status": "pending",
	})
}

func (s *Server) handleProvisionStatus(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "Missing request ID", http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	req, exists := s.requests[id]
	s.mu.RUnlock()

	if !exists {
		http.Error(w, "Request not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	
	switch req.Status {
	case "approved":
		json.NewEncoder(w).Encode(map[string]string{
			"status":         "approved",
			"certificate":    string(req.ClientCert),
			"ca_certificate": string(s.caManager.GetCACertPEM()),
		})
	case "rejected":
		json.NewEncoder(w).Encode(map[string]string{
			"status": "rejected",
			"error":  "Request rejected by administrator",
		})
	default:
		json.NewEncoder(w).Encode(map[string]string{
			"status": "pending",
		})
	}
}

// --- GUI API Endpoints ---

func (s *Server) handleCAInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ca_cn":       s.caManager.GetCACommonName(),
		"ca_expiry":   s.caManager.GetCAExpiry().Format(time.RFC3339),
		"bundle_path": filepath.Join(s.bundleDir, "ca-bundle.pem"),
		"no_pin":      s.noPIN,
	})
}

func (s *Server) handleListRequests(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	list := make([]*ProvisionRequest, 0, len(s.requests))
	for _, req := range s.requests {
		list = append(list, req)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(list)
}

type VerifyPayload struct {
	ID     string `json:"id"`
	PIN    string `json:"pin"`
	Action string `json:"action"` // "approve", "reject"
}

func (s *Server) handleVerifyRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var payload VerifyPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	req, exists := s.requests[payload.ID]
	s.mu.Unlock()

	if !exists {
		http.Error(w, "Request not found", http.StatusNotFound)
		return
	}

	if req.Status != "pending" {
		http.Error(w, "Request is already processed", http.StatusBadRequest)
		return
	}

	if payload.Action == "reject" {
		s.mu.Lock()
		req.Status = "rejected"
		s.mu.Unlock()
		
		s.Log(fmt.Sprintf("Request %s for client %s has been REJECTED by GUI operator", req.ID, req.Name), "warn")
		s.triggerUpdate()
		
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"client_name": req.Name, "status": "rejected"})
		return
	}

	if payload.Action == "approve" {
		// Compare PIN codes if server is not in nopin mode
		if !s.noPIN && payload.PIN != req.PIN {
			s.Log(fmt.Sprintf("Failed PIN verification attempt for client %s (ID: %s)", req.Name, req.ID), "error")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]string{"error": "Invalid verification code"})
			return
		}

		// Sign certificate!
		certPEM, err := s.caManager.SignClientCSR(req.CSR)
		if err != nil {
			s.Log(fmt.Sprintf("Signing error for client %s: %v", req.Name, err), "error")
			http.Error(w, "Internal error signing certificate", http.StatusInternalServerError)
			return
		}

		s.mu.Lock()
		req.ClientCert = certPEM
		req.Status = "approved"
		s.mu.Unlock()

		s.Log(fmt.Sprintf("Successfully signed and issued certificate to %s (CN: %s)", req.Name, req.Subject), "success")
		s.triggerUpdate()

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"client_name": req.Name, "status": "approved"})
		return
	}

	http.Error(w, "Invalid action", http.StatusBadRequest)
}

// --- SSE Real-time Updates ---

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	clientChan := make(chan string, 10)
	
	s.sseMu.Lock()
	s.sseClients[clientChan] = true
	s.sseMu.Unlock()

	defer func() {
		s.sseMu.Lock()
		delete(s.sseClients, clientChan)
		s.sseMu.Unlock()
		close(clientChan)
	}()

	// Send initial data immediately
	s.mu.RLock()
	list := make([]*ProvisionRequest, 0, len(s.requests))
	for _, req := range s.requests {
		list = append(list, req)
	}
	s.mu.RUnlock()
	
	initData, _ := json.Marshal(list)
	fmt.Fprintf(w, "event: queue\ndata: %s\n\n", initData)
	flusher.Flush()

	// Keep connection alive and forward events
	notifyChan := r.Context().Done()
	for {
		select {
		case msg := <-clientChan:
			fmt.Fprint(w, msg)
			flusher.Flush()
		case <-notifyChan:
			return
		}
	}
}

func (s *Server) broadcastLoop() {
	for logMsg := range s.logChan {
		data, _ := json.Marshal(logMsg)
		eventStr := fmt.Sprintf("event: log\ndata: %s\n\n", data)
		
		s.sseMu.Lock()
		for client := range s.sseClients {
			select {
			case client <- eventStr:
			default:
				// slow client, drop
			}
		}
		s.sseMu.Unlock()
	}
}

func (s *Server) triggerUpdate() {
	s.mu.RLock()
	list := make([]*ProvisionRequest, 0, len(s.requests))
	for _, req := range s.requests {
		list = append(list, req)
	}
	s.mu.RUnlock()

	data, _ := json.Marshal(list)
	eventStr := fmt.Sprintf("event: queue\ndata: %s\n\n", data)

	s.sseMu.Lock()
	for client := range s.sseClients {
		select {
		case client <- eventStr:
		default:
		}
	}
	s.sseMu.Unlock()
}

// --- Utilities ---

func sha256Fingerprint(der []byte) string {
	// Actually SHA256 of the DER formatted public key
	hash := sha256.Sum256(der)
	return hex.EncodeToString(hash[:])
}

func mapIPToStrings(ips []net.IP) []string {
	strs := make([]string, 0, len(ips))
	for _, ip := range ips {
		strs = append(strs, ip.String())
	}
	return strs
}
