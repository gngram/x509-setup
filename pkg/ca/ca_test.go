package ca_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"certificate_provisioning/pkg/ca"
	"certificate_provisioning/pkg/certutil"
)

func TestCAInitAndSign(t *testing.T) {
	// Create temporary directories
	tmpDir, err := os.MkdirTemp("", "trustflow-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	credsDir := filepath.Join(tmpDir, "creds")
	bundleDir := filepath.Join(tmpDir, "bundle")
	caName := "Test Root CA"

	// 1. Initialize CA
	mgr := ca.NewManager(credsDir, bundleDir)
	err = mgr.LoadOrInitializeCA(caName)
	if err != nil {
		t.Fatalf("failed to initialize CA: %v", err)
	}

	// Verify files exist
	certPath := filepath.Join(credsDir, "ca-cert.pem")
	keyPath := filepath.Join(credsDir, "ca-key.pem")
	bundlePath := filepath.Join(bundleDir, "ca-bundle.pem")

	if _, err := os.Stat(certPath); err != nil {
		t.Errorf("CA cert file not created: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Errorf("CA key file not created: %v", err)
	}
	if _, err := os.Stat(bundlePath); err != nil {
		t.Errorf("Trust bundle not created: %v", err)
	}

	// Verify loaded properties
	if mgr.GetCACommonName() != caName {
		t.Errorf("expected CN %q, got %q", caName, mgr.GetCACommonName())
	}

	// Load cert file and check constraints
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("failed to read cert file: %v", err)
	}
	cert, err := certutil.DecodeCertificatePEM(certBytes)
	if err != nil {
		t.Fatalf("failed to parse cert: %v", err)
	}

	if !cert.IsCA {
		t.Error("expected IsCA to be true")
	}
	if cert.MaxPathLen != 1 {
		t.Errorf("expected MaxPathLen to be 1, got %d", cert.MaxPathLen)
	}
	
	// Verify curve is P-256
	pubKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("expected public key to be ECDSA")
	}
	if pubKey.Curve != elliptic.P256() {
		t.Errorf("expected P-256 curve, got %s", pubKey.Curve.Params().Name)
	}

	// 2. Load existing CA
	mgr2 := ca.NewManager(credsDir, bundleDir)
	err = mgr2.LoadOrInitializeCA(caName)
	if err != nil {
		t.Fatalf("failed to load existing CA: %v", err)
	}
	if mgr2.GetCACommonName() != caName {
		t.Errorf("expected CN %q, got %q on reload", caName, mgr2.GetCACommonName())
	}

	// 3. Test Client CSR signing
	clientKey, err := certutil.GenerateECDSAKey()
	if err != nil {
		t.Fatalf("failed to generate client key: %v", err)
	}

	clientName := "test-agent"
	ips := []string{"192.168.1.50"}
	csrPEM, err := certutil.CreateCSR(clientName, ips, clientKey)
	if err != nil {
		t.Fatalf("failed to create client CSR: %v", err)
	}

	clientCertPEM, err := mgr.SignClientCSR(csrPEM)
	if err != nil {
		t.Fatalf("failed to sign client CSR: %v", err)
	}

	// Parse signed client cert
	clientCert, err := certutil.DecodeCertificatePEM(clientCertPEM)
	if err != nil {
		t.Fatalf("failed to parse client certificate: %v", err)
	}

	if clientCert.Subject.CommonName != clientName {
		t.Errorf("expected CommonName %q, got %q", clientName, clientCert.Subject.CommonName)
	}
	
	// Check SAN DNS Names
	if len(clientCert.DNSNames) == 0 || clientCert.DNSNames[0] != clientName {
		t.Errorf("expected DNS alt name %q, got %v", clientName, clientCert.DNSNames)
	}

	// Check SAN IP Addresses
	if len(clientCert.IPAddresses) == 0 || clientCert.IPAddresses[0].String() != ips[0] {
		t.Errorf("expected IP alt name %q, got %v", ips[0], clientCert.IPAddresses)
	}

	// Verify client certificate with CA cert
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	
	opts := x509.VerifyOptions{
		Roots: roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	
	if _, err := clientCert.Verify(opts); err != nil {
		t.Errorf("client certificate verification failed: %v", err)
	}
}

func TestCATPMInitAndSign(t *testing.T) {
	// Create temporary directories
	tmpDir, err := os.MkdirTemp("", "trustflow-tpm-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	credsDir := filepath.Join(tmpDir, "creds")
	bundleDir := filepath.Join(tmpDir, "bundle")
	caName := "Test TPM Root CA"

	// 1. Initialize CA in TPM mode, forcing simulator fallback
	mgr := ca.NewManager(credsDir, bundleDir)
	mgr.SetTPMConfig(true, true) // useTPM = true, forceSim = true
	err = mgr.LoadOrInitializeCA(caName)
	if err != nil {
		t.Fatalf("failed to initialize TPM CA: %v", err)
	}

	// Verify TPM blobs and cert exist
	pubPath := filepath.Join(credsDir, "ca-tpm.pub")
	privPath := filepath.Join(credsDir, "ca-tpm.priv")
	certPath := filepath.Join(credsDir, "ca-cert.pem")
	bundlePath := filepath.Join(bundleDir, "ca-bundle.pem")

	if _, err := os.Stat(pubPath); err != nil {
		t.Errorf("TPM public key file not created: %v", err)
	}
	if _, err := os.Stat(privPath); err != nil {
		t.Errorf("TPM private key file not created: %v", err)
	}
	if _, err := os.Stat(certPath); err != nil {
		t.Errorf("CA cert file not created: %v", err)
	}
	if _, err := os.Stat(bundlePath); err != nil {
		t.Errorf("Trust bundle not created: %v", err)
	}

	// Verify loaded properties
	if mgr.GetCACommonName() != caName {
		t.Errorf("expected CN %q, got %q", caName, mgr.GetCACommonName())
	}

	// Load cert file and check constraints
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("failed to read cert file: %v", err)
	}
	cert, err := certutil.DecodeCertificatePEM(certBytes)
	if err != nil {
		t.Fatalf("failed to parse cert: %v", err)
	}

	if !cert.IsCA {
		t.Error("expected IsCA to be true")
	}
	if cert.MaxPathLen != 1 {
		t.Errorf("expected MaxPathLen to be 1, got %d", cert.MaxPathLen)
	}

	// Verify curve is P-256
	pubKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("expected public key to be ECDSA")
	}
	if pubKey.Curve != elliptic.P256() {
		t.Errorf("expected P-256 curve, got %s", pubKey.Curve.Params().Name)
	}

	// 2. Load existing TPM key (Re-use check)
	mgr2 := ca.NewManager(credsDir, bundleDir)
	mgr2.SetTPMConfig(true, true) // useTPM = true, forceSim = true
	err = mgr2.LoadOrInitializeCA(caName)
	if err != nil {
		t.Fatalf("failed to load existing TPM CA: %v", err)
	}
	if mgr2.GetCACommonName() != caName {
		t.Errorf("expected CN %q, got %q on reload", caName, mgr2.GetCACommonName())
	}

	// 3. Test Client CSR signing using the TPM simulated signer
	clientKey, err := certutil.GenerateECDSAKey()
	if err != nil {
		t.Fatalf("failed to generate client key: %v", err)
	}

	clientName := "test-agent-tpm"
	ips := []string{"192.168.1.60"}
	csrPEM, err := certutil.CreateCSR(clientName, ips, clientKey)
	if err != nil {
		t.Fatalf("failed to create client CSR: %v", err)
	}

	clientCertPEM, err := mgr.SignClientCSR(csrPEM)
	if err != nil {
		t.Fatalf("failed to sign client CSR: %v", err)
	}

	// Parse signed client cert
	clientCert, err := certutil.DecodeCertificatePEM(clientCertPEM)
	if err != nil {
		t.Fatalf("failed to parse client certificate: %v", err)
	}

	if clientCert.Subject.CommonName != clientName {
		t.Errorf("expected CommonName %q, got %q", clientName, clientCert.Subject.CommonName)
	}

	// Verify client certificate with CA cert
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	opts := x509.VerifyOptions{
		Roots: roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	if _, err := clientCert.Verify(opts); err != nil {
		t.Errorf("client certificate verification failed: %v", err)
	}
}
