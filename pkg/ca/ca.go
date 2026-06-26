package ca

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"certificate_provisioning/pkg/certutil"
)

// Manager handles CA operations: loading/generating CA credentials,
// signing client requests, and publishing trust bundles.
type Manager struct {
	credsDir  string
	bundleDir string
	caKey     *ecdsa.PrivateKey
	caCert    *x509.Certificate
}

// NewManager creates a CA Manager.
func NewManager(credsDir, bundleDir string) *Manager {
	return &Manager{
		credsDir:  credsDir,
		bundleDir: bundleDir,
	}
}

// LoadOrInitializeCA loads CA credentials if they exist, otherwise generates them.
func (m *Manager) LoadOrInitializeCA(caName string) error {
	// Create directories if they do not exist
	if err := os.MkdirAll(m.credsDir, 0700); err != nil {
		return fmt.Errorf("failed to create credentials directory: %w", err)
	}
	if err := os.MkdirAll(m.bundleDir, 0755); err != nil {
		return fmt.Errorf("failed to create bundle directory: %w", err)
	}

	keyPath := filepath.Join(m.credsDir, "ca-key.pem")
	certPath := filepath.Join(m.credsDir, "ca-cert.pem")

	// Check if credentials exist
	_, keyErr := os.Stat(keyPath)
	_, certErr := os.Stat(certPath)

	if keyErr == nil && certErr == nil {
		// Both files exist, try to load them
		keyBytes, err := os.ReadFile(keyPath)
		if err != nil {
			return fmt.Errorf("failed to read CA key: %w", err)
		}
		certBytes, err := os.ReadFile(certPath)
		if err != nil {
			return fmt.Errorf("failed to read CA cert: %w", err)
		}

		key, err := certutil.DecodePrivateKeyPEM(keyBytes)
		if err != nil {
			return fmt.Errorf("failed to decode CA key: %w", err)
		}
		cert, err := certutil.DecodeCertificatePEM(certBytes)
		if err != nil {
			return fmt.Errorf("failed to decode CA cert: %w", err)
		}

		m.caKey = key
		m.caCert = cert
		fmt.Printf("Loaded existing CA: %s\n", cert.Subject.CommonName)
	} else {
		// Create new CA
		fmt.Println("CA credentials not found. Initializing new CA...")
		key, err := certutil.GenerateECDSAKey()
		if err != nil {
			return fmt.Errorf("failed to generate CA key: %w", err)
		}

		serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
		serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
		if err != nil {
			return fmt.Errorf("failed to generate serial number: %w", err)
		}

		// Marshal key usage to be critical, digitalSignature, cRLSign, keyCertSign
		kuExt, err := certutil.MarshalKeyUsage(x509.KeyUsageDigitalSignature | x509.KeyUsageCRLSign | x509.KeyUsageCertSign)
		if err != nil {
			return fmt.Errorf("failed to marshal CA key usage extension: %w", err)
		}

		template := &x509.Certificate{
			SerialNumber: serialNumber,
			Subject: pkix.Name{
				CommonName: caName,
			},
			NotBefore:             time.Now().Add(-5 * time.Minute),
			NotAfter:              time.Now().AddDate(1, 0, 0), // Default 1 year validity
			IsCA:                  true,
			BasicConstraintsValid: true,
			MaxPathLen:            1,
			MaxPathLenZero:        false,
			ExtraExtensions:       []pkix.Extension{kuExt},
		}

		certDer, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			return fmt.Errorf("failed to create CA certificate: %w", err)
		}

		cert, err := x509.ParseCertificate(certDer)
		if err != nil {
			return fmt.Errorf("failed to parse CA certificate DER: %w", err)
		}

		// Encode to PEM
		keyPEM, err := certutil.EncodePrivateKeyPEM(key)
		if err != nil {
			return fmt.Errorf("failed to encode CA key PEM: %w", err)
		}
		certPEM := certutil.EncodeCertificatePEM(certDer)

		// Write to files with restricted permissions (0400 for key/cert in CA credentials dir)
		if err := os.WriteFile(keyPath, keyPEM, 0400); err != nil {
			return fmt.Errorf("failed to write CA key file: %w", err)
		}
		if err := os.WriteFile(certPath, certPEM, 0400); err != nil {
			return fmt.Errorf("failed to write CA cert file: %w", err)
		}

		// Ensure permissions are strictly owner-read only (chmod 400)
		if err := os.Chmod(keyPath, 0400); err != nil {
			fmt.Printf("Warning: failed to chmod CA key to 0400: %v\n", err)
		}
		if err := os.Chmod(certPath, 0400); err != nil {
			fmt.Printf("Warning: failed to chmod CA cert to 0400: %v\n", err)
		}

		m.caKey = key
		m.caCert = cert
		fmt.Printf("Created new CA: %s\n", caName)
	}

	// Publish trust bundle
	if err := m.PublishTrustBundle(); err != nil {
		return fmt.Errorf("failed to publish trust bundle: %w", err)
	}

	return nil
}

// PublishTrustBundle publishes the CA certificate to the bundle output directory.
func (m *Manager) PublishTrustBundle() error {
	certPEM := certutil.EncodeCertificatePEM(m.caCert.Raw)
	bundlePath := filepath.Join(m.bundleDir, "ca-bundle.pem")
	if err := os.WriteFile(bundlePath, certPEM, 0644); err != nil {
		return err
	}
	fmt.Printf("Published trust bundle to %s\n", bundlePath)
	return nil
}

// SignClientCSR signs a client CSR and returns the issued client certificate in PEM format.
func (m *Manager) SignClientCSR(csrPEM []byte) ([]byte, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, errors.New("failed to parse client CSR PEM")
	}

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CSR: %w", err)
	}

	// Verify the CSR signature
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature verification failed: %w", err)
	}

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, fmt.Errorf("failed to generate client cert serial: %w", err)
	}

	// Client key usage: critical, digitalSignature
	kuExt, err := certutil.MarshalKeyUsage(x509.KeyUsageDigitalSignature)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal client key usage extension: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               csr.Subject,
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().AddDate(1, 0, 0), // 1 year validity
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:              csr.DNSNames,
		IPAddresses:           csr.IPAddresses,
		ExtraExtensions:       []pkix.Extension{kuExt},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	clientDer, err := x509.CreateCertificate(rand.Reader, template, m.caCert, csr.PublicKey, m.caKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign client certificate: %w", err)
	}

	return certutil.EncodeCertificatePEM(clientDer), nil
}

// SignServerCert signs a server certificate template with the CA private key.
func (m *Manager) SignServerCert(template *x509.Certificate, serverPubKey interface{}) ([]byte, error) {
	return x509.CreateCertificate(rand.Reader, template, m.caCert, serverPubKey, m.caKey)
}

// GetCACertPEM returns the CA certificate in PEM format.
func (m *Manager) GetCACertPEM() []byte {
	return certutil.EncodeCertificatePEM(m.caCert.Raw)
}

// GetCACommonName returns the CA Common Name.
func (m *Manager) GetCACommonName() string {
	if m.caCert != nil {
		return m.caCert.Subject.CommonName
	}
	return ""
}

// GetCAExpiry returns the CA Expiration time.
func (m *Manager) GetCAExpiry() time.Time {
	if m.caCert != nil {
		return m.caCert.NotAfter
	}
	return time.Time{}
}
