package certutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
)

// GenerateECDSAKey generates a new ECDSA P-256 private key (prime256v1).
func GenerateECDSAKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// EncodePrivateKeyPEM encodes an ECDSA private key to PEM format.
func EncodePrivateKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	block := &pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: der,
	}
	return pem.EncodeToMemory(block), nil
}

// DecodePrivateKeyPEM decodes a PEM encoded ECDSA private key.
func DecodePrivateKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("failed to parse PEM block for private key")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}

// EncodeCertificatePEM encodes a DER encoded certificate to PEM format.
func EncodeCertificatePEM(derBytes []byte) []byte {
	block := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: derBytes,
	}
	return pem.EncodeToMemory(block)
}

// DecodeCertificatePEM decodes a PEM encoded certificate.
func DecodeCertificatePEM(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("failed to parse PEM block for certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// DecodeCertificateRequestPEM decodes a PEM encoded certificate request (CSR).
func DecodeCertificateRequestPEM(pemBytes []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("failed to parse PEM block for CSR")
	}
	if block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("not a certificate request block")
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

// CreateCSR generates a Certificate Signing Request (CSR) in PEM format.
func CreateCSR(name string, ips []string, key *ecdsa.PrivateKey) ([]byte, error) {
	subj := pkix.Name{
		CommonName: name,
	}

	var dnsNames []string
	var ipAddresses []net.IP

	dnsNames = append(dnsNames, name)
	for _, ipStr := range ips {
		if ip := net.ParseIP(ipStr); ip != nil {
			ipAddresses = append(ipAddresses, ip)
		}
	}

	template := x509.CertificateRequest{
		Subject:            subj,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		DNSNames:           dnsNames,
		IPAddresses:        ipAddresses,
	}

	csrDer, err := x509.CreateCertificateRequest(rand.Reader, &template, key)
	if err != nil {
		return nil, err
	}

	block := &pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: csrDer,
	}
	return pem.EncodeToMemory(block), nil
}

// SignPayload signs a message using the ECDSA private key.
func SignPayload(privateKey *ecdsa.PrivateKey, message []byte) ([]byte, error) {
	hash := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, hash[:])
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{r, s})
}

// VerifyPayloadSignature verifies the signature of a message using the ECDSA public key.
func VerifyPayloadSignature(pubKey *ecdsa.PublicKey, message []byte, sigBytes []byte) bool {
	hash := sha256.Sum256(message)
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sigBytes, &sig); err != nil {
		return false
	}
	return ecdsa.Verify(pubKey, hash[:], sig.R, sig.S)
}

// Helper to reverse bits in a byte for ASN.1 BitString encoding.
func reverseBitsInAByte(in byte) byte {
	b1 := in>>4 | in<<4
	b2 := b1>>2&0x33 | b1<<2&0xcc
	b3 := b2>>1&0x55 | b2<<1&0xaa
	return b3
}

// Helper to calculate bit length for ASN.1 BitString.
func asn1BitLength(bitString []byte) int {
	bitLen := len(bitString) * 8
	for i := range bitString {
		b := bitString[len(bitString)-i-1]
		for bit := uint(0); bit < 8; bit++ {
			if (b>>bit)&1 == 1 {
				return bitLen
			}
			bitLen--
		}
	}
	return 0
}

// MarshalKeyUsage creates a critical KeyUsage extension.
func MarshalKeyUsage(ku x509.KeyUsage) (pkix.Extension, error) {
	ext := pkix.Extension{
		Id:       asn1.ObjectIdentifier{2, 5, 29, 15},
		Critical: true,
	}

	var a [2]byte
	a[0] = reverseBitsInAByte(byte(ku))
	a[1] = reverseBitsInAByte(byte(ku >> 8))
	l := 1
	if a[1] != 0 {
		l = 2
	}
	bitString := a[:l]

	var err error
	ext.Value, err = asn1.Marshal(asn1.BitString{
		Bytes:     bitString,
		BitLength: asn1BitLength(bitString),
	})
	return ext, err
}
