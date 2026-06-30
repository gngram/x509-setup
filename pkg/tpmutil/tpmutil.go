package tpmutil

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// TPMContext wraps a real TPM transport closer or simulator status
type TPMContext struct {
	Device transport.TPMCloser
}

// OpenTPM attempts to open a physical TPM 2.0 device (resource manager preferred)
func OpenTPM() (transport.TPMCloser, error) {
	if dev, err := linuxtpm.Open("/dev/tpmrm0"); err == nil {
		return dev, nil
	}
	return linuxtpm.Open("/dev/tpm0")
}

// GenerateCAKeyInTPM creates a P-256 signing key in the TPM under Owner hierarchy,
// returning the public and private key blobs (to be saved to disk) and the ecdsa.PublicKey.
func GenerateCAKeyInTPM(tpm transport.TPM) (pubBlob, privBlob []byte, pubKey *ecdsa.PublicKey, err error) {
	// 1. Create Primary key (SRK) under Owner Hierarchy
	createPrimary := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}
	primaryRsp, err := createPrimary.Execute(tpm)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create primary SRK in TPM: %w", err)
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: primaryRsp.ObjectHandle}
		_, _ = flush.Execute(tpm)
	}()

	// 2. Define the P-256 ECC signing key template
	eccSigningTemplate := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCParms{
				CurveID: tpm2.TPMECCNistP256,
				Scheme: tpm2.TPMTECCScheme{
					Scheme: tpm2.TPMAlgECDSA,
					Details: tpm2.NewTPMUAsymScheme(
						tpm2.TPMAlgECDSA,
						&tpm2.TPMSSigSchemeECDSA{
							HashAlg: tpm2.TPMAlgSHA256,
						},
					),
				},
			},
		),
		Unique: tpm2.NewTPMUPublicID(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCPoint{},
		),
	}

	// 3. Create the child signing key
	createCmd := tpm2.Create{
		ParentHandle: tpm2.NamedHandle{
			Handle: primaryRsp.ObjectHandle,
			Name:   primaryRsp.Name,
		},
		InPublic: tpm2.New2B(eccSigningTemplate),
	}
	createRsp, err := createCmd.Execute(tpm)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create child CA key in TPM: %w", err)
	}

	// 4. Extract public key coordinates to reconstruct *ecdsa.PublicKey
	pub, err := createRsp.OutPublic.Contents()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to parse generated public key: %w", err)
	}
	eccPoint, err := pub.Unique.ECC()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to parse ECC coordinates from public key: %w", err)
	}

	x := new(big.Int).SetBytes(eccPoint.X.Buffer)
	y := new(big.Int).SetBytes(eccPoint.Y.Buffer)
	pubKey = &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     x,
		Y:     y,
	}

	// 5. Serialize OutPublic and OutPrivate blobs using tpm2.Marshal
	pubBlob = tpm2.Marshal(createRsp.OutPublic)
	privBlob = tpm2.Marshal(createRsp.OutPrivate)

	return pubBlob, privBlob, pubKey, nil
}

// LoadCAKeyFromTPM deserializes the public and private blobs, and returns a RealTPMSigner
func LoadCAKeyFromTPM(pubBlob, privBlob []byte) (crypto.Signer, error) {
	outPublic, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pubBlob)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize TPM public key blob: %w", err)
	}
	outPrivate, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](privBlob)
	if err != nil {
		return nil, fmt.Errorf("failed to deserialize TPM private key blob: %w", err)
	}

	pub, err := outPublic.Contents()
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key contents: %w", err)
	}
	eccPoint, err := pub.Unique.ECC()
	if err != nil {
		return nil, fmt.Errorf("failed to parse ECC coordinates from public key: %w", err)
	}

	x := new(big.Int).SetBytes(eccPoint.X.Buffer)
	y := new(big.Int).SetBytes(eccPoint.Y.Buffer)
	pubKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     x,
		Y:     y,
	}

	return &RealTPMSigner{
		pubKey:     pubKey,
		outPublic:  *outPublic,
		outPrivate: *outPrivate,
	}, nil
}

// RealTPMSigner implements crypto.Signer using a physical TPM 2.0 device
type RealTPMSigner struct {
	pubKey     *ecdsa.PublicKey
	outPublic  tpm2.TPM2BPublic
	outPrivate tpm2.TPM2BPrivate
}

func (s *RealTPMSigner) Public() crypto.PublicKey {
	return s.pubKey
}

func (s *RealTPMSigner) Sign(randReader io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	tpm, err := OpenTPM()
	if err != nil {
		return nil, fmt.Errorf("failed to open TPM for signing: %w", err)
	}
	defer tpm.Close()

	// Recreate primary SRK key
	createPrimary := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}
	primaryRsp, err := createPrimary.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("failed to recreate primary SRK: %w", err)
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: primaryRsp.ObjectHandle}
		_, _ = flush.Execute(tpm)
	}()

	// Load the child key under primary SRK
	loadCmd := tpm2.Load{
		ParentHandle: tpm2.NamedHandle{
			Handle: primaryRsp.ObjectHandle,
			Name:   primaryRsp.Name,
		},
		InPublic:  s.outPublic,
		InPrivate: s.outPrivate,
	}
	loadRsp, err := loadCmd.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("failed to load child CA key into TPM: %w", err)
	}
	defer func() {
		flush := tpm2.FlushContext{FlushHandle: loadRsp.ObjectHandle}
		_, _ = flush.Execute(tpm)
	}()

	// Sign the digest
	signCmd := tpm2.Sign{
		KeyHandle: tpm2.NamedHandle{
			Handle: loadRsp.ObjectHandle,
			Name:   loadRsp.Name,
		},
		Digest: tpm2.TPM2BDigest{
			Buffer: digest,
		},
		InScheme: tpm2.TPMTSigScheme{
			Scheme: tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{
				HashAlg: tpm2.TPMAlgSHA256,
			}),
		},
		Validation: tpm2.TPMTTKHashCheck{
			Tag: tpm2.TPMSTHashCheck,
		},
	}
	signRsp, err := signCmd.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("TPM signing operation failed: %w", err)
	}

	sigEcc, err := signRsp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, fmt.Errorf("failed to parse TPM ECDSA signature: %w", err)
	}

	rVal := new(big.Int).SetBytes(sigEcc.SignatureR.Buffer)
	sVal := new(big.Int).SetBytes(sigEcc.SignatureS.Buffer)

	type ecdsaSignature struct {
		R, S *big.Int
	}
	return asn1.Marshal(ecdsaSignature{R: rVal, S: sVal})
}

// --- Software TPM Simulator Fallback ---

var simAESKey = []byte("TrustFlowTPMSimulatorKeySecret32") // exactly 32 bytes for AES-256

func encryptSimKey(privKey *ecdsa.PrivateKey) ([]byte, error) {
	derBytes, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(simAESKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nonce, nonce, derBytes, nil)
	return ciphertext, nil
}

func decryptSimKey(ciphertext []byte) (*ecdsa.PrivateKey, error) {
	block, err := aes.NewCipher(simAESKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, encrypted := ciphertext[:nonceSize], ciphertext[nonceSize:]
	derBytes, err := gcm.Open(nil, nonce, encrypted, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt simulator key: %w", err)
	}
	return x509.ParseECPrivateKey(derBytes)
}

// GenerateSimKey creates standard key coordinates in a TPM-like public blob and an encrypted private DER blob.
func GenerateSimKey() (pubBlob, privBlob []byte, pubKey *ecdsa.PublicKey, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}

	publicStruct := tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC,
		Unique: tpm2.NewTPMUPublicID(
			tpm2.TPMAlgECC,
			&tpm2.TPMSECCPoint{
				X: tpm2.TPM2BECCParameter{Buffer: priv.X.Bytes()},
				Y: tpm2.TPM2BECCParameter{Buffer: priv.Y.Bytes()},
			},
		),
	}
	pubBlob = tpm2.Marshal(tpm2.New2B(publicStruct))

	privBlob, err = encryptSimKey(priv)
	if err != nil {
		return nil, nil, nil, err
	}

	return pubBlob, privBlob, &priv.PublicKey, nil
}

// LoadSimKey decrypts the private key blob and verifies that it corresponds to the coordinates in the public blob.
func LoadSimKey(pubBlob, privBlob []byte) (crypto.Signer, error) {
	outPublic, err := tpm2.Unmarshal[tpm2.TPM2BPublic](pubBlob)
	if err != nil {
		return nil, fmt.Errorf("failed to parse simulator public key: %w", err)
	}
	contents, err := outPublic.Contents()
	if err != nil {
		return nil, fmt.Errorf("failed to parse simulator public key contents: %w", err)
	}
	eccPoint, err := contents.Unique.ECC()
	if err != nil {
		return nil, fmt.Errorf("failed to parse simulator public key ECC coords: %w", err)
	}

	privKey, err := decryptSimKey(privBlob)
	if err != nil {
		return nil, fmt.Errorf("failed to load simulator private key: %w", err)
	}

	x := new(big.Int).SetBytes(eccPoint.X.Buffer)
	y := new(big.Int).SetBytes(eccPoint.Y.Buffer)
	if privKey.X.Cmp(x) != 0 || privKey.Y.Cmp(y) != 0 {
		return nil, fmt.Errorf("simulator public and private keys do not match")
	}

	return &SimTPMSigner{privKey: privKey}, nil
}

// SimTPMSigner implements crypto.Signer in software for testing fallback
type SimTPMSigner struct {
	privKey *ecdsa.PrivateKey
}

func (s *SimTPMSigner) Public() crypto.PublicKey {
	return &s.privKey.PublicKey
}

func (s *SimTPMSigner) Sign(randReader io.Reader, digest []byte, opts crypto.SignerOpts) (signature []byte, err error) {
	return s.privKey.Sign(randReader, digest, opts)
}
