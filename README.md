# TrustFlow: Secure mTLS Certificate Provisioner

TrustFlow is a modular, secure certificate provisioning application written in Go. It implements a secure bootstrap mTLS protocol using a 6-digit out-of-band PIN to authorize and issue ECDSA P-256 (`prime256v1`) certificates.

---

## 

## Interactive Protocol Sequence

The following sequence details the cryptographic handshake and verification flow:

```mermaid
sequenceDiagram
    autonumber
    actor User as Client Operator
    participant C as TrustFlow Client
    participant S as TrustFlow Server
    actor Admin as Server Operator

    C->>C: Generate ECDSA P-256 Key Pair
    C->>C: Generate 6-digit random PIN & local hostname CSR
    C->>User: Display Name & PIN in terminal
    User->>Admin: Share PIN (e.g. Phone, Chat)
    C->>C: Sign challenge (Name + PIN + Time) with private key
    C->>S: Establish TLS Handshake using temporary self-signed cert
    C->>S: POST /api/provision (CSR, Name, PIN, Signature, Time)
    Note over S: 1. Extract client public key from CSR<br/>2. Match TLS handshake key with CSR key<br/>3. Verify digital signature using CSR key<br/>4. Queue request & notify GUI via SSE
    Admin->>S: Enter client PIN on Web GUI Dashboard
    alt PIN matches
        S->>S: Sign CSR using Root CA private key
        S->>C: Respond to Poll: Status APPROVED (Client Cert & CA Bundle)
        C->>C: Save key.pem, cert.pem, ca.pem, csr.pem
    else PIN incorrect
        S->>S: Reject request
        S->>C: Respond to Poll: Status REJECTED
    end
```

---

## File Structure

```
certificate_provisioning/
├── apps/
│   ├── ca-client/
│   │   └── main.go       # Client CLI launcher
│   └── ca-server/
│       └── main.go       # Server CLI launcher
├── pkg/
│   ├── ca/
│   │   └── ca.go         # CA loading, cert signing, and bundle publishing
│   ├── certutil/
│   │   └── certutil.go   # ECDSA, CSR generation, and critical KeyUsage encoders
│   ├── gui/
│   │   ├── gui.go        # Embedded frontend file server
│   │   └── static/       # HTML, CSS (glassmorphism), and JS (SSE client)
│   └── server/
│       └── server.go     # mTLS API, control API, and request queue
├── default.nix           # Classic Nix package derivation
├── flake.nix             # Nix development shell & package outputs
├── go.mod                # Go module descriptor
└── README.md             # This documentation file
```

---

## Getting Started

### Prerequisites & Building

You can drop straight into a development shell containing all Go tools and dependencies:

```bash
nix develop
```

To build the client and server binaries as a Nix package:

```bash
nix build
```

This will compile the packages and produce the binaries under `./result/bin/x509-client` and `./result/bin/x509-server`.

### 1. Launch the Server

Starts the CA authority, binds ports, and opens the administrator dashboard:

```bash
go run apps/ca-server/main.go \
  -creds-dir ./credentials \
  -bundle-dir ./bundle \
  -mtls-port 8443 \
  -gui-port 8080 \
  -ca-name "TrustFlow Root CA"
```

*Flags:*

- `-creds-dir`: Path to store the Root CA credentials. If missing, a new CA is generated. If existing keys are found, they are reused.
- `-bundle-dir`: Path to publish the public CA trust bundle.
- `-mtls-port`: Port for secure client bootstrappings.
- `-gui-port`: Port for the web administration interface.
- `-nopin`: Bypass operator PIN verification code requirement (PIN code check disabled).
- `-usetpm`: Enable TPM 2.0 device protection for the CA private key. The public and private areas are saved to `ca-tpm.pub` and `ca-tpm.priv` within the `-creds-dir` folder. If no physical TPM is found, it automatically activates the built-in Software TPM Simulator for offline testing.
- `-tpmsim`: Force the Software TPM Simulator fallback even if a physical TPM is present (ideal for local development and offline mock testing).

### 2. Run the Client

Launches the client requester:

```bash
go run apps/ca-client/main.go \
  -server localhost:8443 \
  -out ./client-certs
```

*Flags:*

- `-server`: Host and port of the provisioning server.
- `-out`: Target directory to write the issued certificates and keys.
- `-name`: Override client Common Name (default: local system hostname).
- `-ips`: Comma-separated list of additional IP addresses to register as Subject Alternative Names (SANs).
- `-nopin`: Bypass PIN code generation and verification (verifies identity solely via signature challenge).

### 3. Approve Certificate

1. **If PIN validation is enabled (default)**: Copy the 6-digit PIN shown on the client terminal, open the Web GUI dashboard at `http://localhost:8080`, locate the client request, paste the PIN, and click **Approve**.
2. **If PIN-less mode is active (`-nopin`)**: Open the Web GUI dashboard at `http://localhost:8080`, locate the client request, and click **Approve Request** (no PIN input is shown).
3. The client console will confirm the approval and save `key.pem`, `cert.pem`, `ca.pem`, and `<name>-csr.pem` to the output folder.
