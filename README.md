# TrustFlow: Secure mTLS Certificate Provisioner

TrustFlow is a modular, secure certificate provisioning application written in Go. It implements a secure bootstrap mTLS protocol using a 6-digit out-of-band PIN to authorize and issue ECDSA P-256 (`prime256v1`) certificates.

---

## Architectural Design

The system divides responsibilities into two listeners to ensure maximum security while keeping the management console easily accessible:

```mermaid
graph TD
    subgraph Server ["TrustFlow Provisioning Server"]
        CA["CA Manager (pkg/ca)"]
        Queue["Request Queue (pkg/server)"]
        mTLS_L["mTLS Data Port: 8443 (Client Auth: RequireAny)"]
        GUI_L["GUI Control Port: 8080 (Admin Console)"]
    end

    subgraph Client ["TrustFlow Client CLI"]
        KeyGen["Key Generator"]
        CSRGen["CSR Builder"]
        Signer["PIN & Timestamp Signer"]
    end

    subgraph Admin ["Administrator"]
        Browser["Web Browser (GUI SPA)"]
    end

    %% Client Actions
    Client -->|1. Generate ECDSA P-256 Key & self-signed cert| Client
    Client -->|2. Show PIN in Terminal| Client
    Client -->|3. POST /api/provision with CSR & PIN Signature| mTLS_L
    mTLS_L -->|4. Verify sig & queue request| Queue

    %% Admin Actions
    Browser -->|5. SSE subscription for updates| GUI_L
    Admin -->|6. Obtain PIN from client user out-of-band| Client
    Admin -->|7. Enter PIN in Web GUI| Browser
    Browser -->|8. POST /api/requests/verify| GUI_L
    GUI_L -->|9. Validate PIN & trigger signing| Queue
    Queue -->|10. Sign certificate| CA

    %% Finalize
    Client -->|11. Poll /api/provision/status| mTLS_L
    mTLS_L -->|12. Return signed cert & CA bundle| Client
    Client -->|13. Save credentials to local directory| Client
```

---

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
- `-creds-dir`: Path to store the Root CA credentials. If missing, a new CA is generated.
- `-bundle-dir`: Path to publish the public CA trust bundle.
- `-mtls-port`: Port for secure client bootstrappings.
- `-gui-port`: Port for the web administration interface.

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

### 3. Approve Certificate

1. Copy the 6-digit PIN shown on the client terminal.
2. Open the Web GUI dashboard at `http://localhost:8080`.
3. Locate the client request, paste the PIN, and click **Approve**.
4. The client console will confirm the approval and save `key.pem`, `cert.pem`, `ca.pem`, and `<name>-csr.pem` to the output folder.
