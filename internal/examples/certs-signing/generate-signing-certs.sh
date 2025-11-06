#!/bin/bash

# Certificate generation script for OpAMP Payload Verification
# This creates a SEPARATE certificate chain from TLS certs
# Used exclusively for message signing, not for transport security

set -e

echo "Generating OpAMP Message Signing Certificates"
echo "=============================================="
echo ""
echo "This creates a separate trust root for message signing,"
echo "distinct from TLS certificates."
echo ""

# Clean up existing certificates
rm -f *.pem *.srl

# 1. Generate Root CA for Message Signing
echo "1. Generating Root CA (signing-ca.cert.pem)..."
openssl req -new -x509 -days 3650 -nodes \
    -keyout signing-ca.key.pem \
    -out signing-ca.cert.pem \
    -subj "/CN=OpAMP Message Signing Root CA/O=OpenTelemetry/OU=OpAMP Example" \
    -sha256

# 2. Generate Intermediate CA
echo "2. Generating Intermediate CA (signing-intermediate.cert.pem)..."
openssl req -new -nodes \
    -keyout signing-intermediate.key.pem \
    -out signing-intermediate.csr \
    -subj "/CN=OpAMP Message Signing Intermediate CA/O=OpenTelemetry/OU=OpAMP Example" \
    -sha256

openssl x509 -req -days 1825 \
    -in signing-intermediate.csr \
    -CA signing-ca.cert.pem \
    -CAkey signing-ca.key.pem \
    -CAcreateserial \
    -out signing-intermediate.cert.pem \
    -sha256 \
    -extfile <(echo "basicConstraints=CA:TRUE,pathlen:0")

# 3. Generate Leaf Certificate (used for actual signing)
echo "3. Generating Leaf Certificate (signing-leaf.cert.pem)..."
openssl req -new -nodes \
    -keyout signing-leaf.key.pem \
    -out signing-leaf.csr \
    -subj "/CN=opamp-server.example.com/O=OpenTelemetry/OU=OpAMP Example" \
    -sha256

openssl x509 -req -days 365 \
    -in signing-leaf.csr \
    -CA signing-intermediate.cert.pem \
    -CAkey signing-intermediate.key.pem \
    -CAcreateserial \
    -out signing-leaf.cert.pem \
    -sha256 \
    -extfile <(echo "basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=codeSigning")

# 4. Create certificate chain file (leaf + intermediate, no root)
echo "4. Creating certificate chain (signing-chain.cert.pem)..."
cat signing-leaf.cert.pem signing-intermediate.cert.pem > signing-chain.cert.pem

# Clean up CSR files
rm -f *.csr *.srl

echo ""
echo "Certificate generation complete!"
echo "================================"
echo ""
echo "Generated files:"
echo "  - signing-ca.cert.pem           : Root CA (distribute to agents)"
echo "  - signing-ca.key.pem            : Root CA private key (KEEP SECURE & OFFLINE)"
echo "  - signing-intermediate.cert.pem : Intermediate CA"
echo "  - signing-intermediate.key.pem  : Intermediate CA private key (KEEP SECURE)"
echo "  - signing-leaf.cert.pem         : Server signing certificate"
echo "  - signing-leaf.key.pem          : Server signing private key (used by server)"
echo "  - signing-chain.cert.pem        : Full chain (leaf + intermediate)"
echo ""
echo "Security Note:"
echo "  The Root CA key should be kept offline in production."
echo "  Only the leaf key needs to be accessible to the OpAMP server."
echo ""


