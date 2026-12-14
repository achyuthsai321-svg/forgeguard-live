#!/usr/bin/env bash
# Generates a private root CA and a node certificate for OpenSearch.
# The backend verifies the node cert against root-ca.pem (verify_certs=True).
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$DIR" && cd "$DIR"
openssl genrsa -out root-ca-key.pem 4096
openssl req -new -x509 -sha256 -key root-ca-key.pem -subj "/O=ForgeGuard/CN=ForgeGuard Root CA" -days 1825 -out root-ca.pem
openssl genrsa -out node-key-temp.pem 2048
openssl pkcs8 -inform PEM -outform PEM -in node-key-temp.pem -topk8 -nocrypt -out node-key.pem
openssl req -new -key node-key.pem -subj "/O=ForgeGuard/CN=opensearch" -out node.csr
printf "subjectAltName=DNS:opensearch,DNS:localhost,IP:127.0.0.1" > node.ext
openssl x509 -req -in node.csr -CA root-ca.pem -CAkey root-ca-key.pem -CAcreateserial -sha256 -days 825 -extfile node.ext -out node.pem
openssl genrsa -out admin-key-temp.pem 2048
openssl pkcs8 -inform PEM -outform PEM -in admin-key-temp.pem -topk8 -nocrypt -out admin-key.pem
openssl req -new -key admin-key.pem -subj "/O=ForgeGuard/CN=admin" -out admin.csr
openssl x509 -req -in admin.csr -CA root-ca.pem -CAkey root-ca-key.pem -CAcreateserial -sha256 -days 825 -out admin.pem
rm -f node-key-temp.pem admin-key-temp.pem *.csr node.ext
chmod 600 *-key.pem
echo "Certificates written to $DIR"
