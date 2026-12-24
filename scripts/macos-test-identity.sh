#!/usr/bin/env bash
# Writes a self-signed code signing identity for tests to <dir>: cert.pem,
# identity.p12 and password, in the format of the release identity.
set -euo pipefail

dir="${1:?usage: macos-test-identity.sh <dir>}"
umask 077
mkdir -p "$dir"
trap 'rm -f "$dir/key.pem" "$dir/cert.cnf"' EXIT
cat >"$dir/cert.cnf" <<'EOF'
[req]
distinguished_name = dn
prompt = no
x509_extensions = ext
[dn]
CN = Localport signing test
[ext]
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
EOF
openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -config "$dir/cert.cnf" \
	-keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
openssl rand -hex 32 | tr -d '\n' >"$dir/password"
# The release identity uses SHA1-3DES: LibreSSL's default, -legacy in OpenSSL 3.
legacy=()
[[ "$(openssl version)" = LibreSSL* ]] || legacy=(-legacy)
openssl pkcs12 -export ${legacy[@]+"${legacy[@]}"} -inkey "$dir/key.pem" -in "$dir/cert.pem" \
	-passout "file:$dir/password" -out "$dir/identity.p12"
