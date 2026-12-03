#!/usr/bin/env bash
# Regenerates the test certificates in this directory. Needs OpenSSL 3.4+ (for -not_before).
# Every name is under localhost or the reserved example.* domains; no real hosts.
set -euo pipefail

FIXTURES_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERTS_DIR="${FIXTURES_DIR}/certs"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

LONG_VALIDITY_DAYS=36500
LEAF_NAMES='subjectAltName=DNS:localhost,DNS:example.test,IP:127.0.0.1,IP:::1'
LEAF_EXTENSIONS="basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth"
CA_EXTENSIONS="basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always"

mkdir -p "${CERTS_DIR}"

# make_key NAME TYPE: TYPE is ec-p256, ec-p384 or rsa-2048.
make_key() {
  local KEY_NAME="$1"
  local KEY_TYPE="$2"
  case "${KEY_TYPE}" in
    ec-p256) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${CERTS_DIR}/${KEY_NAME}.key" ;;
    ec-p384) openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "${CERTS_DIR}/${KEY_NAME}.key" ;;
    rsa-2048) openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${CERTS_DIR}/${KEY_NAME}.key" ;;
    *) echo "unknown key type ${KEY_TYPE}" >&2; exit 1 ;;
  esac
}

# sign_cert NAME SUBJECT ISSUER EXTENSIONS [extra x509 args...]: signs NAME.key's request with ISSUER.
sign_cert() {
  local CERT_NAME="$1"
  local CERT_SUBJECT="$2"
  local ISSUER_NAME="$3"
  local CERT_EXTENSIONS="$4"
  shift 4
  printf '%s\n' "${CERT_EXTENSIONS}" > "${WORK_DIR}/${CERT_NAME}.ext"
  openssl req -new -key "${CERTS_DIR}/${CERT_NAME}.key" -subj "${CERT_SUBJECT}" -out "${WORK_DIR}/${CERT_NAME}.csr"
  openssl x509 -req -in "${WORK_DIR}/${CERT_NAME}.csr" \
    -CA "${CERTS_DIR}/${ISSUER_NAME}.crt" -CAkey "${CERTS_DIR}/${ISSUER_NAME}.key" -CAcreateserial \
    -extfile "${WORK_DIR}/${CERT_NAME}.ext" -sha256 -out "${CERTS_DIR}/${CERT_NAME}.crt" "$@"
}

# Root CA (self-signed) and an intermediate.
make_key root-ca ec-p384
printf '%s\n' "${CA_EXTENSIONS}" > "${WORK_DIR}/root-ca.ext"
openssl req -x509 -new -key "${CERTS_DIR}/root-ca.key" -subj '/O=web-keycert-audit tests/CN=Test Root CA' \
  -days "${LONG_VALIDITY_DAYS}" -sha384 -extensions v3_ca -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n[v3_ca]\n%s\n' "${CA_EXTENSIONS}") \
  -out "${CERTS_DIR}/root-ca.crt"
make_key intermediate-ca ec-p256
sign_cert intermediate-ca '/O=web-keycert-audit tests/CN=Test Intermediate CA' root-ca "${CA_EXTENSIONS}" -days "${LONG_VALIDITY_DAYS}"

# Leaves signed by the intermediate.
make_key leaf ec-p256
sign_cert leaf '/CN=localhost' intermediate-ca "${LEAF_EXTENSIONS}
${LEAF_NAMES}" -days "${LONG_VALIDITY_DAYS}"

make_key leaf-rsa rsa-2048
sign_cert leaf-rsa '/CN=localhost' intermediate-ca "${LEAF_EXTENSIONS}
${LEAF_NAMES}" -days "${LONG_VALIDITY_DAYS}"

make_key leaf-wrong-name ec-p256
sign_cert leaf-wrong-name '/CN=wrong.example.net' intermediate-ca "${LEAF_EXTENSIONS}
subjectAltName=DNS:wrong.example.net" -days "${LONG_VALIDITY_DAYS}"

make_key leaf-expired ec-p256
sign_cert leaf-expired '/CN=localhost' intermediate-ca "${LEAF_EXTENSIONS}
${LEAF_NAMES}" -not_before 20200101000000Z -not_after 20210101000000Z

# Self-signed leaf, no CA.
make_key leaf-self-signed ec-p256
printf '%s\n%s\n' "${LEAF_EXTENSIONS}" "${LEAF_NAMES}" > "${WORK_DIR}/self.ext"
openssl req -x509 -new -key "${CERTS_DIR}/leaf-self-signed.key" -subj '/CN=localhost' -days "${LONG_VALIDITY_DAYS}" \
  -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n[ext]\n%s\n%s\n' "${LEAF_EXTENSIONS}" "${LEAF_NAMES}") -extensions ext \
  -out "${CERTS_DIR}/leaf-self-signed.crt"

rm -f "${CERTS_DIR}"/*.srl
echo "Certificates written to ${CERTS_DIR}"
