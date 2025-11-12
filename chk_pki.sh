#!/bin/sh
set -e

###############################################################################
# NOTICE (DEVELOPMENT ONLY)
#
# WARNING: This script and the PKI produced by it are intended for development,
# testing, and lab use **only**. Do NOT use the keys or certificates produced by
# this script in production.
#
# - For convenience and to enable automated local testing, this script
#   intentionally generates and keeps CA and root private keys.
#   **This is insecure for production.**
#
# - Reason for leaving CA/root private keys in development:
#   * In many development and test scenarios we need to sign leaf CSRs that
#     originate from devices whose private keys are hardware-resident (SE05x)
#     Since the device cannot export its private key, the device generates
#     a CSR which must be signed by a CA. To enable quick lab testing we keep
#     CA keys locally so the script can sign those CSRs without an HSM.
#
# - Production guidance:
#   * Do NOT store root/CA private keys on filesystem. Use an HSM, secure KMS,
#     or a dedicated offline signing process.
#   * Typical production flow for hardware-resident device keys (SE05x):
#       1. Device generates keypair inside SE05x (private key never leaves the SE).
#       2. Device creates a CSR (using the SE05x-backed provider) and exports only
#          the CSR (NOT the private key).
#       3. CSR is sent to an offline CA signing infrastructure (HSM / KMS / CA
#          operator). The CA signs the CSR and returns the certificate to the
#          provisioning system.
#       4. The certificate is installed on the device; the private key remains
#          inside the SE05x and is used for TLS/mTLS operations.
#
# - Alternatives for secure provisioning:
#   * For secure, production-grade provisioning workflows consider using a
#     dedicated provisioning token or service such as EdgeLock 2GO.
#     These devices and services are designed for secure key injection and
#     certificate provisioning.
#
# - Quick recommended production changes:
#   * Remove local CA private keys and implement an external signing workflow.
#   * Use HSM/KMS and audit signing operations.
#   * Use secure channels (mutual TLS) for CSR submission and certificate
#     retrieval.
#   * Keep an auditable provisioning log and rotate CA keys as policy demands.
#
# By using this script you acknowledge you understand it is for dev/test only.
###############################################################################

###############################################################################
# CLI helpers and argument parsing
###############################################################################

PKI_ROOT="./"
CERTS="$PKI_ROOT/certs"
CSRS="$PKI_ROOT/csrs"

USE_SE050=0
PASSWORD="123456"

info() { echo "\033[1;34m[*]\033[0m $1"; }
ok()   { echo "\033[1;32m[+]\033[0m $1"; }
warn() { echo "\033[1;33m[!]\033[0m $1"; }
err()  { echo "\033[1;31m[-]\033[0m $1"; }

while [ $# -gt 0 ]; do
  case "$1" in
    -s|--se050)
      USE_SE050=1 ;;
    -p|--password)
      shift
      PASSWORD="$1" ;;
    -k|--pki)
      shift
      PKI_ROOT="$1"
      CERTS="$PKI_ROOT/certs"
      CSRS="$PKI_ROOT/csrs"
      ;;
    -h|--help)
      echo "Usage: $0 [options]"
      echo "  -s, --se050          Use SE050 provider for sign/verify tests"
      echo "  -p, --password PWD   Password for private keys (default: 123456)"
      echo "  -k, --pki DIR        PKI root directory to check (default: ./)"
      exit 0 ;;
    *)
      echo "Unknown option: $1"
      exit 1 ;;
  esac
  shift
done

check_se050_ref_key() {
  keyfile="$1"
  if [ ! -s "$keyfile" ]; then
    err "Empty or missing reference key: $keyfile"
    exit 1
  fi

  tmpder=$(mktemp)
  if ! openssl pkey -in "$keyfile" -outform DER -out "$tmpder" 2>/dev/null; then
    err "Failed to parse $keyfile as PEM key."
    rm -f "$tmpder"
    exit 1
  fi

  if hexdump -ve '1/1 "%02x"' "$tmpder" | grep -qi "a5a6b5b6a5a6b5b6"; then
    ok "SE050 reference key magic found in $keyfile"
  else
    err "$keyfile does not contain SE050 reference key magic (A5A6B5B6A5A6B5B6)."
    rm -f "$tmpder"
    exit 1
  fi
  rm -f "$tmpder"
}

###############################################################################
# Provider config (for SE050 mode)
###############################################################################
SE050_PROVIDERS=""
SE050_PROP=""

if [ "$USE_SE050" -eq 1 ]; then
  info "SE050 mode enabled for verification tests."
  SE050_PROVIDERS="-provider /usr/lib/libsssProvider.so -provider default"
  SE050_PROP="-propquery provider=nxp_prov"

  # Probe provider
  export EX_SSS_BOOT_SSS_PORT=/dev/i2c-0:0x48
  info "Probing SE05x provider..."
  if ! openssl list -providers -provider /usr/lib/libsssProvider.so -provider default 2>/tmp/ossl-prov.log | grep -q "NXP Provider"; then
    err "SE05x provider NOT loaded – SE050 mode requested but unavailable!"
    cat /tmp/ossl-prov.log | sed 's/^/    /'
    exit 1
  fi
fi

info "Checking PKI at: $PKI_ROOT"

# 1. check presence -----------------------------------------------------------
must_exist () {
  if [ ! -f "$1" ]; then
    err "MISSING: $1"
    exit 1
  else
    ok "Found: $1"
  fi
}

info "Checking CA roots..."
must_exist "$CERTS/ca/v2g/V2G_ROOT_CA.pem"
must_exist "$CERTS/ca/csms/CSMS_ROOT_CA.pem"
must_exist "$CERTS/ca/cso/CPO_SUB_CA1.pem"
must_exist "$CERTS/ca/cso/CPO_SUB_CA2.pem"
must_exist "$CERTS/ca/cps/CPS_SUB_CA1.pem"
must_exist "$CERTS/ca/cps/CPS_SUB_CA2.pem"
must_exist "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem"
must_exist "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem"
must_exist "$CERTS/ca/oem/OEM_ROOT_CA.pem"
must_exist "$CERTS/ca/oem/OEM_SUB_CA1.pem"
must_exist "$CERTS/ca/oem/OEM_SUB_CA2.pem"
must_exist "$CERTS/ca/mo/MO_ROOT_CA.pem"
must_exist "$CERTS/ca/mo/MO_SUB_CA1.pem"
must_exist "$CERTS/ca/mo/MO_SUB_CA2.pem"
must_exist "$CERTS/ca/mf/MF_ROOT_CA.pem"

info "Checking client / leaf certs..."

must_exist "$CERTS/client/cso/SECC_LEAF.pem"
must_exist "$CERTS/client/cso/SECC_LEAF.key"
must_exist "$CERTS/client/csms/OCPP_CLIENT.pem"
must_exist "$CERTS/client/csms/OCPP_CLIENT.key"

must_exist "$CERTS/client/cps/CPS_LEAF.pem"
must_exist "$CERTS/client/vehicle/VEHICLE_LEAF.pem"
must_exist "$CERTS/client/oem/OEM_LEAF.pem"
must_exist "$CERTS/client/mo/MO_LEAF.pem"

ok "All expected files are present."

###############################################################################
# 2. Basic key sanity (non-fatal, dev hint)
###############################################################################

info "Checking SECC_LEAF.key and OCPP_CLIENT.key format..."
if [ "$USE_SE050" -eq 1 ]; then
  check_se050_ref_key "$CERTS/client/cso/SECC_LEAF.key"
  check_se050_ref_key "$CERTS/client/csms/OCPP_CLIENT.key"
fi

ok "Keys header check complete."

###############################################################################
# 3. Certificate chain verification
###############################################################################

info "Verifying: SECC_LEAF -> CPO_SUB_CA2 -> CPO_SUB_CA1 -> V2G_ROOT_CA"
# openssl verify doesn't take multi-intermediate easily without a store,
# so we build a small temp CAfile.
TMP_CA=/tmp/ev-pki-ca-bundle.pem
cat \
  "$CERTS/ca/cso/CPO_SUB_CA2.pem" \
  "$CERTS/ca/cso/CPO_SUB_CA1.pem" \
  "$CERTS/ca/v2g/V2G_ROOT_CA.pem" > "$TMP_CA"

openssl verify -CAfile "$TMP_CA" "$CERTS/client/cso/SECC_LEAF.pem"
ok "SECC chain OK."

info "Verifying: OCPP_CLIENT -> CSMS_ROOT_CA"
openssl verify -CAfile "$CERTS/ca/csms/CSMS_ROOT_CA.pem" \
  "$CERTS/client/csms/OCPP_CLIENT.pem"
ok "OCPP client chain OK."

info "Verifying: CPS_LEAF -> CPS_SUB_CA2 -> CPS_SUB_CA1 -> V2G_ROOT_CA"
cat \
  "$CERTS/ca/cps/CPS_SUB_CA2.pem" \
  "$CERTS/ca/cps/CPS_SUB_CA1.pem" \
  "$CERTS/ca/v2g/V2G_ROOT_CA.pem" > "$TMP_CA"
openssl verify -CAfile "$TMP_CA" "$CERTS/client/cps/CPS_LEAF.pem"
ok "CPS chain OK."

info "Verifying: VEHICLE_LEAF -> VEHICLE_SUB_CA2 -> VEHICLE_SUB_CA1 -> V2G_ROOT_CA"
cat \
  "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem" \
  "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem" \
  "$CERTS/ca/v2g/V2G_ROOT_CA.pem" > "$TMP_CA"
openssl verify -CAfile "$TMP_CA" "$CERTS/client/vehicle/VEHICLE_LEAF.pem"
ok "Vehicle chain OK."

info "Verifying: OEM_LEAF -> OEM_SUB_CA2 -> OEM_SUB_CA1 -> OEM_ROOT_CA"
cat \
  "$CERTS/ca/oem/OEM_SUB_CA2.pem" \
  "$CERTS/ca/oem/OEM_SUB_CA1.pem" \
  "$CERTS/ca/oem/OEM_ROOT_CA.pem" > "$TMP_CA"
openssl verify -CAfile "$TMP_CA" "$CERTS/client/oem/OEM_LEAF.pem"
ok "OEM chain OK."

info "Verifying: MO_LEAF -> MO_SUB_CA2 -> MO_SUB_CA1 -> MO_ROOT_CA"
cat \
  "$CERTS/ca/mo/MO_SUB_CA2.pem" \
  "$CERTS/ca/mo/MO_SUB_CA1.pem" \
  "$CERTS/ca/mo/MO_ROOT_CA.pem" > "$TMP_CA"
openssl verify -CAfile "$TMP_CA" "$CERTS/client/mo/MO_LEAF.pem"
ok "MO chain OK."

rm -f "$TMP_CA"

ok "PKI consistency checks PASSED."

###############################################################################
# 4. Sign/verify tests for SECC & OCPP client
###############################################################################

info "Test 1: sign+verify with SECC_LEAF"

DATA_SECC=/tmp/secc-data.bin
DIGEST_SECC=/tmp/secc-data.sha256
SIG_SECC=/tmp/secc-data.sig

echo "hello-from-secc" > "$DATA_SECC"

# 1) hash the data to 32 bytes
openssl dgst -sha256 -binary "$DATA_SECC" > "$DIGEST_SECC"

# 2) sign the digest with private key
openssl pkeyutl \
  $SE050_PROVIDERS \
  $SE050_PROP \
  -sign \
  -inkey "$CERTS/client/cso/SECC_LEAF.key" \
  -passin pass:$PASSWORD \
  -rawin \
  -in "$DIGEST_SECC" \
  -out "$SIG_SECC"

# 3) verify using public cert
openssl pkeyutl \
  -verify \
  -certin -inkey "$CERTS/client/cso/SECC_LEAF.pem" \
  -rawin \
  -in "$DIGEST_SECC" \
  -sigfile "$SIG_SECC"

ok "SECC sign/verify OK."

info "Test 2: sign+verify with OCPP_CLIENT"

DATA_OCPP=/tmp/ocpp-data.bin
DIGEST_OCPP=/tmp/ocpp-data.sha256
SIG_OCPP=/tmp/ocpp-data.sig

echo "hello-from-ocpp" > "$DATA_OCPP"

# 1) hash
openssl dgst -sha256 -binary "$DATA_OCPP" > "$DIGEST_OCPP"

# 2) sign with private key
openssl pkeyutl \
  $SE050_PROVIDERS \
  $SE050_PROP \
  -sign \
  -inkey "$CERTS/client/csms/OCPP_CLIENT.key" \
  -passin pass:$PASSWORD \
  -rawin \
  -in "$DIGEST_OCPP" \
  -out "$SIG_OCPP"

# 3) verify with cert
openssl pkeyutl \
  -verify \
  -certin -inkey "$CERTS/client/csms/OCPP_CLIENT.pem" \
  -rawin \
  -in "$DIGEST_OCPP" \
  -sigfile "$SIG_OCPP"

ok "OCPP sign/verify OK."

ok "All checks passed."
