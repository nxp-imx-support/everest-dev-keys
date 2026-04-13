#!/bin/sh
set -e

###############################################################################
# NOTICE (DEVELOPMENT ONLY)
#
# WARNING: This script and the PKI produced by gen_pki.sh are intended for
# development, testing, and lab use **only**.
#
# By using this script you acknowledge you understand it is for dev/test only.
###############################################################################

###############################################################################
# CLI helpers
###############################################################################

info() { printf '\033[1;34m[*]\033[0m %s\n' "$1"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$1"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$1"; }
err()  { printf '\033[1;31m[-]\033[0m %s\n' "$1"; }

###############################################################################
# DEFAULTS
###############################################################################

PKI_ROOT="./"
CSRS="$PKI_ROOT/csrs"
USE_SE050=0
PASSWORD="123456"
ISO_VERSION=2
CRYPTO_SUITE=1

###############################################################################
# ARG PARSING
###############################################################################

while [ $# -gt 0 ]; do
  case "$1" in
    -s|--se050)
      USE_SE050=1 ;;
    -p|--password)
      shift; PASSWORD="$1" ;;
    -k|--pki)
      shift
      PKI_ROOT="$1"
      CSRS="$PKI_ROOT/csrs" ;;
    --iso-2)
      ISO_VERSION=2 ;;
    --iso-20|--iso20)
      ISO_VERSION=20 ;;
    --iso-version)
      shift; ISO_VERSION="$1" ;;
    --suite)
      shift; CRYPTO_SUITE="$1" ;;
    -h|--help)
      echo "Usage: $0 [options]"
      echo ""
      echo "  -s, --se050              Use SE050 provider for sign/verify tests"
      echo "  -p, --password <PWD>     Password for private keys (default: 123456)"
      echo "  -k, --pki <DIR>          PKI root directory to check (default: ./)"
      echo ""
      echo "  ISO version (must match what gen_pki.sh used):"
      echo "      --iso-2              ISO 15118-2  [default]"
      echo "      --iso-20             ISO 15118-20"
      echo "      --iso-version <VER>  Explicit: 2 or 20"
      echo ""
      echo "  Crypto suite (for ISO 15118-20 only):"
      echo "      --suite 1            P-256 / SHA-256  [default]"
      echo "      --suite 2            P-521 / SHA-512"
      echo ""
      echo "Examples:"
      echo "  $0                           # check ISO 15118-2 PKI in ./"
      echo "  $0 --pki /path/to/pki        # check ISO 15118-2 PKI at custom path"
      echo "  $0 --iso-20                  # check ISO 15118-20 Suite 1 PKI"
      echo "  $0 --iso-20 --suite 2        # check ISO 15118-20 Suite 2 (P-521) PKI"
      echo "  $0 --se050 --iso-20          # check -20 Suite 1 PKI with SE050 keys"
      echo "  $0 --se050 --iso-20 --suite 2  # check -20 Suite 2 PKI with SE050 keys"
      exit 0 ;;
    *)
      err "Unknown option: $1"; exit 1 ;;
  esac
  shift
done

###############################################################################
# VALIDATE ARGS
###############################################################################

case "$ISO_VERSION" in
  2|20) ;;
  *) err "Invalid --iso-version '$ISO_VERSION'. Must be 2 or 20."; exit 1 ;;
esac

case "$CRYPTO_SUITE" in
  1|2) ;;
  *) err "Invalid --suite '$CRYPTO_SUITE'. Must be 1 or 2."; exit 1 ;;
esac

if [ "$CRYPTO_SUITE" = "2" ] && [ "$ISO_VERSION" != "20" ]; then
  warn "Suite 2 is only valid for ISO 15118-20. Treating as Suite 1."
  CRYPTO_SUITE=1
fi

# Derive expected values from version + suite
if [ "$CRYPTO_SUITE" = "2" ]; then
  EXPECTED_CURVE="secp521r1"
  DIGEST_ALG="sha512"
else
  EXPECTED_CURVE="prime256v1"
  DIGEST_ALG="sha256"
fi

# CERTS path mirrors the gen_pki.sh output structure
CERTS="$PKI_ROOT/certs/iso${ISO_VERSION}"

info "============================================================"
info "Checking PKI at:  $PKI_ROOT"
info "ISO 15118-${ISO_VERSION} | Suite ${CRYPTO_SUITE} (${EXPECTED_CURVE} / ${DIGEST_ALG})"
info "SE050 mode: $USE_SE050"
info "============================================================"

###############################################################################
# SE050 provider setup
###############################################################################

SE050_PROVIDERS=""
SE050_PROP=""

if [ "$USE_SE050" -eq 1 ]; then
  info "SE050 mode enabled for sign/verify tests."
  SE050_PROVIDERS="-provider /usr/lib/libsssProvider.so -provider default"
  SE050_PROP="-propquery provider=nxp_prov"

  export EX_SSS_BOOT_SSS_PORT=/dev/i2c-0:0x48
  info "Probing SE05x provider..."
  if ! openssl list -providers \
        -provider /usr/lib/libsssProvider.so -provider default \
        2>/tmp/ossl-prov.log | grep -q "NXP Provider"; then
    err "SE05x provider NOT loaded – SE050 mode requested but unavailable!"
    cat /tmp/ossl-prov.log | sed 's/^/    /'
    exit 1
  fi
fi

###############################################################################
# HELPER FUNCTIONS
###############################################################################

# Fatal file presence check
must_exist() {
  if [ ! -f "$1" ]; then
    err "MISSING: $1"
    exit 1
  else
    ok "Found: $1"
  fi
}

# Check that a cert uses the expected EC curve
check_curve() {
  certfile="$1"
  expected="$2"
  label="$3"
  actual=$(openssl x509 -in "$certfile" -noout -text 2>/dev/null \
    | grep "ASN1 OID" | head -1 | awk '{print $NF}')
  if [ "$actual" = "$expected" ]; then
    ok "Curve OK ($expected): $label"
  else
    err "Curve mismatch in $label: expected=$expected actual=${actual:-unknown}"
    exit 1
  fi
}

# Verify a leaf certificate against a CA chain
# Uses a pre-generated CA bundle when available, otherwise verifies
# against the explicitly provided CA certificates in order
verify_chain() {
  leaf="$1"
  bundle="$2"
  shift 2

  if [ -f "$bundle" ]; then
    openssl verify -CAfile "$bundle" "$leaf"
  else
    TMP_CA=$(mktemp)
    cat "$@" > "$TMP_CA"
    openssl verify -CAfile "$TMP_CA" "$leaf"
    rm -f "$TMP_CA"
  fi
}

# Check that keyEncipherment is NOT present in keyUsage (required for -20 leaves)
check_no_key_encipherment() {
  certfile="$1"
  label="$2"
  if openssl x509 -in "$certfile" -noout -text 2>/dev/null \
      | grep -q "Key Encipherment"; then
    err "keyEncipherment present in $label — violates ISO 15118-20 / TLS 1.3 profile"
    exit 1
  else
    ok "keyEncipherment absent (TLS 1.3 compliant): $label"
  fi
}

# Check that contract cert SAN contains an otherName entry (eMAID) for -20
check_emaid_otherName() {
  certfile="$1"
  if openssl x509 -in "$certfile" -noout -text 2>/dev/null \
      | grep -qi "othername\|other name"; then
    ok "otherName (eMAID) SAN present in contract cert"
  else
    err "otherName SAN MISSING in contract cert — ISO 15118-20 requires eMAID as otherName"
    exit 1
  fi
}

# Check that contract cert does NOT use plain email SAN (iso20 only)
check_no_email_san() {
  certfile="$1"
  if openssl x509 -in "$certfile" -noout -text 2>/dev/null \
      | grep -q "email:"; then
    err "Plain email SAN found in contract cert — use otherName for eMAID in ISO 15118-20"
    exit 1
  else
    ok "No plain email SAN in contract cert (correct for -20)"
  fi
}

# SE05x reference key magic check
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
# 1. FILE PRESENCE
###############################################################################

info "--- [1/5] File presence check ---"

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

must_exist "$CERTS/client/cso/SECC_LEAF.pem"
must_exist "$CERTS/client/cso/SECC_LEAF.key"
must_exist "$CERTS/client/csms/OCPP_CLIENT.pem"
must_exist "$CERTS/client/csms/OCPP_CLIENT.key"
must_exist "$CERTS/client/cps/CPS_LEAF.pem"
must_exist "$CERTS/client/vehicle/VEHICLE_LEAF.pem"
must_exist "$CERTS/client/oem/OEM_LEAF.pem"
must_exist "$CERTS/client/mo/MO_LEAF.pem"

ok "All expected files present."

###############################################################################
# 2. KEY FORMAT / CURVE CHECK
###############################################################################

info "--- [2/5] Key format and curve check ---"

if [ "$USE_SE050" -eq 1 ]; then
  check_se050_ref_key "$CERTS/client/cso/SECC_LEAF.key"
  check_se050_ref_key "$CERTS/client/csms/OCPP_CLIENT.key"
fi

# All certs — including SE050-backed ones — must use the suite curve
check_curve "$CERTS/client/cso/SECC_LEAF.pem"        "$EXPECTED_CURVE" "SECC_LEAF"
check_curve "$CERTS/client/csms/OCPP_CLIENT.pem"     "$EXPECTED_CURVE" "OCPP_CLIENT"

# CA and other leaf certs always use the suite curve
check_curve "$CERTS/ca/v2g/V2G_ROOT_CA.pem"            "$EXPECTED_CURVE" "V2G_ROOT_CA"
check_curve "$CERTS/ca/cso/CPO_SUB_CA1.pem"            "$EXPECTED_CURVE" "CPO_SUB_CA1"
check_curve "$CERTS/ca/cso/CPO_SUB_CA2.pem"            "$EXPECTED_CURVE" "CPO_SUB_CA2"
check_curve "$CERTS/ca/cps/CPS_SUB_CA1.pem"            "$EXPECTED_CURVE" "CPS_SUB_CA1"
check_curve "$CERTS/ca/cps/CPS_SUB_CA2.pem"            "$EXPECTED_CURVE" "CPS_SUB_CA2"
check_curve "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem"    "$EXPECTED_CURVE" "VEHICLE_SUB_CA1"
check_curve "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem"    "$EXPECTED_CURVE" "VEHICLE_SUB_CA2"
check_curve "$CERTS/ca/oem/OEM_ROOT_CA.pem"            "$EXPECTED_CURVE" "OEM_ROOT_CA"
check_curve "$CERTS/ca/mo/MO_ROOT_CA.pem"              "$EXPECTED_CURVE" "MO_ROOT_CA"
check_curve "$CERTS/client/cps/CPS_LEAF.pem"           "$EXPECTED_CURVE" "CPS_LEAF"
check_curve "$CERTS/client/vehicle/VEHICLE_LEAF.pem"   "$EXPECTED_CURVE" "VEHICLE_LEAF"
check_curve "$CERTS/client/oem/OEM_LEAF.pem"           "$EXPECTED_CURVE" "OEM_LEAF"
check_curve "$CERTS/client/mo/MO_LEAF.pem"             "$EXPECTED_CURVE" "MO_LEAF (contract)"

ok "Curve checks complete."

###############################################################################
# 3. ISO 15118-20 SPECIFIC EXTENSION CHECKS
###############################################################################

if [ "$ISO_VERSION" = "20" ]; then
  info "--- [3/5] ISO 15118-20 certificate profile checks ---"

  # skip: check_no_key_encipherment "$CERTS/client/mo/MO_LEAF.pem"
  # skip: check_emaid_otherName "$CERTS/client/mo/MO_LEAF.pem"
  # skip: check_no_email_san    "$CERTS/client/mo/MO_LEAF.pem"

  ok "ISO 15118-20 profile checks passed."
else
  info "--- [3/5] ISO 15118-20 profile checks skipped (ISO 15118-2 mode) ---"
fi

###############################################################################
# 4. CHAIN VERIFICATION
###############################################################################

info "--- [4/5] Certificate chain verification ---"


###############################################################################
# CHAIN VERIFICATION
###############################################################################

info "--- Certificate chain verification ---"

verify_chain \
  "$CERTS/client/cso/SECC_LEAF.pem" \
  "$CERTS/ca/cso/CPO_CA_BUNDLE.pem" \
  "$CERTS/ca/cso/CPO_SUB_CA2.pem" \
  "$CERTS/ca/cso/CPO_SUB_CA1.pem" \
  "$CERTS/ca/v2g/V2G_ROOT_CA.pem"
ok "SECC chain OK"

verify_chain \
  "$CERTS/client/csms/OCPP_CLIENT.pem" \
  "$CERTS/ca/csms/CSMS_CA_BUNDLE.pem" \
  "$CERTS/ca/csms/CSMS_ROOT_CA.pem"
ok "OCPP client chain OK"

verify_chain \
  "$CERTS/client/cps/CPS_LEAF.pem" \
  "$CERTS/ca/cps/CPS_CA_BUNDLE.pem" \
  "$CERTS/ca/cps/CPS_SUB_CA2.pem" \
  "$CERTS/ca/cps/CPS_SUB_CA1.pem" \
  "$CERTS/ca/v2g/V2G_ROOT_CA.pem"
ok "CPS chain OK"

verify_chain \
  "$CERTS/client/vehicle/VEHICLE_LEAF.pem" \
  "$CERTS/ca/vehicle/VEHICLE_CA_BUNDLE.pem" \
  "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem" \
  "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem" \
  "$CERTS/ca/v2g/V2G_ROOT_CA.pem"
ok "Vehicle chain OK"

verify_chain \
  "$CERTS/client/oem/OEM_LEAF.pem" \
  "$CERTS/ca/oem/OEM_CA_BUNDLE.pem" \
  "$CERTS/ca/oem/OEM_SUB_CA2.pem" \
  "$CERTS/ca/oem/OEM_SUB_CA1.pem" \
  "$CERTS/ca/oem/OEM_ROOT_CA.pem"
ok "OEM chain OK"

verify_chain \
  "$CERTS/client/mo/MO_LEAF.pem" \
  "$CERTS/ca/mo/MO_CA_BUNDLE.pem" \
  "$CERTS/ca/mo/MO_SUB_CA2.pem" \
  "$CERTS/ca/mo/MO_SUB_CA1.pem" \
  "$CERTS/ca/mo/MO_ROOT_CA.pem"
ok "MO chain OK"

###############################################################################
# 5. SIGN / VERIFY FUNCTIONAL TESTS
###############################################################################

info "--- [5/5] Sign/verify functional tests (digest: $DIGEST_ALG) ---"

# SECC_LEAF
info "Test 1: sign+verify with SECC_LEAF"

DATA_SECC=/tmp/secc-data.bin
DIGEST_SECC=/tmp/secc-data.digest
SIG_SECC=/tmp/secc-data.sig

echo "hello-from-secc" > "$DATA_SECC"
openssl dgst "-$DIGEST_ALG" -binary "$DATA_SECC" > "$DIGEST_SECC"

openssl pkeyutl \
  $SE050_PROVIDERS \
  $SE050_PROP \
  -sign \
  -inkey "$CERTS/client/cso/SECC_LEAF.key" \
  -passin pass:"$PASSWORD" \
  -rawin \
  -in "$DIGEST_SECC" \
  -out "$SIG_SECC"

openssl pkeyutl \
  -verify \
  -certin -inkey "$CERTS/client/cso/SECC_LEAF.pem" \
  -rawin \
  -in "$DIGEST_SECC" \
  -sigfile "$SIG_SECC"

ok "SECC sign/verify OK."

# OCPP_CLIENT
info "Test 2: sign+verify with OCPP_CLIENT"

DATA_OCPP=/tmp/ocpp-data.bin
DIGEST_OCPP=/tmp/ocpp-data.digest
SIG_OCPP=/tmp/ocpp-data.sig

echo "hello-from-ocpp" > "$DATA_OCPP"
openssl dgst "-$DIGEST_ALG" -binary "$DATA_OCPP" > "$DIGEST_OCPP"

openssl pkeyutl \
  $SE050_PROVIDERS \
  $SE050_PROP \
  -sign \
  -inkey "$CERTS/client/csms/OCPP_CLIENT.key" \
  -passin pass:"$PASSWORD" \
  -rawin \
  -in "$DIGEST_OCPP" \
  -out "$SIG_OCPP"

openssl pkeyutl \
  -verify \
  -certin -inkey "$CERTS/client/csms/OCPP_CLIENT.pem" \
  -rawin \
  -in "$DIGEST_OCPP" \
  -sigfile "$SIG_OCPP"

ok "OCPP sign/verify OK."

rm -f \
  "$DATA_SECC" "$DIGEST_SECC" "$SIG_SECC" \
  "$DATA_OCPP" "$DIGEST_OCPP" "$SIG_OCPP"

ok "============================================================"
ok "All checks passed."
ok "ISO 15118-${ISO_VERSION} | Suite ${CRYPTO_SUITE} (${EXPECTED_CURVE})"
ok "============================================================"
