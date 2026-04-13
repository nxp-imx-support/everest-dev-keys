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
# - Production guidance:
#   * Do NOT store root/CA private keys on filesystem. Use an HSM, secure KMS,
#     or a dedicated offline signing process.
#   * For SE05x-backed device keys: device generates keypair inside SE05x,
#     creates a CSR (private key never leaves SE), CSR is sent to offline CA
#     infrastructure, certificate is returned and installed on device.
#
# By using this script you acknowledge you understand it is for dev/test only.
###############################################################################


###############################################################################
# ISO 15118 / EVerest PKI hierarchy
#
# Supports two ISO versions selectable at runtime:
#
#   --iso-version 2   (default) : ISO 15118-2
#     - Curve: P-256, Hash: SHA-256, TLS 1.2
#     - Config dir: openssl/iso2/
#
#   --iso-version 20            : ISO 15118-20
#     - Suite 1 (default): P-256 / SHA-256
#     - Suite 2 (--suite 2): P-521 / SHA-512
#     - TLS 1.3 mandatory (enforced by application, not this script)
#     - Config dir: openssl/iso20/
#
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

OUT=./
USE_SE050=0
REGEN_ALL=0
PASSWORD="123456"
ISO_VERSION=2
CRYPTO_SUITE=1
SE05X_SECC_KEY_REF="0xEF000000"
SE05X_OCPP_KEY_REF="0xEE000000"

###############################################################################
# ARG PARSING
###############################################################################

while [ $# -gt 0 ]; do
  case "$1" in
    -s|--se050)
      USE_SE050=1 ;;
    -o|--out)
      shift; OUT="$1" ;;
    -r|--regen)
      REGEN_ALL=1 ;;
    -p|--password)
      shift; PASSWORD="$1" ;;
    --iso-2)
      ISO_VERSION=2 ;;
    --iso-20|--iso20)
      ISO_VERSION=20 ;;
    --iso-version)
      shift; ISO_VERSION="$1" ;;
    --suite)
      shift; CRYPTO_SUITE="$1" ;;
    --secc-ref)
      shift; SE05X_SECC_KEY_REF="$1" ;;
    --ocpp-ref)
      shift; SE05X_OCPP_KEY_REF="$1" ;;
    -h|--help)
      echo "Usage: $0 [options]"
      echo ""
      echo "  -r, --regen                Regenerate full PKI tree"
      echo "  -s, --se050                Use SE050 provider for SECC and OCPP client keys"
      echo "  -p, --password <PWD>       Set key password (default: 123456)"
      echo "  -o, --out <DIR>            Output directory for generated PKI (default: ./)"
      echo ""
      echo "  ISO version selection (default: --iso-2):"
      echo "      --iso-2                ISO 15118-2  [default]"
      echo "      --iso-20               ISO 15118-20"
      echo "      --iso-version <VER>    Explicit: 2 or 20"
      echo ""
      echo "  Crypto suite (ISO 15118-20 only, ignored with --iso-2):"
      echo "      --suite 1              P-256 / SHA-256  [default]"
      echo "      --suite 2              P-521 / SHA-512"
      echo ""
      echo "  SE050 key references:"
      echo "      --secc-ref <HEX>       SE050 SECC key reference (default: 0xEF000000)"
      echo "      --ocpp-ref <HEX>       SE050 OCPP key reference (default: 0xEE000000)"
      echo ""
      echo "Examples:"
      echo "  $0 -r                          # ISO 15118-2, full regen (default)"
      echo "  $0 -r --iso-20                 # ISO 15118-20 Suite 1, full regen"
      echo "  $0 -r --iso-20 --suite 2       # ISO 15118-20 Suite 2 (P-521), full regen"
      echo "  $0 --se050 --iso-20            # Renew SE05x leaf certs under -20 PKI"
      echo "  $0 --se050 --iso-20 --suite 2  # SE050 P-521 leaf certs under -20 PKI"
      exit 0 ;;
    *)
      err "Unknown option: $1"; exit 1 ;;
  esac
  shift
done

###############################################################################
# VALIDATE ARGS
###############################################################################

if [ "$REGEN_ALL" -eq 0 ] && [ "$USE_SE050" -eq 0 ]; then
  info "No --regen or --se050 provided; nothing to do."
  exit 0
fi

case "$ISO_VERSION" in
  2|20) ;;
  *) err "Invalid --iso-version '$ISO_VERSION'. Must be 2 or 20."; exit 1 ;;
esac

case "$CRYPTO_SUITE" in
  1|2) ;;
  *) err "Invalid --suite '$CRYPTO_SUITE'. Must be 1 or 2."; exit 1 ;;
esac

if [ "$CRYPTO_SUITE" = "2" ] && [ "$ISO_VERSION" != "20" ]; then
  warn "Crypto Suite 2 (P-521/SHA-512) requires --iso20. Falling back to Suite 1."
  CRYPTO_SUITE=1
fi

###############################################################################
# GLOBAL CONFIG (derived from validated args)
###############################################################################

VALIDITY_V2G_ROOT_CERT=3650

VALIDITY_CPO_SUBCA1_CERT=3650
VALIDITY_CPO_SUBCA2_CERT=3650
VALIDITY_SECC_LEAF_CERT=3650

VALIDITY_CPS_SUBCA1_CERT=3650
VALIDITY_CPS_SUBCA2_CERT=3650
VALIDITY_CPS_LEAF_CERT=3650

VALIDITY_VEHICLE_SUBCA1_CERT=3650
VALIDITY_VEHICLE_SUBCA2_CERT=3650
VALIDITY_VEHICLE_LEAF_CERT=3650

VALIDITY_OEM_ROOT_CERT=3650
VALIDITY_OEM_SUBCA1_CERT=3650
VALIDITY_OEM_SUBCA2_CERT=3650
VALIDITY_OEM_LEAF_CERT=3650

VALIDITY_MO_ROOT_CERT=3650
VALIDITY_MO_SUBCA1_CERT=3650
VALIDITY_MO_SUBCA2_CERT=3650

# NOTE: ISO 15118-20 recommends short-lived contract certs in production.
# This dev PKI uses 3650 days for lab convenience only.
VALIDITY_CONTRACT_LEAF_CERT=3650

VALIDITY_OCPP_CLIENT_CERT=3650
VALIDITY_OCPP_SERVER_CERT=3650
VALIDITY_OCPP_CA_CERT=3650

# ---------------------------------------------------------------------------
# Crypto parameters — set from ISO version + suite
# ---------------------------------------------------------------------------
if [ "$CRYPTO_SUITE" = "2" ]; then
  # ISO 15118-20 Crypto Suite 2
  EC_CURVE=secp521r1
  SHA=-sha512
  SYMMETRIC_CIPHER=-aes-256-cbc
  SYMMETRIC_CIPHER_PKCS12=-aes256
else
  # ISO 15118-2 and ISO 15118-20 Crypto Suite 1
  EC_CURVE=prime256v1
  SHA=-sha256
  SYMMETRIC_CIPHER=-aes-128-cbc
  SYMMETRIC_CIPHER_PKCS12=-aes128
fi

SCRIPT_DIR="$(dirname "$(realpath "$0")")"

# ---------------------------------------------------------------------------
# Config directory — iso2 uses openssl/, iso20 uses openssl/iso20/
# ---------------------------------------------------------------------------
if [ "$ISO_VERSION" = "20" ]; then
  CONFIG_DIR="$SCRIPT_DIR/openssl/iso20"
else
  CONFIG_DIR="$SCRIPT_DIR/openssl/iso2"
fi

if [ ! -d "$CONFIG_DIR" ]; then
  err "Config directory not found: $CONFIG_DIR"
  exit 1
fi

SE05X_CSR_DIR="$OUT/se05x-csrs/iso${ISO_VERSION}"
mkdir -p "$SE05X_CSR_DIR"

info "============================================================"
info "ISO 15118-${ISO_VERSION} | Crypto Suite ${CRYPTO_SUITE} (${EC_CURVE} / ${SHA})"
info "Password: $PASSWORD"
info "SE050 mode: $USE_SE050 | Full regen: $REGEN_ALL"
info "SECC_REF=$SE05X_SECC_KEY_REF | OCPP_REF=$SE05X_OCPP_KEY_REF"
info "Config dir: $CONFIG_DIR"
info "Output directory: $OUT"
info "============================================================"

###############################################################################
# SE050 provider check (only if used)
###############################################################################
if [ "$USE_SE050" -eq 1 ]; then
  export EX_SSS_BOOT_SSS_PORT=/dev/i2c-0:0x48
  info "Probing SE05x provider..."
  if ! openssl list -providers -provider /usr/lib/libsssProvider.so -provider default 2>/tmp/ossl-prov.log | grep -q "NXP Provider"; then
    err "SE05x provider NOT loaded – SE050 mode requested but unavailable!"
    cat /tmp/ossl-prov.log | sed 's/^/    /'
    exit 1
  fi
fi

###############################################################################
# SE050 key generation commands
###############################################################################

PROP=""

if [ "$USE_SE050" -eq 1 ]; then
  info "SE050 provider enabled"
  PROVIDERS="-provider /usr/lib/libsssProvider.so -provider default"

  SECC_KEY_CMD() {
    openssl ecparam $PROVIDERS -name "$EC_CURVE":"$SE05X_SECC_KEY_REF" -genkey -out "$1"
  }

  OCPP_KEY_CMD() {
    openssl ecparam $PROVIDERS -name "$EC_CURVE":"$SE05X_OCPP_KEY_REF" -genkey -out "$1"
  }

else
  info "Software-only mode"
  PROVIDERS="-provider default"

  SECC_KEY_CMD() {
    openssl ecparam -genkey -name "$EC_CURVE" \
      | openssl ec $SYMMETRIC_CIPHER -passout pass:"$PASSWORD" -out "$1"
  }

  OCPP_KEY_CMD() {
    openssl ecparam -genkey -name "$EC_CURVE" \
      | openssl ec $SYMMETRIC_CIPHER -passout pass:"$PASSWORD" -out "$1"
  }

fi

###############################################################################
# DIRECTORIES
###############################################################################

CERTS="$OUT/certs/iso${ISO_VERSION}"
CSRS="$OUT/csrs/iso${ISO_VERSION}"

mkdir -p "$CERTS" "$CSRS"

mkdir -p \
  "$CERTS/ca/v2g" \
  "$CERTS/ca/csms" \
  "$CERTS/ca/cso" \
  "$CERTS/ca/cps" \
  "$CERTS/ca/vehicle" \
  "$CERTS/ca/oem" \
  "$CERTS/ca/mo" \
  "$CERTS/ca/mf"

mkdir -p \
  "$CERTS/client/cso" \
  "$CERTS/client/cps" \
  "$CERTS/client/csms" \
  "$CERTS/client/vehicle" \
  "$CERTS/client/oem" \
  "$CERTS/client/mo" \
  "$CERTS/client/v2g" \
  "$CERTS/client/mf"

###############################################################################
# V2G ROOT CA
###############################################################################

if [ "$REGEN_ALL" -eq 1 ]; then
info "Creating V2G root CA (software)"
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/v2g/V2G_ROOT_CA.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/v2g/V2G_ROOT_CA.key" \
  -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/v2gRootCACert.cnf" \
  -out "$CSRS/V2G_ROOT_CA.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/V2G_ROOT_CA.csr" \
  -extfile "$CONFIG_DIR/v2gRootCACert.cnf" -extensions ext \
  -signkey "$CERTS/client/v2g/V2G_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 10000 \
  -out "$CERTS/ca/v2g/V2G_ROOT_CA.pem" -days $VALIDITY_V2G_ROOT_CERT

###############################################################################
#  MF ROOT CA
###############################################################################

info "Creating MF root CA (software)"
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/mf/MF_ROOT_CA.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/mf/MF_ROOT_CA.key" \
  -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/mfRootCACert.cnf" \
  -out "$CSRS/MF_ROOT_CA.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/MF_ROOT_CA.csr" \
  -extfile "$CONFIG_DIR/mfRootCACert.cnf" -extensions ext \
  -signkey "$CERTS/client/mf/MF_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 11000 \
  -out "$CERTS/ca/mf/MF_ROOT_CA.pem" \
  -days 3650

###############################################################################
#  CPO chain
###############################################################################

info "Creating CPO_SUB_CA1 (signed by V2G root)"
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/cso/CPO_SUB_CA1.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/cso/CPO_SUB_CA1.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/cpoSubCA1Cert.cnf" \
  -out "$CSRS/CPO_SUB_CA1.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/CPO_SUB_CA1.csr" \
  -extfile "$CONFIG_DIR/cpoSubCA1Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/v2g/V2G_ROOT_CA.pem" \
  -CAkey "$CERTS/client/v2g/V2G_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 10001 \
  -out "$CERTS/ca/cso/CPO_SUB_CA1.pem" -days $VALIDITY_CPO_SUBCA1_CERT

info "Creating CPO_SUB_CA2 (signed by CPO_SUB_CA1)"
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/cso/CPO_SUB_CA2.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/cso/CPO_SUB_CA2.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/cpoSubCA2Cert.cnf" \
  -out "$CSRS/CPO_SUB_CA2.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/CPO_SUB_CA2.csr" \
  -extfile "$CONFIG_DIR/cpoSubCA2Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/cso/CPO_SUB_CA1.pem" \
  -CAkey "$CERTS/client/cso/CPO_SUB_CA1.key" -passin pass:$PASSWORD \
  -set_serial 10002 \
  -out "$CERTS/ca/cso/CPO_SUB_CA2.pem" -days $VALIDITY_CPO_SUBCA2_CERT

fi  # end REGEN_ALL

###############################################################################
#  SECC leaf (SE05x or SW)
###############################################################################

info "Creating SECC key -> certs/client/cso/SECC_LEAF.key"
SECC_KEY_CMD "$CERTS/client/cso/SECC_LEAF.key"
cp "$CERTS/client/cso/SECC_LEAF.key" "$SE05X_CSR_DIR/SECC_SE05X.key" || true

info "Creating SECC CSR using $CONFIG_DIR/seccLeafReq.cnf ..."
openssl req -new \
  $SHA \
  $PROVIDERS $PROP \
  -key "$CERTS/client/cso/SECC_LEAF.key" \
  -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/seccLeafReq.cnf" \
  -out "$SE05X_CSR_DIR/SECC_SE05X.csr"

info "Signing SECC CSR with CPO_SUB_CA2 ..."
openssl x509 -req \
  $SHA \
  -in "$SE05X_CSR_DIR/SECC_SE05X.csr" \
  -extfile "$CONFIG_DIR/seccLeafCert.cnf" -extensions ext \
  -CA "$CERTS/ca/cso/CPO_SUB_CA2.pem" \
  -CAkey "$CERTS/client/cso/CPO_SUB_CA2.key" -passin pass:$PASSWORD \
  -set_serial 10003 \
  -days $VALIDITY_SECC_LEAF_CERT \
  -out "$CERTS/client/cso/SECC_LEAF.pem"

cat \
  "$CERTS/client/cso/SECC_LEAF.pem" \
  "$CERTS/ca/cso/CPO_SUB_CA2.pem" \
  "$CERTS/ca/cso/CPO_SUB_CA1.pem" \
  "$CERTS/ca/v2g/V2G_ROOT_CA.pem" \
  > "$CERTS/client/cso/CPO_CERT_CHAIN.pem"

###############################################################################
#  CPS chain
###############################################################################

if [ "$REGEN_ALL" -eq 1 ]; then
info "Creating CPS chain"
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/cps/CPS_SUB_CA1.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/cps/CPS_SUB_CA1.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/cpsSubCA1Cert.cnf" \
  -out "$CSRS/CPS_SUB_CA1.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/CPS_SUB_CA1.csr" \
  -extfile "$CONFIG_DIR/cpsSubCA1Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/v2g/V2G_ROOT_CA.pem" \
  -CAkey "$CERTS/client/v2g/V2G_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 10004 \
  -out "$CERTS/ca/cps/CPS_SUB_CA1.pem" -days $VALIDITY_CPS_SUBCA1_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/cps/CPS_SUB_CA2.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/cps/CPS_SUB_CA2.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/cpsSubCA2Cert.cnf" \
  -out "$CSRS/CPS_SUB_CA2.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/CPS_SUB_CA2.csr" \
  -extfile "$CONFIG_DIR/cpsSubCA2Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/cps/CPS_SUB_CA1.pem" \
  -CAkey "$CERTS/client/cps/CPS_SUB_CA1.key" -passin pass:$PASSWORD \
  -set_serial 10005 \
  -out "$CERTS/ca/cps/CPS_SUB_CA2.pem" -days $VALIDITY_CPS_SUBCA2_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/cps/CPS_LEAF.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/cps/CPS_LEAF.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/cpsLeafCert.cnf" \
  -out "$CSRS/CPS_LEAF.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/CPS_LEAF.csr" \
  -extfile "$CONFIG_DIR/cpsLeafCert.cnf" -extensions ext \
  -CA "$CERTS/ca/cps/CPS_SUB_CA2.pem" \
  -CAkey "$CERTS/client/cps/CPS_SUB_CA2.key" -passin pass:$PASSWORD \
  -set_serial 10006 \
  -out "$CERTS/client/cps/CPS_LEAF.pem" -days $VALIDITY_CPS_LEAF_CERT

cat "$CERTS/ca/cps/CPS_SUB_CA2.pem" "$CERTS/ca/cps/CPS_SUB_CA1.pem" \
  > "$CERTS/ca/cps/INTERMEDIATE_CPS_CA_CERTS.pem"
fi

###############################################################################
#  Vehicle chain
###############################################################################

if [ "$REGEN_ALL" -eq 1 ]; then
info "Creating vehicle chain"
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/vehicle/VEHICLE_SUB_CA1.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/vehicle/VEHICLE_SUB_CA1.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/vehicleSubCA1Cert.cnf" \
  -out "$CSRS/VEHICLE_SUB_CA1.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/VEHICLE_SUB_CA1.csr" \
  -extfile "$CONFIG_DIR/vehicleSubCA1Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/v2g/V2G_ROOT_CA.pem" \
  -CAkey "$CERTS/client/v2g/V2G_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 10007 \
  -out "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem" -days $VALIDITY_VEHICLE_SUBCA1_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/vehicle/VEHICLE_SUB_CA2.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/vehicle/VEHICLE_SUB_CA2.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/vehicleSubCA2Cert.cnf" \
  -out "$CSRS/VEHICLE_SUB_CA2.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/VEHICLE_SUB_CA2.csr" \
  -extfile "$CONFIG_DIR/vehicleSubCA2Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem" \
  -CAkey "$CERTS/client/vehicle/VEHICLE_SUB_CA1.key" -passin pass:$PASSWORD \
  -set_serial 10008 \
  -out "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem" -days $VALIDITY_VEHICLE_SUBCA2_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/vehicle/VEHICLE_LEAF.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/vehicle/VEHICLE_LEAF.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/vehicleLeafCert.cnf" \
  -out "$CSRS/VEHICLE_LEAF.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/VEHICLE_LEAF.csr" \
  -extfile "$CONFIG_DIR/vehicleLeafCert.cnf" -extensions ext \
  -CA "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem" \
  -CAkey "$CERTS/client/vehicle/VEHICLE_SUB_CA2.key" -passin pass:$PASSWORD \
  -set_serial 10009 \
  -out "$CERTS/client/vehicle/VEHICLE_LEAF.pem" -days $VALIDITY_VEHICLE_LEAF_CERT

cat \
  "$CERTS/client/vehicle/VEHICLE_LEAF.pem" \
  "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem" \
  "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem" \
  "$CERTS/ca/v2g/V2G_ROOT_CA.pem" \
  > "$CERTS/client/vehicle/VEHICLE_CERT_CHAIN.pem"
fi

###############################################################################
#  OEM chain
###############################################################################

if [ "$REGEN_ALL" -eq 1 ]; then
info "Creating OEM chain"
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/oem/OEM_ROOT_CA.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/oem/OEM_ROOT_CA.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/oemRootCACert.cnf" \
  -out "$CSRS/OEM_ROOT_CA.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/OEM_ROOT_CA.csr" \
  -extfile "$CONFIG_DIR/oemRootCACert.cnf" -extensions ext \
  -signkey "$CERTS/client/oem/OEM_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 10010 \
  -out "$CERTS/ca/oem/OEM_ROOT_CA.pem" -days $VALIDITY_OEM_ROOT_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/oem/OEM_SUB_CA1.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/oem/OEM_SUB_CA1.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/oemSubCA1Cert.cnf" \
  -out "$CSRS/OEM_SUB_CA1.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/OEM_SUB_CA1.csr" \
  -extfile "$CONFIG_DIR/oemSubCA1Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/oem/OEM_ROOT_CA.pem" \
  -CAkey "$CERTS/client/oem/OEM_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 10011 \
  -out "$CERTS/ca/oem/OEM_SUB_CA1.pem" -days $VALIDITY_OEM_SUBCA1_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/oem/OEM_SUB_CA2.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/oem/OEM_SUB_CA2.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/oemSubCA2Cert.cnf" \
  -out "$CSRS/OEM_SUB_CA2.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/OEM_SUB_CA2.csr" \
  -extfile "$CONFIG_DIR/oemSubCA2Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/oem/OEM_SUB_CA1.pem" \
  -CAkey "$CERTS/client/oem/OEM_SUB_CA1.key" -passin pass:$PASSWORD \
  -set_serial 10012 \
  -out "$CERTS/ca/oem/OEM_SUB_CA2.pem" -days $VALIDITY_OEM_SUBCA2_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/oem/OEM_LEAF.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/oem/OEM_LEAF.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/oemLeafCert.cnf" \
  -out "$CSRS/OEM_LEAF.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/OEM_LEAF.csr" \
  -extfile "$CONFIG_DIR/oemLeafCert.cnf" -extensions ext \
  -CA "$CERTS/ca/oem/OEM_SUB_CA2.pem" \
  -CAkey "$CERTS/client/oem/OEM_SUB_CA2.key" -passin pass:$PASSWORD \
  -set_serial 10013 \
  -out "$CERTS/client/oem/OEM_LEAF.pem" -days $VALIDITY_OEM_LEAF_CERT

cat \
  "$CERTS/client/oem/OEM_LEAF.pem" \
  "$CERTS/ca/oem/OEM_SUB_CA2.pem" \
  "$CERTS/ca/oem/OEM_SUB_CA1.pem" \
  "$CERTS/ca/oem/OEM_ROOT_CA.pem" \
  > "$CERTS/ca/oem/OEM_CERT_CHAIN.pem"
fi

###############################################################################
#  MO chain
###############################################################################

if [ "$REGEN_ALL" -eq 1 ]; then
info "Creating MO chain"
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/mo/MO_ROOT_CA.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/mo/MO_ROOT_CA.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/moRootCACert.cnf" \
  -out "$CSRS/MO_ROOT_CA.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/MO_ROOT_CA.csr" \
  -extfile "$CONFIG_DIR/moRootCACert.cnf" -extensions ext \
  -signkey "$CERTS/client/mo/MO_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 10014 \
  -out "$CERTS/ca/mo/MO_ROOT_CA.pem" -days $VALIDITY_MO_ROOT_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/mo/MO_SUB_CA1.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/mo/MO_SUB_CA1.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/moSubCA1Cert.cnf" \
  -out "$CSRS/MO_SUB_CA1.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/MO_SUB_CA1.csr" \
  -extfile "$CONFIG_DIR/moSubCA1Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/mo/MO_ROOT_CA.pem" \
  -CAkey "$CERTS/client/mo/MO_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 10015 \
  -out "$CERTS/ca/mo/MO_SUB_CA1.pem" -days $VALIDITY_MO_SUBCA1_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/mo/MO_SUB_CA2.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/mo/MO_SUB_CA2.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/moSubCA2Cert.cnf" \
  -out "$CSRS/MO_SUB_CA2.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/MO_SUB_CA2.csr" \
  -extfile "$CONFIG_DIR/moSubCA2Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/mo/MO_SUB_CA1.pem" \
  -CAkey "$CERTS/client/mo/MO_SUB_CA1.key" -passin pass:$PASSWORD \
  -set_serial 10016 \
  -out "$CERTS/ca/mo/MO_SUB_CA2.pem" -days $VALIDITY_MO_SUBCA2_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/mo/MO_LEAF.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/mo/MO_LEAF.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/contractLeafCert.cnf" \
  -out "$CSRS/MO_LEAFCert.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/MO_LEAFCert.csr" \
  -extfile "$CONFIG_DIR/contractLeafCert.cnf" -extensions ext \
  -CA "$CERTS/ca/mo/MO_SUB_CA2.pem" \
  -CAkey "$CERTS/client/mo/MO_SUB_CA2.key" -passin pass:$PASSWORD \
  -set_serial 10017 \
  -out "$CERTS/client/mo/MO_LEAF.pem" -days $VALIDITY_CONTRACT_LEAF_CERT

cat "$CERTS/ca/mo/MO_SUB_CA2.pem" "$CERTS/ca/mo/MO_SUB_CA1.pem" \
  > "$CERTS/ca/mo/INTERMEDIATE_MO_CA_CERTS.pem"
fi

###############################################################################
#  CSMS / OCPP CA and server
###############################################################################

if [ "$REGEN_ALL" -eq 1 ]; then
info "Creating CSMS (OCPP) CA (software) ..."
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/csms/CSMS_ROOT_CA.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/csms/CSMS_ROOT_CA.key" \
  -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/ocppRootCACert.cnf" \
  -out "$CSRS/CSMS_ROOT_CA.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/CSMS_ROOT_CA.csr" \
  -extfile "$CONFIG_DIR/ocppRootCACert.cnf" -extensions ext \
  -signkey "$CERTS/client/csms/CSMS_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 20000 \
  -days $VALIDITY_OCPP_CA_CERT \
  -out "$CERTS/ca/csms/CSMS_ROOT_CA.pem"

info "Generating OCPP Server key and certificate (software)..."
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/csms/OCPP_SERVER.key"

openssl req -new \
  $SHA \
  -key "$CERTS/client/csms/OCPP_SERVER.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/ocppServerReq.cnf" \
  -out "$CSRS/OCPP_SERVER.csr"

openssl x509 -req \
  $SHA \
  -in "$CSRS/OCPP_SERVER.csr" \
  -extfile "$CONFIG_DIR/ocppServerCert.cnf" -extensions ext \
  -CA "$CERTS/ca/csms/CSMS_ROOT_CA.pem" \
  -CAkey "$CERTS/client/csms/CSMS_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 21000 -days $VALIDITY_OCPP_SERVER_CERT \
  -out "$CERTS/client/csms/OCPP_SERVER.pem"

cat \
  "$CERTS/client/csms/OCPP_SERVER.pem" \
  "$CERTS/ca/csms/CSMS_ROOT_CA.pem" \
  > "$CERTS/client/csms/OCPP_SERVER_CHAIN.pem"
fi

###############################################################################
# CA bundles
###############################################################################

if [ "$REGEN_ALL" -eq 1 ]; then
  info "Creating CA bundles"

  # V2G
  cat "$CERTS/ca/v2g/V2G_ROOT_CA.pem" \
    > "$CERTS/ca/v2g/V2G_CA_BUNDLE.pem"

  # CPO / CSO
  cat \
    "$CERTS/ca/cso/CPO_SUB_CA2.pem" \
    "$CERTS/ca/cso/CPO_SUB_CA1.pem" \
    "$CERTS/ca/v2g/V2G_ROOT_CA.pem" \
    > "$CERTS/ca/cso/CPO_CA_BUNDLE.pem"

  # CPS
  cat \
    "$CERTS/ca/cps/CPS_SUB_CA2.pem" \
    "$CERTS/ca/cps/CPS_SUB_CA1.pem" \
    "$CERTS/ca/v2g/V2G_ROOT_CA.pem" \
    > "$CERTS/ca/cps/CPS_CA_BUNDLE.pem"

  # Vehicle
  cat \
    "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem" \
    "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem" \
    "$CERTS/ca/v2g/V2G_ROOT_CA.pem" \
    > "$CERTS/ca/vehicle/VEHICLE_CA_BUNDLE.pem"

  # OEM
  cat \
    "$CERTS/ca/oem/OEM_SUB_CA2.pem" \
    "$CERTS/ca/oem/OEM_SUB_CA1.pem" \
    "$CERTS/ca/oem/OEM_ROOT_CA.pem" \
    > "$CERTS/ca/oem/OEM_CA_BUNDLE.pem"

  # MO
  cat \
    "$CERTS/ca/mo/MO_SUB_CA2.pem" \
    "$CERTS/ca/mo/MO_SUB_CA1.pem" \
    "$CERTS/ca/mo/MO_ROOT_CA.pem" \
    > "$CERTS/ca/mo/MO_CA_BUNDLE.pem"

  # CSMS
  cat "$CERTS/ca/csms/CSMS_ROOT_CA.pem" \
    > "$CERTS/ca/csms/CSMS_CA_BUNDLE.pem"

  # MF
  cat "$CERTS/ca/mf/MF_ROOT_CA.pem" \
    > "$CERTS/ca/mf/MF_CA_BUNDLE.pem"
fi

###############################################################################
#  OCPP client (SE05x or SW)
###############################################################################

info "Creating OCPP client key -> certs/client/csms/OCPP_CLIENT.key"
OCPP_KEY_CMD "$CERTS/client/csms/OCPP_CLIENT.key"
cp "$CERTS/client/csms/OCPP_CLIENT.key" "$SE05X_CSR_DIR/OCPP_SE05X.key" || true

info "Creating OCPP client CSR via $CONFIG_DIR/ocppClientReq.cnf ..."
openssl req -new \
  $SHA \
  $PROVIDERS $PROP \
  -key "$CERTS/client/csms/OCPP_CLIENT.key" \
  -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/ocppClientReq.cnf" \
  -out "$SE05X_CSR_DIR/OCPP_SE05X.csr"

info "Signing OCPP client CSR with CSMS CA ..."
openssl x509 -req \
  $SHA \
  -in "$SE05X_CSR_DIR/OCPP_SE05X.csr" \
  -CA "$CERTS/ca/csms/CSMS_ROOT_CA.pem" \
  -CAkey "$CERTS/client/csms/CSMS_ROOT_CA.key" -passin pass:$PASSWORD \
  -extfile "$CONFIG_DIR/ocppClientCert.cnf" -extensions ext \
  -set_serial 20001 \
  -days $VALIDITY_OCPP_CLIENT_CERT \
  -out "$CERTS/client/csms/OCPP_CLIENT.pem"

cat \
  "$CERTS/client/csms/OCPP_CLIENT.pem" \
  "$CERTS/ca/csms/CSMS_ROOT_CA.pem" \
  > "$CERTS/client/csms/OCPP_CLIENT_CHAIN.pem"

###############################################################################
# DER CONVERSION
###############################################################################

info "Converting relevant certs to DER"
if [ "$REGEN_ALL" -eq 1 ]; then
openssl x509 -inform PEM -in "$CERTS/ca/v2g/V2G_ROOT_CA.pem"         -outform DER -out "$CERTS/ca/v2g/V2G_ROOT_CA.der"               || true
openssl x509 -inform PEM -in "$CERTS/ca/cps/CPS_SUB_CA1.pem"         -outform DER -out "$CERTS/ca/cps/CPS_SUB_CA1.der"               || true
openssl x509 -inform PEM -in "$CERTS/ca/cps/CPS_SUB_CA2.pem"         -outform DER -out "$CERTS/ca/cps/CPS_SUB_CA2.der"               || true
openssl x509 -inform PEM -in "$CERTS/ca/cso/CPO_SUB_CA1.pem"         -outform DER -out "$CERTS/ca/cso/CPO_SUB_CA1.der"               || true
openssl x509 -inform PEM -in "$CERTS/ca/cso/CPO_SUB_CA2.pem"         -outform DER -out "$CERTS/ca/cso/CPO_SUB_CA2.der"               || true
openssl x509 -inform PEM -in "$CERTS/ca/csms/CSMS_ROOT_CA.pem"       -outform DER -out "$CERTS/ca/csms/CSMS_ROOT_CA.der"             || true
openssl x509 -inform PEM -in "$CERTS/ca/mf/MF_ROOT_CA.pem"           -outform DER -out "$CERTS/ca/mf/MF_ROOT_CA.der"                 || true
openssl x509 -inform PEM -in "$CERTS/ca/mo/MO_ROOT_CA.pem"           -outform DER -out "$CERTS/ca/mo/MO_ROOT_CA.der"                 || true
openssl x509 -inform PEM -in "$CERTS/ca/oem/OEM_ROOT_CA.pem"         -outform DER -out "$CERTS/ca/oem/OEM_ROOT_CA.der"               || true
openssl x509 -inform PEM -in "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem" -outform DER -out "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.der"       || true
openssl x509 -inform PEM -in "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem" -outform DER -out "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.der"       || true
openssl x509 -inform PEM -in "$CERTS/client/csms/OCPP_SERVER.pem"    -outform DER -out "$CERTS/client/csms/OCPP_SERVER.der"          || true
fi

openssl x509 -inform PEM -in "$CERTS/client/cso/SECC_LEAF.pem"       -outform DER -out "$CERTS/client/cso/SECC_LEAF.der"             || true
openssl x509 -inform PEM -in "$CERTS/client/csms/OCPP_CLIENT.pem"    -outform DER -out "$CERTS/client/csms/OCPP_CLIENT.der"          || true

ok "============================================================"
ok "PKI generation done."
ok "ISO 15118-${ISO_VERSION} | Suite ${CRYPTO_SUITE} (${EC_CURVE})"
ok "============================================================"

if [ "$USE_SE050" -eq 1 ]; then
  ok "SE05x-backed identities:"
  ok "    - certs/client/cso/SECC_LEAF.key   (SE05x) -> certs/client/cso/SECC_LEAF.pem"
  ok "    - certs/client/csms/OCPP_CLIENT.key (SE05x) -> certs/client/csms/OCPP_CLIENT.pem"
fi
