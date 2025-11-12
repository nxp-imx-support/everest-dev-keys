#!/bin/sh
set -ex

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
# ISO 15118 / EVerest PKI hierarchy
#
# Legend:
#   [CA]      = Certificate Authority (software key)
#   [SE05x]   = SE05x-backed private key (stored securely in EVSE)
#   [LEAF]    = End-entity (non-CA) certificate
###############################################################################
#
#                                 ┌────────────────────────────┐
#                                 │        MF_ROOT_CA [CA]     │
#                                 └────────────────────────────┘
#                                             │
#                                             │  (optional: signs OEM_ROOT_CA)
#                                             ▼
#                                 ┌────────────────────────────┐
#                                 │       OEM_ROOT_CA [CA]     │
#                                 └────────────────────────────┘
#                                             │
#                                   ┌─────────┴──────────┐
#                                   ▼                    ▼
#                     ┌──────────────────────┐   ┌──────────────────────┐
#                     │   OEM_SUB_CA1 [CA]   │   │   OEM_SUB_CA2 [CA]   │
#                     └──────────────────────┘   └──────────────────────┘
#                                                        │
#                                                        ▼
#                                           ┌───────────────────────────┐
#                                           │     OEM_LEAF [LEAF]       │
#                                           └───────────────────────────┘
#
#
#                     ┌─────────────────────────────────────────────────────┐
#                     │                    V2G_ROOT_CA [CA]                 │
#                     └─────────────────────────────────────────────────────┘
#                       │             │                 │                 │
#                       │             │                 │                 │
#                       ▼             ▼                 ▼                 ▼
#          ┌────────────────┐  ┌────────────────┐  ┌────────────────┐  ┌────────────────┐
#          │ CPO_SUB_CA1    │  │ CPS_SUB_CA1    │  │ VEHICLE_SUB_CA1│  │   MO_ROOT_CA   │
#          │   [CA]         │  │   [CA]         │  │   [CA]         │  │   [CA]         │
#          └────────────────┘  └────────────────┘  └────────────────┘  └────────────────┘
#                │                   │                   │                   │
#                ▼                   ▼                   ▼                   ▼
#     ┌────────────────┐   ┌────────────────┐   ┌────────────────┐   ┌────────────────┐
#     │ CPO_SUB_CA2    │   │ CPS_SUB_CA2    │   │ VEHICLE_SUB_CA2│   │ MO_SUB_CA1     │
#     │   [CA]         │   │   [CA]         │   │   [CA]         │   │   [CA]         │
#     └────────────────┘   └────────────────┘   └────────────────┘   └────────────────┘
#           │                        │                   │                   │
#           ▼                        ▼                   ▼                   ▼
#┌──────────────────────┐ ┌──────────────────┐ ┌──────────────────────┐ ┌──────────────────┐
#│  SECC_LEAF [SE05x]   │ │   CPS_LEAF [LEAF]│ │ VEHICLE_LEAF [LEAF]  │ │ MO_SUB_CA2 [CA]  │
#│  (EVSE / ISO 15118)  │ └──────────────────┘ └──────────────────────┘ └──────────────────┘
#│  key in SE05x        │                                                      │
#└──────────────────────┘                                                      ▼
#                                                              ┌────────────────────────────┐
#                                                              │  MO_CONTRACT_LEAF [LEAF]   │
#                                                              └────────────────────────────┘
#
#
#                               ┌────────────────────────────┐
#                               │  CSMS_ROOT_CA [CA]         │
#                               │  (OCPP backend CA)         │
#                               └────────────────────────────┘
#                                 │                      │  
#                                 ▼                      ▼
#         ┌────────────────────────────┐           ┌────────────────────────────┐
#         │   OCPP_CLIENT [SE05x]      │           │        OCPP_SERVER         │
#         │  (EVSE -> CSMS TLS client) │           │  (EVSE -> CSMS TLS server) │
#         │   key in SE05x             │           │                            │ 
#         └────────────────────────────┘           └────────────────────────────┘ 
#

###############################################################################
# SE05x-backed keys (physically resident in EVSE SE05x):
#   - SECC_LEAF  -> used for ISO 15118 / TLS server authentication
#   - OCPP_CLIENT -> used for OCPP backend mutual TLS client auth
#
# Software-based CAs and leafs (OEM, CPS, MO, Vehicle, etc.) are
# generated by OpenSSL and live in file system.
###############################################################################

###############################################################################
# CLI helpers and argument parsing
###############################################################################

info() { echo "\033[1;34m[*]\033[0m $1"; }
ok()   { echo "\033[1;32m[+]\033[0m $1"; }
warn() { echo "\033[1;33m[!]\033[0m $1"; }
err()  { echo "\033[1;31m[-]\033[0m $1"; }

OUT=./
USE_SE050=0
REGEN_ALL=0
PASSWORD="123456"
SE05X_SECC_KEY_REF="0xEF000000"
SE05X_OCPP_KEY_REF="0xEE000000"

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
    --secc-ref)
      shift; SE05X_SECC_KEY_REF="$1" ;;
    --ocpp-ref)
      shift; SE05X_OCPP_KEY_REF="$1" ;;
    -h|--help)
      echo "Usage: $0 [options]"
      echo "  -r, --regen             Regenerate full PKI tree"
      echo "  -s, --se050             Use SE050 provider for SECC and OCPP client keys"
      echo "  -p, --password <PWD>    Set key password (default: 123456)"
      echo "  -o, --out <DIR>         Output directory for generated PKI (default: ./)"
      echo "      --secc-ref <HEX>    SE050 SECC key reference (default: 0xEF000000)"
      echo "      --ocpp-ref <HEX>    SE050 OCPP key reference (default: 0xEE000000)"
      exit 0 ;;
    *)
      err "Unknown option: $1"; exit 1 ;;
  esac
  shift
done

if [ "$REGEN_ALL" -eq 0 ] && [ "$USE_SE050" -eq 0 ]; then
  info "No --regen or --se050 provided; nothing to do."
  exit 0
fi

info "Password: $PASSWORD"
info "SE050 mode: $USE_SE050 | Full regen: $REGEN_ALL"
info "SECC_REF=$SE05X_SECC_KEY_REF | OCPP_REF=$SE05X_OCPP_KEY_REF"
info "Output directory: $OUT"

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
# PKI FOR ISO 15118 + EVSE WITH SE05x-STORED KEYS
#
# SW CAs:
#   - V2G root
#   - CPO CA1, CA2
#   - CPS CA1, CA2
#   - Vehicle CA1, CA2
#   - OEM root, sub1, sub2, leaf
#   - MO root, sub1, sub2, contract
#   - MF root
#   - CSMS/OCPP CA
#
# SE05x KEYS (EVSE):
#   - SECC_LEAF (TLS server for ISO 15118)
#       -> certs/client/cso/SECC_LEAF.key   (SE05x ref)
#       -> certs/client/cso/SECC_LEAF.pem   (signed by CPO_SUB_CA2)
#   - OCPP_CLIENT (EVSE -> CSMS)
#       -> certs/client/csms/OCPP_CLIENT.key   (SE05x ref)
#       -> certs/client/csms/OCPP_CLIENT.pem   (signed by CSMS_ROOT_CA)
###############################################################################

###############################################################################
# GLOBAL CONFIG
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
VALIDITY_CONTRACT_LEAF_CERT=3650

# OCPP / CSMS local CA
VALIDITY_OCPP_CLIENT_CERT=3650
VALIDITY_OCPP_SERVER_CERT=3650
VALIDITY_OCPP_CA_CERT=3650

SYMMETRIC_CIPHER=-aes-128-cbc
SYMMETRIC_CIPHER_PKCS12=-aes128
SHA=-sha256
EC_CURVE=prime256v1

SCRIPT_DIR="$(dirname "$(realpath "$0")")"
CONFIG_DIR="$SCRIPT_DIR/openssl"

SE05X_CSR_DIR=./se05x-csrs

mkdir -p "$SE05X_CSR_DIR"

if [ "$USE_SE050" -eq 1 ]; then
  info "SE050 provider enabled"
  PROVIDERS="-provider /usr/lib/libsssProvider.so -provider default"
  PROP="-propquery provider=nxp_prov"

  SECC_KEY_CMD() {
    # Generate SE050 EC reference key for SECC
    openssl ecparam $PROVIDERS -name prime256v1:"$SE05X_SECC_KEY_REF" -genkey -out "$1"
  }

  OCPP_KEY_CMD() {
    # Generate SE050 EC reference key for OCPP client
    openssl ecparam $PROVIDERS -name prime256v1:"$SE05X_OCPP_KEY_REF" -genkey -out "$1"
  }

else
  info "Software-only mode"
  PROVIDERS="-provider default"
  PROP=""

  SECC_KEY_CMD() {
    # Generate SW EC key and encrypt with SYMMETRIC_CIPHER + PASSWORD
    openssl ecparam -genkey -name "$EC_CURVE" \
      | openssl ec $SYMMETRIC_CIPHER -passout pass:"$PASSWORD" -out "$1"
  }

  OCPP_KEY_CMD() {
    # Same for OCPP client in SW mode
    openssl ecparam -genkey -name "$EC_CURVE" \
      | openssl ec $SYMMETRIC_CIPHER -passout pass:"$PASSWORD" -out "$1"
  }

fi

###############################################################################
# DIRECTORIES
###############################################################################

mkdir -p "$OUT"/certs "$OUT"/csrs

CERTS="$OUT/certs"
CSRS="$OUT/csrs"

# CA dirs
mkdir -p \
  "$CERTS/ca/v2g" \
  "$CERTS/ca/csms" \
  "$CERTS/ca/cso" \
  "$CERTS/ca/cps" \
  "$CERTS/ca/vehicle" \
  "$CERTS/ca/oem" \
  "$CERTS/ca/mo" \
  "$CERTS/ca/mf"

# client dirs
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
  -key "$CERTS/client/v2g/V2G_ROOT_CA.key" \
  -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/v2gRootCACert.cnf" \
  -out "$CSRS/V2G_ROOT_CA.csr"

openssl x509 -req \
  -in "$CSRS/V2G_ROOT_CA.csr" \
  -extfile "$CONFIG_DIR/v2gRootCACert.cnf" -extensions ext \
  -signkey "$CERTS/client/v2g/V2G_ROOT_CA.key" -passin pass:$PASSWORD \
  $SHA -set_serial 10000 \
  -out "$CERTS/ca/v2g/V2G_ROOT_CA.pem" -days $VALIDITY_V2G_ROOT_CERT

###############################################################################
#  MF ROOT CA
###############################################################################

info "Creating MF root CA (software)"
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/mf/MF_ROOT_CA.key"

openssl req -new \
  -key "$CERTS/client/mf/MF_ROOT_CA.key" \
  -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/mfRootCACert.cnf" \
  -out "$CSRS/MF_ROOT_CA.csr"

openssl x509 -req \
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
  -key "$CERTS/client/cso/CPO_SUB_CA1.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/cpoSubCA1Cert.cnf" \
  -out "$CSRS/CPO_SUB_CA1.csr"

openssl x509 -req \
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
  -key "$CERTS/client/cso/CPO_SUB_CA2.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/cpoSubCA2Cert.cnf" \
  -out "$CSRS/CPO_SUB_CA2.csr"

openssl x509 -req \
  -in "$CSRS/CPO_SUB_CA2.csr" \
  -extfile "$CONFIG_DIR/cpoSubCA2Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/cso/CPO_SUB_CA1.pem" \
  -CAkey "$CERTS/client/cso/CPO_SUB_CA1.key" -passin pass:$PASSWORD \
  -set_serial 10002 \
  -out "$CERTS/ca/cso/CPO_SUB_CA2.pem" -days $VALIDITY_CPO_SUBCA2_CERT

fi

###############################################################################
#  SECC (SE05x or SW/FS)
###############################################################################

info "Creating SECC key -> certs/client/cso/SECC_LEAF.key"
SECC_KEY_CMD "$CERTS/client/cso/SECC_LEAF.key"

# keep copy of key reference/handle if SE050 is used
cp "$CERTS/client/cso/SECC_LEAF.key" "$SE05X_CSR_DIR/SECC_SE05X.key" || true

info "Creating SECC CSR using $CONFIG_DIR/seccLeafReq.cnf ..."
openssl req -new \
  $PROVIDERS $PROP \
  -key "$CERTS/client/cso/SECC_LEAF.key" \
  -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/seccLeafReq.cnf" \
  -out "$SE05X_CSR_DIR/SECC_SE05X.csr"

info "Signing SECC CSR with CPO_SUB_CA2 ..."
openssl x509 -req \
  -in "$SE05X_CSR_DIR/SECC_SE05X.csr" \
  -extfile "$CONFIG_DIR/seccLeafCert.cnf" -extensions ext \
  -CA "$CERTS/ca/cso/CPO_SUB_CA2.pem" \
  -CAkey "$CERTS/client/cso/CPO_SUB_CA2.key" -passin pass:$PASSWORD \
  -set_serial 10003 \
  -days $VALIDITY_SECC_LEAF_CERT \
  -out "$CERTS/client/cso/SECC_LEAF.pem"

# build SECC server chain
cat \
  "$CERTS/client/cso/SECC_LEAF.pem" \
  "$CERTS/ca/cso/CPO_SUB_CA2.pem" \
  "$CERTS/ca/cso/CPO_SUB_CA1.pem" \
  "$CERTS/ca/v2g/V2G_ROOT_CA.pem" \
  > "$CERTS/client/cso/CPO_CERT_CHAIN.pem"


###############################################################################
#  CPS
###############################################################################
if [ "$REGEN_ALL" -eq 1 ]; then
info "Creating CPS chain"
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/cps/CPS_SUB_CA1.key"

openssl req -new \
  -key "$CERTS/client/cps/CPS_SUB_CA1.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/cpsSubCA1Cert.cnf" \
  -out "$CSRS/CPS_SUB_CA1.csr"

openssl x509 -req \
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
  -key "$CERTS/client/cps/CPS_SUB_CA2.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/cpsSubCA2Cert.cnf" \
  -out "$CSRS/CPS_SUB_CA2.csr"

openssl x509 -req \
  -in "$CSRS/CPS_SUB_CA2.csr" \
  -extfile "$CONFIG_DIR/cpsSubCA2Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/cps/CPS_SUB_CA1.pem" \
  -CAkey "$CERTS/client/cps/CPS_SUB_CA1.key" -passin pass:$PASSWORD \
  -set_serial 10005 \
  -out "$CERTS/ca/cps/CPS_SUB_CA2.pem" -days $VALIDITY_CPS_SUBCA2_CERT

# CPS leaf (software)
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/cps/CPS_LEAF.key"

openssl req -new \
  -key "$CERTS/client/cps/CPS_LEAF.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/cpsLeafCert.cnf" \
  -out "$CSRS/CPS_LEAF.csr"

openssl x509 -req \
  -in "$CSRS/CPS_LEAF.csr" \
  -extfile "$CONFIG_DIR/cpsLeafCert.cnf" -extensions ext \
  -CA "$CERTS/ca/cps/CPS_SUB_CA2.pem" \
  -CAkey "$CERTS/client/cps/CPS_SUB_CA2.key" -passin pass:$PASSWORD \
  -set_serial 10006 \
  -out "$CERTS/client/cps/CPS_LEAF.pem" -days $VALIDITY_CPS_LEAF_CERT

cat "$CERTS/ca/cps/CPS_SUB_CA2.pem" "$CERTS/ca/cps/CPS_SUB_CA1.pem" > "$CERTS/ca/cps/INTERMEDIATE_CPS_CA_CERTS.pem"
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
  -key "$CERTS/client/vehicle/VEHICLE_SUB_CA1.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/vehicleSubCA1Cert.cnf" \
  -out "$CSRS/VEHICLE_SUB_CA1.csr"

openssl x509 -req \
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
  -key "$CERTS/client/vehicle/VEHICLE_SUB_CA2.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/vehicleSubCA2Cert.cnf" \
  -out "$CSRS/VEHICLE_SUB_CA2.csr"

openssl x509 -req \
  -in "$CSRS/VEHICLE_SUB_CA2.csr" \
  -extfile "$CONFIG_DIR/vehicleSubCA2Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem" \
  -CAkey "$CERTS/client/vehicle/VEHICLE_SUB_CA1.key" -passin pass:$PASSWORD \
  -set_serial 10008 \
  -out "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem" -days $VALIDITY_VEHICLE_SUBCA2_CERT

# vehicle leaf (SW, lives in vehicle)
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/vehicle/VEHICLE_LEAF.key"

openssl req -new \
  -key "$CERTS/client/vehicle/VEHICLE_LEAF.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/vehicleLeafCert.cnf" \
  -out "$CSRS/VEHICLE_LEAF.csr"

openssl x509 -req \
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
  -key "$CERTS/client/oem/OEM_ROOT_CA.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/oemRootCACert.cnf" \
  -out "$CSRS/OEM_ROOT_CA.csr"

# NOTE: if MF should sign OEM, change -signkey -> -CA/-CAkey using MF root
openssl x509 -req \
  -in "$CSRS/OEM_ROOT_CA.csr" \
  -extfile "$CONFIG_DIR/oemRootCACert.cnf" -extensions ext \
  -signkey "$CERTS/client/oem/OEM_ROOT_CA.key" -passin pass:$PASSWORD \
  $SHA -set_serial 10010 \
  -out "$CERTS/ca/oem/OEM_ROOT_CA.pem" -days $VALIDITY_OEM_ROOT_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/oem/OEM_SUB_CA1.key"

openssl req -new \
  -key "$CERTS/client/oem/OEM_SUB_CA1.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/oemSubCA1Cert.cnf" \
  -out "$CSRS/OEM_SUB_CA1.csr"

openssl x509 -req \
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
  -key "$CERTS/client/oem/OEM_SUB_CA2.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/oemSubCA2Cert.cnf" \
  -out "$CSRS/OEM_SUB_CA2.csr"

openssl x509 -req \
  -in "$CSRS/OEM_SUB_CA2.csr" \
  -extfile "$CONFIG_DIR/oemSubCA2Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/oem/OEM_SUB_CA1.pem" \
  -CAkey "$CERTS/client/oem/OEM_SUB_CA1.key" -passin pass:$PASSWORD \
  -set_serial 10012 \
  -out "$CERTS/ca/oem/OEM_SUB_CA2.pem" -days $VALIDITY_OEM_SUBCA2_CERT

# OEM leaf (provisioning)
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/oem/OEM_LEAF.key"

openssl req -new \
  -key "$CERTS/client/oem/OEM_LEAF.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/oemLeafCert.cnf" \
  -out "$CSRS/OEM_LEAF.csr"

openssl x509 -req \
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
  -key "$CERTS/client/mo/MO_ROOT_CA.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/moRootCACert.cnf" \
  -out "$CSRS/MO_ROOT_CA.csr"

openssl x509 -req \
  -in "$CSRS/MO_ROOT_CA.csr" \
  -extfile "$CONFIG_DIR/moRootCACert.cnf" -extensions ext \
  -signkey "$CERTS/client/mo/MO_ROOT_CA.key" -passin pass:$PASSWORD \
  $SHA -set_serial 10014 \
  -out "$CERTS/ca/mo/MO_ROOT_CA.pem" -days $VALIDITY_MO_ROOT_CERT

openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/mo/MO_SUB_CA1.key"

openssl req -new \
  -key "$CERTS/client/mo/MO_SUB_CA1.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/moSubCA1Cert.cnf" \
  -out "$CSRS/MO_SUB_CA1.csr"

openssl x509 -req \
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
  -key "$CERTS/client/mo/MO_SUB_CA2.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/moSubCA2Cert.cnf" \
  -out "$CSRS/MO_SUB_CA2.csr"

openssl x509 -req \
  -in "$CSRS/MO_SUB_CA2.csr" \
  -extfile "$CONFIG_DIR/moSubCA2Cert.cnf" -extensions ext \
  -CA "$CERTS/ca/mo/MO_SUB_CA1.pem" \
  -CAkey "$CERTS/client/mo/MO_SUB_CA1.key" -passin pass:$PASSWORD \
  -set_serial 10016 \
  -out "$CERTS/ca/mo/MO_SUB_CA2.pem" -days $VALIDITY_MO_SUBCA2_CERT

# contract leaf
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/mo/MO_LEAF.key"

openssl req -new \
  -key "$CERTS/client/mo/MO_LEAF.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/contractLeafCert.cnf" \
  -out "$CSRS/MO_LEAFCert.csr"

openssl x509 -req \
  -in "$CSRS/MO_LEAFCert.csr" \
  -extfile "$CONFIG_DIR/contractLeafCert.cnf" -extensions ext \
  -CA "$CERTS/ca/mo/MO_SUB_CA2.pem" \
  -CAkey "$CERTS/client/mo/MO_SUB_CA2.key" -passin pass:$PASSWORD \
  -set_serial 10017 \
  -out "$CERTS/client/mo/MO_LEAF.pem" -days $VALIDITY_CONTRACT_LEAF_CERT

cat "$CERTS/ca/mo/MO_SUB_CA2.pem" "$CERTS/ca/mo/MO_SUB_CA1.pem" > "$CERTS/ca/mo/INTERMEDIATE_MO_CA_CERTS.pem"
fi

###############################################################################
#  CSMS chain
###############################################################################
if [ "$REGEN_ALL" -eq 1 ]; then
info "Creating CSMS (OCPP) CA (software) ..."
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/csms/CSMS_ROOT_CA.key"

openssl req -new \
  -key "$CERTS/client/csms/CSMS_ROOT_CA.key" \
  -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/ocppRootCACert.cnf" \
  -out "$CSRS/CSMS_ROOT_CA.csr"

openssl x509 -req \
  -in "$CSRS/CSMS_ROOT_CA.csr" \
  -extfile "$CONFIG_DIR/ocppRootCACert.cnf" -extensions ext \
  -signkey "$CERTS/client/csms/CSMS_ROOT_CA.key" -passin pass:$PASSWORD \
  -set_serial 20000 \
  -days $VALIDITY_OCPP_CA_CERT \
  -out "$CERTS/ca/csms/CSMS_ROOT_CA.pem"

# OCPP server

info "Generating OCPP Server key and certificate (software)..."
openssl ecparam -genkey -name $EC_CURVE \
  | openssl ec $SYMMETRIC_CIPHER -passout pass:$PASSWORD \
  -out "$CERTS/client/csms/OCPP_SERVER.key"

openssl req -new \
  -key "$CERTS/client/csms/OCPP_SERVER.key" -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/ocppServerReq.cnf" \
  -out "$CSRS/OCPP_SERVER.csr"

openssl x509 -req \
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

# OCPP client

info "Creating OCPP client key -> certs/client/csms/OCPP_CLIENT.key"
OCPP_KEY_CMD "$CERTS/client/csms/OCPP_CLIENT.key"

# keep copy of key reference/handle if SE050 is used
cp "$CERTS/client/csms/OCPP_CLIENT.key" "$SE05X_CSR_DIR/OCPP_SE05X.key" || true

info "Creating OCPP client CSR via $CONFIG_DIR/ocppClientReq.cnf ..."
openssl req -new \
  $PROVIDERS $PROP \
  -key "$CERTS/client/csms/OCPP_CLIENT.key" \
  -passin pass:$PASSWORD \
  -config "$CONFIG_DIR/ocppClientReq.cnf" \
  -out "$SE05X_CSR_DIR/OCPP_SE05X.csr"

info "Signing OCPP client CSR with CSMS OCPP CA ..."
openssl x509 -req \
  -in "$SE05X_CSR_DIR/OCPP_SE05X.csr" \
  -CA "$CERTS/ca/csms/CSMS_ROOT_CA.pem" \
  -CAkey "$CERTS/client/csms/CSMS_ROOT_CA.key" -passin pass:$PASSWORD \
  -extfile "$CONFIG_DIR/ocppClientCert.cnf" -extensions ext \
  -set_serial 20001 \
  -days $VALIDITY_OCPP_CLIENT_CERT \
  -out "$CERTS/client/csms/OCPP_CLIENT.pem"

# OCPP client chain (optional)
cat \
  "$CERTS/client/csms/OCPP_CLIENT.pem" \
  "$CERTS/ca/csms/CSMS_ROOT_CA.pem" \
  > "$CERTS/client/csms/OCPP_CLIENT_CHAIN.pem"


###############################################################################
# DER CONVERSION
###############################################################################

info "Converting relevant certs to DER"
if [ "$REGEN_ALL" -eq 1 ]; then
openssl x509 -inform PEM -in "$CERTS/ca/v2g/V2G_ROOT_CA.pem" -outform DER -out "$CERTS/ca/v2g/V2G_ROOT_CA.der" || true
openssl x509 -inform PEM -in "$CERTS/ca/cps/CPS_SUB_CA1.pem" -outform DER -out "$CERTS/ca/cps/CPS_SUB_CA1.der" || true
openssl x509 -inform PEM -in "$CERTS/ca/cps/CPS_SUB_CA2.pem" -outform DER -out "$CERTS/ca/cps/CPS_SUB_CA2.der" || true
openssl x509 -inform PEM -in "$CERTS/ca/cso/CPO_SUB_CA1.pem" -outform DER -out "$CERTS/ca/cso/CPO_SUB_CA1.der" || true
openssl x509 -inform PEM -in "$CERTS/ca/cso/CPO_SUB_CA2.pem" -outform DER -out "$CERTS/ca/cso/CPO_SUB_CA2.der" || true
openssl x509 -inform PEM -in "$CERTS/ca/csms/CSMS_ROOT_CA.pem" -outform DER -out "$CERTS/ca/csms/CSMS_ROOT_CA.der" || true
openssl x509 -inform PEM -in "$CERTS/ca/mf/MF_ROOT_CA.pem" -outform DER -out "$CERTS/ca/mf/MF_ROOT_CA.der" || true
openssl x509 -inform PEM -in "$CERTS/ca/mo/MO_ROOT_CA.pem" -outform DER -out "$CERTS/ca/mo/MO_ROOT_CA.der" || true
openssl x509 -inform PEM -in "$CERTS/ca/oem/OEM_ROOT_CA.pem" -outform DER -out "$CERTS/ca/oem/OEM_ROOT_CA.der" || true
openssl x509 -inform PEM -in "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.pem" -outform DER -out "$CERTS/ca/vehicle/VEHICLE_SUB_CA1.der" || true
openssl x509 -inform PEM -in "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.pem" -outform DER -out "$CERTS/ca/vehicle/VEHICLE_SUB_CA2.der" || true
openssl x509 -inform PEM -in "$CERTS/client/csms/OCPP_SERVER.pem" -outform DER -out "$CERTS/client/csms/OCPP_SERVER.der" || true
fi

openssl x509 -inform PEM -in "$CERTS/client/cso/SECC_LEAF.pem" -outform DER -out "$CERTS/client/cso/SECC_LEAF.der" || true
openssl x509 -inform PEM -in "$CERTS/client/csms/OCPP_CLIENT.pem" -outform DER -out "$CERTS/client/csms/OCPP_CLIENT.der" || true

ok "PKI generation done."

if [ "$USE_SE050" -eq 1 ]; then
  ok "SE05x-backed identities:"
  ok "    - certs/client/cso/SECC_LEAF.key  (SE05x) -> certs/client/cso/SECC_LEAF.pem"
  ok "    - certs/client/csms/OCPP_CLIENT.key (SE05x) -> certs/client/csms/OCPP_CLIENT.pem"
fi
