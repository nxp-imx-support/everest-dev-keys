# EVerest Development PKI

## Overview

This repository provides a development-only PKI generation and verification scripts for EVerest electric vehicle charging stack.
It automates the creation of a complete ISO 15118 /  OCPP PKI hierarchy for testing and integration within EVerest.

The script produces all necessary root, intermediate, and leaf certificates required for:
- ISO 15118 (V2G) communication between EVSE and EV,
- OCPP (CSMS) secure communication between backend and charger,
- OEM, MO, MF, and other ecosystem entities.

It can also optionally interface with an NXP SE050 secure element to generate and store private keys securely in hardware, while maintaining the ability to sign corresponding CSRs using locally generated CA keys for development.

---

## Features

- Generates a complete PKI tree compatible with ISO 15118 and OCPP requirements.
- Supports software-based key generation and SE050-backed keys.
- Can fully regenerate the tree or partially update only SE050-related keys.
- Supports custom passwords and SE050 key references.
- Produces PEM and DER formatted certificates and key files.
- Includes intermediate chains for all major CA hierarchies (V2G, CPO, CPS, OEM, MO, etc.).
- Verifies PKI tree consistency by signing and verifying signatures using both software-based keys and SE050-backed keys.
- Designed for rapid integration testing in the EVerest stack and similar EV charging systems.

---

## PKI Hierarchy

The generated hierarchy matches the structure described in ISO 15118 and the EVerest architecture:

```
                   MF_ROOT_CA
                        │
                        ▼
                   OEM_ROOT_CA
                        │
            ┌───────────┴───────────┐
            ▼                       ▼
       OEM_SUB_CA1             OEM_SUB_CA2
            │                       │
            ▼                       ▼
         OEM_LEAF             (OEM devices)


                                V2G_ROOT_CA
                                    │
                                    ▼
            ┌───────────────┬───────────────┬───────────────┐
            │               │               │               │
            ▼               ▼               ▼               ▼
       CPO_SUB_CA1     CPS_SUB_CA1    VEHICLE_SUB_CA1    MO_ROOT_CA
            │               │               │               │
            ▼               ▼               ▼               ▼
       CPO_SUB_CA2      CPS_SUB_CA2     VEHICLE_SUB_CA2  MO_SUB_CA1
            │               │               │               │
            ▼               ▼               ▼               ▼
        SECC_LEAF       CPS_LEAF        VEHICLE_LEAF     MO_SUB_CA2
   (SE050-backed key)                                       │
                                                            ▼
                                                     MO_CONTRACT_LEAF

OCPP (CSMS) Hierarchy:
  CSMS_ROOT_CA
       │
       ├── OCPP_CLIENT  (SE050-backed key)
       └── OCPP_SERVER  (software key)
```

---

## Usage

### Full PKI regeneration (software mode)
Regenerates the complete PKI tree with all roots, intermediates, and leafs (software keys only):
```bash
./gen_pki.sh --regen
```

### Full PKI regeneration using SE050-backed SECC and OCPP client keys
Generates the full tree, but SECC and OCPP client private keys are created in SE050:
```bash
./gen_pki.sh --regen --se050
```

### Partial SE050 update only
Keeps existing CAs and re-generates only SECC and OCPP client certificates using SE050 keys:
```bash
./gen_pki.sh --se050
```

### Custom password and key references
```bash
./gen_pki.sh --regen --se050 --password mypass --secc-ref 0xEF000000 --ocpp-ref 0xEE000000
```

All output is written under the directory specified with `--out` (default: `./`).

---
### Additional Note for OCPP Server Certificate

For the **OCPP server certificate**, the following Subject Alternative Names (SANs) are defined in:

-   `configs/ocppServerCert.cnf`
-   `configs/ocppServerReq.cnf`

```
DNS.1 = csms.easyevse.sw.nxp.com
IP.1  = 10.168.8.142
```

These values  must be updated to match your actual OCPP server hostname and IP address, because the EVSE OCPP client validates these during TLS authentication.



## Notice — Development Use Only

**⚠️ WARNING:**
This script and the PKI tree it generates are for **development and testing purposes only**.
Do **NOT** use the generated keys or certificates in production systems.

### Why CA and root private keys are left in the repository
To simplify development and testing, the script intentionally creates and stores root and CA private keys locally.
This enables signing of CSRs from SE050-backed keys, since those private keys cannot be exported from the hardware secure element.

### Production best practices
In a secure production flow:
1. Private keys should be generated inside the SE05x or another HSM/KMS (non-exportable).
2. The device creates a CSR using the internal key.
3. The CSR is exported securely to an offline or HSM-based CA for signing.
4. The signed certificate is returned and installed on the device.
5. The root and intermediate CA private keys are never stored on developer machines.

### Secure provisioning alternatives
For secure production provisioning of SE05x-backed devices, consider **NXP Edgelock 2GO**, which provides:
- Secure key generation and injection,
- Controlled certificate issuance and life-cycle management.

---

## Output Tree Example

After execution, the output directory contains:

```
./
 ├── certs/
 │   ├── ca/
 │   │   ├── v2g/
 │   │   ├── csms/
 │   │   ├── cso/
 │   │   ├── cps/
 │   │   ├── vehicle/
 │   │   ├── oem/
 │   │   ├── mo/
 │   │   └── mf/
 │   └── client/
 │       ├── cso/
 │       ├── csms/
 │       ├── cps/
 │       ├── vehicle/
 │       ├── oem/
 │       ├── mo/
 │       ├── v2g/
 │       └── mf/
 ├── csrs/
 └── se05x-csrs/
```

## 🔍 PKI Verification Script (`chk_pki.sh`)

A complementary utility script, `chk_pki.sh`, is provided to validate and test the PKI tree generated by `gen_pki.sh`.
It ensures that all required certificates, chains, and key formats are correct — both for software and SE050-backed deployments.

### Features

- **File presence check:** Confirms that every CA, intermediate, and leaf certificate exists.
- **Key format validation:**
  - In **software mode**, checks that private keys are standard EC keys and can be parsed by OpenSSL.
  - In **SE050 mode** (`--se050`), verifies that SECC and OCPP client private keys are *reference keys* containing the SE050 magic pattern (`A5A6B5B6A5A6B5B6`) as defined by the NXP SE05x provider specification.
- **Chain validation:** Uses `openssl verify` to confirm the full signing path of all entities:
  - `SECC_LEAF → CPO_SUB_CA2 → CPO_SUB_CA1 → V2G_ROOT_CA`
  - `OCPP_CLIENT → CSMS_ROOT_CA`
  - and all other leaf chains (CPS, Vehicle, OEM, MO).
- **Functional tests:** Performs end-to-end sign/verify operations using both SECC and OCPP client keys to confirm cryptographic correctness.
  In SE050 mode, these operations are transparently offloaded to the secure element through the NXP provider.

### Usage

```bash
# Verify a PKI located in the current directory
./chk_pki.sh

# Verify a PKI located at a custom path
./chk_pki.sh --pki path

# Verify PKI where SE050-backed reference keys were used
./chk_pki.sh --se050

# (Optional) specify key password for SW mode
./chk_pki.sh --password mypass
```
---

## Dependencies

- `openssl` (>= 3.0, with provider framework)
- For SE050 mode:
  - `libsssProvider.so` (NXP SE05x OpenSSL provider)
  - Accessible SE05x hardware via I²C (`/dev/i2c-0:0x48`)
  - Environment variable:
    ```bash
    export EX_SSS_BOOT_SSS_PORT=/dev/i2c-0:0x48
    ```

---

# EVerest integration

The PKI tree generated in this repository must be copied to the Everest build when working with ISO 15118 communication, including Plug & Charge functionality.

### Important Notes:
- For ISO 15118 communication, you need to install:
  - CA certificates inside:   `config/certs/ca`
  - Client certificates, private keys, and password files inside:   `config/certs/client`

**Quick Setup:**
Simply copy all files from your output directory (default: ./) into the EVerest config/ directory:
```
cp -r ./* config/
```

### Auto-Generation Behavior:
The EVerest build process can automatically generate and install certificates when instructed. However, if you want to use PKI with this repository, you must disable that feature by setting `ISO15118_2_GENERATE_AND_INSTALL_CERTIFICATES` to `OFF`.


## License & Disclaimer

This script is provided **as-is** for demonstration and development purposes.
Use in production is **strongly discouraged** without a secure signing infrastructure (HSM/KMS).

---
