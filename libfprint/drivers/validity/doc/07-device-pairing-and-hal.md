# Iteration 7: Device Pairing & Hardware Abstraction Layer (HAL)

## Overview

Iteration 7 introduces two major subsystems:

1. **Hardware Abstraction Layer (HAL)** — A lookup table that maps device PIDs to
   their per-device blobs (init_hardcoded, clean_slate, reset_blob, db_write_enable)
   and flash layout (partition table + RSA signature).

2. **Device Pairing** — A 30-state SSM that performs first-time pairing when the
   sensor has no TLS flash partitions. This involves ECDH key exchange, certificate
   generation, partition table flashing, TLS handshake, erase cycles, and writing
   the TLS flash image.

## Supported Devices

| VID    | PID    | Dev Type           | Clean Slate | Notes            |
|--------|--------|--------------------|-------------|------------------|
| 0x138a | 0x0090 | VALIDITY_DEV_90    | No          | Smaller blobs    |
| 0x138a | 0x0097 | VALIDITY_DEV_97    | Yes         |                  |
| 0x06cb | 0x009a | VALIDITY_DEV_9A    | Yes         |                  |
| 0x138a | 0x009d | VALIDITY_DEV_9D    | Yes         |                  |

## Architecture

### HAL (`validity_hal.h`, `validity_hal.c`)

```
ValidityDeviceDesc (per-PID)
├── vid, pid, dev_type
├── init_hardcoded / init_hardcoded_len
├── init_clean_slate / init_clean_slate_len  (NULL for 0090)
├── reset_blob / reset_blob_len
├── db_write_enable / db_write_enable_len
└── flash_layout → ValidityFlashLayout
    ├── partitions[] → ValidityPartition { id, type, access_lvl, offset, size }
    ├── num_partitions
    ├── partition_sig / partition_sig_len (256 bytes RSA-2048)
```

Lookup functions:
- `validity_hal_device_lookup(ValidityHalDeviceType)` — by enum type
- `validity_hal_device_lookup_by_pid(guint16 pid)` — by USB PID

### Pairing SSM (`validity_pair.h`, `validity_pair.c`)

The pairing SSM runs as a child of the open SSM (`OPEN_PAIR` state). It is
skipped when: (a) emulation mode, (b) no firmware extension loaded, or
(c) `num_partitions > 0` (already paired).

#### SSM Phases

**Phase 1 — Raw USB (pre-TLS):**
- `GET_FLASH_INFO` → parse flash IC params + partition count
- Check if pairing needed (0 partitions)
- Send reset blob
- Generate ECDH key pair (P-256)
- Build & send partition flash command (0x4f)
- CMD 0x50 (get ECDH server response)
- Extract server cert, ECDH blob, derive keys, encrypt private key
- Cleanup commands (0x1a series)

**Phase 2 — TLS Handshake:**
- Start TLS handshake child SSM

**Phase 3 — TLS Erase Loop:**
- Erase 5 partitions in order: {1, 2, 5, 6, 4}
- Each: DB write enable → erase → cleanup

**Phase 4 — TLS Write Flash:**
- DB write enable → write 4096-byte TLS flash image → cleanup

**Phase 5 — Reboot:**
- Send reboot command (0x05 0x02 0x00)
- Returns `FP_DEVICE_ERROR_REMOVED` so fprintd re-opens device

### TLS Flash Image Format

```
Offset  Content
0x000   Block 0: [id:2LE=0][size:2LE=1][SHA256:32][body:1=0x01]
0x025   Block 4: [id:2LE=4][size:2LE][SHA256:32][priv_blob]
        Block 3: [id:2LE=3][size:2LE][SHA256:32][server_cert]
        Block 5: [id:2LE=5][size:2LE][SHA256:32][ecdh_blob]
        Block 1: [id:2LE=1][size:2LE][SHA256:32][ca_cert(420B)]
        Block 2: [id:2LE=2][size:2LE][SHA256:32][client_cert(444B)]
        Block 6: [id:2LE=6][size:2LE][SHA256:32][16 zero bytes]
        Padding: 0xff to 4096 bytes total
```

## Files

| File                       | Purpose                              |
|----------------------------|--------------------------------------|
| `validity_hal.h`           | HAL types, lookup function decls     |
| `validity_hal.c`           | HAL device table, blob includes      |
| `validity_pair.h`          | Pair state, SSM enum, helper decls   |
| `validity_pair.c`          | Pair SSM runner + all helpers        |
| `validity_pair_constants.inc` | CA cert, partition signatures      |
| `validity_blobs_0090.inc`  | Blobs for PID 0090                   |
| `validity_blobs_0097.inc`  | Blobs for PID 0097                   |
| `validity_blobs_009a.inc`  | Blobs for PID 009a                   |
| `validity_blobs_009d.inc`  | Blobs for PID 009d                   |

## Build & Test Runbook

### Build

```
cd /home/lewohart/src/libfprint
meson setup builddir   # first time only
ninja -C builddir
```

### Run All Tests

```
meson test -C builddir --print-errorlogs
```

Expected output:
```
Ok:                40
Fail:              0
Skipped:           2
```

The 2 skipped tests are `virtual-image` and `virtual-device` (require
`FPRINT_VIRTUAL_IMAGE` / `FPRINT_VIRTUAL_DEVICE` environment variables).

### Run Only Unit Tests

```
meson test -C builddir --suite unit-tests --print-errorlogs
```

Expected output (8 unit test suites):
```
unit-tests - libfprint:validity-tls            OK
unit-tests - libfprint:validity-fwext          OK
unit-tests - libfprint:validity-sensor         OK
unit-tests - libfprint:validity-capture        OK
unit-tests - libfprint:validity-db             OK
unit-tests - libfprint:validity-verify         OK
unit-tests - libfprint:validity-hal            OK
unit-tests - libfprint:validity-pair           OK
unit-tests - libfprint:fpi-assembling          OK
unit-tests - libfprint:fpi-ssm                 OK
unit-tests - libfprint:fpi-device              OK
```

### Run Individual Tests

```
# HAL tests (10 test cases)
meson test -C builddir validity-hal --print-errorlogs

# Pairing tests (14 test cases)
meson test -C builddir validity-pair --print-errorlogs
```

### Verbose Single Test

```
./builddir/tests/test-validity-hal --verbose
./builddir/tests/test-validity-pair --verbose
```

## Test Coverage

### HAL Tests (`test-validity-hal.c`) — 10 cases

| Test                               | Validates                              |
|------------------------------------|----------------------------------------|
| `lookup-by-type`                   | All 4 device types resolve             |
| `lookup-by-pid`                    | All 4 PIDs resolve                     |
| `lookup-invalid-type`              | Invalid type returns NULL               |
| `lookup-invalid-pid`               | Invalid PID returns NULL                |
| `blobs-present`                    | Non-null blobs with non-zero sizes     |
| `pid-0090-specifics`               | 0090 has no clean_slate blob           |
| `clean-slate-presence`             | 0097/009a/009d have clean_slate        |
| `flash-layout-valid`               | Partition count, sig, offsets ordering  |
| `blob-sizes`                       | Known blob sizes per device            |
| `lookup-consistency`               | by_type and by_pid return same pointer |

### Pairing Tests (`test-validity-pair.c`) — 14 cases

| Test                               | Validates                              |
|------------------------------------|----------------------------------------|
| `parse-flash-info-valid`           | Correct parsing of flash IC params     |
| `parse-flash-info-needs-pairing`   | 0 partitions = needs pairing           |
| `parse-flash-info-too-short`       | Short buffer returns FALSE             |
| `serialize-partition`              | Output format + embedded SHA-256       |
| `make-cert-size`                   | Certificate is exactly 444 bytes       |
| `make-cert-deterministic`          | Same inputs → same header bytes        |
| `encrypt-key-structure`            | Output is 161 bytes, prefix 0x02       |
| `encrypt-key-hmac-valid`           | HMAC over iv+ct matches stored HMAC    |
| `build-partition-flash-cmd`        | 0x4f prefix, header structure          |
| `build-tls-flash-size`             | Exactly 4096 bytes, 0xff padding       |
| `build-tls-flash-blocks`           | Block 0 and block 4 in correct order   |
| `state-lifecycle`                  | Init zeroes all fields, free is safe   |
| `state-free-with-resources`        | Free releases EVP_PKEY + g_malloc'd    |
| `encrypt-key-different-inputs`     | Different keys → different ciphertext  |

## Integration Points

- **Open SSM**: `OPEN_PAIR` state between `OPEN_UPLOAD_FWEXT` and `OPEN_TLS_READ_FLASH`
- **Close**: `validity_pair_state_free()` called in `dev_close`
- **DB operations**: `validity_db_get_write_enable_blob()` now takes `guint dev_type`
  and uses HAL lookup (replaces hardcoded blob include)
- **FWExt operations**: `validity_fwext_get_db_write_enable()` uses HAL lookup by PID

## Migration Notes

- Deleted `validity_blob_dbe_009a.inc` — replaced by per-device blobs in HAL
- `validity_db.c` and `validity_fwext.c` now depend on `validity_hal.h`
