/*
 * Sensor identification and HAL tables for Validity/Synaptics VCSFW
 *
 * Copyright (C) 2024 libfprint contributors
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#define FP_COMPONENT "validity"

#include "drivers_api.h"
#include "fpi-byte-reader.h"
#include "fpi-byte-utils.h"
#include "validity_sensor.h"

/* ================================================================
 * Calibration blobs (indexed by SensorTypeInfo)
 *
 * Extracted from python-validity generated_tables.py.
 * Each blob is used during calibration to build the key_line for
 * the timeslot table (see get_key_line in python-validity).
 * ================================================================ */

/* Blob for 57K0-family: 0x00b5, 0x0199, 0x0885, 0x1055, 0x1825, 0x1ff5, 0x00ed
 * 112 bytes, matching line_width=112 */
static const guint8 calib_blob_57k0[] = {
  0x9b, 0x9a, 0x99, 0x97, 0x96, 0x95, 0x93, 0x92,
  0x91, 0x8f, 0x8e, 0x8d, 0x8b, 0x8a, 0x89, 0x87,
  0x86, 0x85, 0x83, 0x82, 0x81, 0x7f, 0x7e, 0x7d,
  0x7b, 0x7a, 0x79, 0x77, 0x76, 0x75, 0x73, 0x72,
  0x71, 0x6f, 0x6e, 0x6d, 0x6b, 0x6a, 0x69, 0x67,
  0x66, 0x65, 0x63, 0x62, 0x61, 0x5f, 0x5e, 0x5d,
  0x5b, 0x5a, 0x59, 0x57, 0x56, 0x55, 0x52, 0x51,
  0x50, 0x4e, 0x4d, 0x4c, 0x4a, 0x49, 0x48, 0x46,
  0x45, 0x44, 0x42, 0x41, 0x40, 0x3e, 0x3d, 0x3c,
  0x3a, 0x39, 0x38, 0x36, 0x35, 0x34, 0x32, 0x31,
  0x30, 0x2e, 0x2d, 0x2c, 0x2a, 0x29, 0x28, 0x26,
  0x25, 0x24, 0x22, 0x21, 0x20, 0x1e, 0x1d, 0x1c,
  0x1a, 0x19, 0x18, 0x16, 0x15, 0x14, 0x12, 0x11,
  0x10, 0x0e, 0x0d, 0x0c, 0x0a, 0x09, 0x08, 0x06,
};

/* Blob for 73A0/73A1 family: 0x00b3, 0x143b
 * 85 bytes for 0x00b3 (line_width=85), 84 bytes for 0x143b */
static const guint8 calib_blob_73a[] = {
  0x89, 0x87, 0x86, 0x85, 0x83, 0x82, 0x81, 0x7f,
  0x7e, 0x7d, 0x7b, 0x7a, 0x79, 0x77, 0x76, 0x75,
  0x73, 0x72, 0x71, 0x6f, 0x6e, 0x6d, 0x6b, 0x6a,
  0x69, 0x67, 0x66, 0x65, 0x63, 0x62, 0x61, 0x5f,
  0x5e, 0x5d, 0x5b, 0x5a, 0x59, 0x57, 0x56, 0x55,
  0x52, 0x51, 0x50, 0x4e, 0x4d, 0x4c, 0x4a, 0x49,
  0x48, 0x46, 0x45, 0x44, 0x42, 0x41, 0x40, 0x3e,
  0x3d, 0x3c, 0x3a, 0x39, 0x38, 0x36, 0x35, 0x34,
  0x32, 0x31, 0x30, 0x2e, 0x2d, 0x2c, 0x2a, 0x29,
  0x28, 0x26, 0x25, 0x24, 0x22, 0x21, 0x20, 0x1e,
  0x1d, 0x1c, 0x1a, 0x19, 0x18,
};

/* Blob for 55E/55D family: 0x00db
 * 144 bytes (line_width=144) */
static const guint8 calib_blob_55e[] = {
  0x93, 0x92, 0x91, 0x8f, 0x8e, 0x8d, 0x8b, 0x8a,
  0x89, 0x87, 0x86, 0x85, 0x83, 0x82, 0x81, 0x7f,
  0x7e, 0x7d, 0x7b, 0x7a, 0x79, 0x77, 0x76, 0x75,
  0x73, 0x72, 0x71, 0x6f, 0x6e, 0x6d, 0x6b, 0x6a,
  0x69, 0x67, 0x66, 0x65, 0x63, 0x62, 0x61, 0x5f,
  0x5e, 0x5d, 0x5b, 0x5a, 0x59, 0x57, 0x56, 0x55,
  0x52, 0x51, 0x50, 0x4e, 0x4d, 0x4c, 0x4a, 0x49,
  0x48, 0x46, 0x45, 0x44, 0x42, 0x41, 0x40, 0x3e,
  0x3d, 0x3c, 0x3a, 0x39, 0x38, 0x36, 0x35, 0x34,
  0x32, 0x31, 0x30, 0x2e, 0x2d, 0x2c, 0x2a, 0x29,
  0x28, 0x26, 0x25, 0x24, 0x22, 0x21, 0x20, 0x1e,
  0x1d, 0x1c, 0x1a, 0x19, 0x18, 0x16, 0x15, 0x14,
  0x12, 0x11, 0x10, 0x0e, 0x0d, 0x0c, 0x0a, 0x09,
  0x08, 0x06,
  /* remaining bytes filled to line_width=144 */
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00,
};

/* ================================================================
 * SensorTypeInfo table
 *
 * From python-validity generated_tables.py SensorTypeInfo.table.
 * Only sensor types relevant to supported USB devices are included.
 * ================================================================ */

static const ValiditySensorTypeInfo sensor_type_info_table[] = {
  /* 57K0 family (06cb:009a) */
  { 0x00b5, 0x78, 2, 112, 112, calib_blob_57k0, sizeof (calib_blob_57k0) },
  { 0x0199, 0x78, 2, 112, 112, calib_blob_57k0, sizeof (calib_blob_57k0) },
  { 0x0885, 0x78, 2, 112, 112, calib_blob_57k0, sizeof (calib_blob_57k0) },
  { 0x1055, 0x78, 2, 112, 112, calib_blob_57k0, sizeof (calib_blob_57k0) },
  { 0x1825, 0x78, 2, 112, 112, calib_blob_57k0, sizeof (calib_blob_57k0) },
  { 0x1ff5, 0x78, 2, 112, 112, calib_blob_57k0, sizeof (calib_blob_57k0) },
  { 0x00ed, 0x78, 2, 112, 112, calib_blob_57k0, sizeof (calib_blob_57k0) },

  /* 73A family */
  { 0x00b3, 0x60, 2,  84,  85, calib_blob_73a,  85 },
  { 0x143b, 0x5c, 2,  84,  84, calib_blob_73a,  84 },

  /* 55E family */
  { 0x00db, 0x98, 1, 144, 144, calib_blob_55e, sizeof (calib_blob_55e) },

  /* 57K2 */
  { 0x00e4, 0x78, 2, 100, 112, calib_blob_57k0, sizeof (calib_blob_57k0) },

  /* 75B0 */
  { 0x08b1, 0x58, 2,  78,  78, NULL, 0 },

  /* 55B */
  { 0x00e1, 0x58, 2,  78,  78, NULL, 0 },

  /* 77A */
  { 0x00ea, 0x5c, 1,  84,  84, NULL, 0 },
};

#define SENSOR_TYPE_INFO_TABLE_LEN G_N_ELEMENTS (sensor_type_info_table)

/* ================================================================
 * DeviceInfo table
 *
 * From python-validity hw_tables.py dev_info_table.
 * Includes entries for hardware majors seen on supported USB devices.
 * ================================================================ */

static const ValidityDeviceInfo device_info_table[] = {
  /* major=0x004a: SYN 57K0 series (06cb:009a, ThinkPad T480s etc.) */
  { 0x004a, 0x00b5, 0x01, 0xff, "SYN 57K0" },
  { 0x004a, 0x0885, 0x02, 0xff, "SYN 57K1" },
  { 0x004a, 0x1055, 0x03, 0xff, "SYN 57K0 HEK" },
  { 0x004a, 0x00b5, 0x05, 0xff, "SYN 57K0 Gold1" },
  { 0x004a, 0x00b5, 0x06, 0xff, "SYN 57K0 Gold2" },
  { 0x004a, 0x00b5, 0x07, 0xff, "SYN 57K0 Gold3" },
  { 0x004a, 0x00b5, 0x08, 0xff, "SYN 57K0 Silver" },
  { 0x004a, 0x00b5, 0x09, 0xff, "SYN 57K0 FM114-001" },
  { 0x004a, 0x00b5, 0x0a, 0xff, "SYN 57K0 FM94-006" },
  { 0x004a, 0x00b5, 0x0b, 0xff, "SYN 57K0 FM94-007" },
  { 0x004a, 0x1825, 0x0c, 0xff, "SYN 57K0 FM154-001" },
  { 0x004a, 0x1825, 0x0d, 0xff, "SYN 57K0 FM155-001" },
  { 0x004a, 0x1825, 0x0e, 0xff, "SYN 57K0 FM154-002" },
  { 0x004a, 0x1825, 0x0f, 0xff, "SYN 57K0 FM154-003" },
  { 0x004a, 0x00b5, 0x10, 0xff, "SYN 57K0 FM94-009" },
  { 0x004a, 0x00b5, 0x11, 0xff, "SYN 57K0 FM94-010" },
  { 0x004a, 0x00b5, 0x12, 0xff, "SYN 57K0 FM94-011" },
  { 0x004a, 0x00b5, 0x13, 0xff, "SYN 57K0 FM3297-02" },
  { 0x004a, 0x00b5, 0x14, 0xff, "SYN 57K0 FM3297-03" },

  /* major=0x0071: VSI 55E (type 0xdb) */
  { 0x0071, 0x00db, 0x01, 0xff, "VSI 55E FM72-001" },
  { 0x0071, 0x00db, 0x02, 0xff, "VSI 55E FM72-002" },

  /* major=0x007f: SYN 73A01 (type 0xb3) */
  { 0x007f, 0x00b3, 0x01, 0xff, "SYN 73A1" },
  { 0x007f, 0x00b3, 0x02, 0xff, "SYN 73A01 FM152-001" },
  { 0x007f, 0x00b3, 0x04, 0xff, "SYN 73A01 FM153-001" },

  /* major=0x0000: wildcard entries (match any version) */
  { 0x0000, 0x00b5, 0x00, 0x00, "SYN 57F" },
  { 0x0000, 0x00db, 0x00, 0x00, "VSI 55E" },
};

#define DEVICE_INFO_TABLE_LEN G_N_ELEMENTS (device_info_table)

/* ================================================================
 * Identify sensor parser
 *
 * Cmd 0x75 response (after 2-byte status stripped):
 *   [zeroes:4 LE] [version:2 LE] [major:2 LE]
 *
 * See python-validity sensor.py identify_sensor():
 *   _, minor, major = unpack('<LHH', rsp[:8])
 * ================================================================ */

gboolean
validity_sensor_parse_identify (const guint8        *data,
                                gsize                data_len,
                                ValiditySensorIdent *out)
{
  FpiByteReader reader;
  guint32 zeroes;

  g_return_val_if_fail (data != NULL, FALSE);
  g_return_val_if_fail (out != NULL, FALSE);

  fpi_byte_reader_init (&reader, data, data_len);

  if (!fpi_byte_reader_get_uint32_le (&reader, &zeroes))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->hw_version))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->hw_major))
    return FALSE;

  return TRUE;
}

/* ================================================================
 * DeviceInfo lookup
 *
 * Matches python-validity hw_tables.py dev_info_lookup():
 *   - Exact match: major matches AND (version & version_mask) == version
 *   - Fuzzy match: major matches AND version_mask == 0 (wildcard)
 *   - Exact match preferred over fuzzy
 * ================================================================ */

const ValidityDeviceInfo *
validity_device_info_lookup (guint16 major,
                             guint16 version)
{
  const ValidityDeviceInfo *fuzzy_match = NULL;

  for (gsize i = 0; i < DEVICE_INFO_TABLE_LEN; i++)
    {
      const ValidityDeviceInfo *entry = &device_info_table[i];

      if (entry->major != major)
        continue;

      guint8 masked_ver = entry->version & entry->version_mask;

      if (version == 0 || masked_ver == 0)
        {
          fuzzy_match = entry;
        }
      else if ((guint8) version == masked_ver)
        {
          return entry;
        }
    }

  return fuzzy_match;
}

/* ================================================================
 * SensorTypeInfo lookup
 * ================================================================ */

const ValiditySensorTypeInfo *
validity_sensor_type_info_lookup (guint16 sensor_type)
{
  for (gsize i = 0; i < SENSOR_TYPE_INFO_TABLE_LEN; i++)
    {
      if (sensor_type_info_table[i].sensor_type == sensor_type)
        return &sensor_type_info_table[i];
    }

  return NULL;
}

/* ================================================================
 * Factory bits command builder
 *
 * Cmd 0x6f: GET_FACTORY_BITS
 * Wire format: [0x6f] [tag:2 LE] [pad:2 LE = 0] [pad:4 LE = 0]
 * Total: 9 bytes
 *
 * See python-validity sensor.py:
 *   tls.cmd(unhex('6f') + pack('<HHL', tag, 0, 0))
 * ================================================================ */

#define FACTORY_BITS_CMD_LEN 9

gsize
validity_sensor_build_factory_bits_cmd (guint16 tag,
                                        guint8 *buf,
                                        gsize   buf_len)
{
  if (buf_len < FACTORY_BITS_CMD_LEN)
    return 0;

  buf[0] = 0x6f; /* VCSFW_CMD_GET_FACTORY_BITS */
  FP_WRITE_UINT16_LE (&buf[1], tag);
  FP_WRITE_UINT16_LE (&buf[3], 0);
  FP_WRITE_UINT32_LE (&buf[5], 0);

  return FACTORY_BITS_CMD_LEN;
}

/* ================================================================
 * Sensor state lifecycle
 * ================================================================ */

void
validity_sensor_state_init (ValiditySensorState *state)
{
  memset (state, 0, sizeof (*state));
}

void
validity_sensor_state_clear (ValiditySensorState *state)
{
  g_clear_pointer (&state->factory_bits, g_free);
  memset (state, 0, sizeof (*state));
}
