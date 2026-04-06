/*
 * Database operations for Validity/Synaptics VCSFW sensors
 *
 * Implements on-chip template database management: command builders,
 * response parsers, identity encoding, and finger data formatting.
 *
 * Reference: python-validity db.py, flash.py, sensor.py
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
#include "validity_db.h"
#include "vcsfw_protocol.h"

/* Include the db_write_enable blob for 009a */
#include "validity_blob_dbe_009a.inc"

/* ================================================================
 * Structure cleanup helpers
 * ================================================================ */

void
validity_db_info_clear (ValidityDbInfo *info)
{
  g_clear_pointer (&info->roots, g_free);
  memset (info, 0, sizeof (*info));
}

void
validity_user_storage_clear (ValidityUserStorage *storage)
{
  g_clear_pointer (&storage->name, g_free);
  g_clear_pointer (&storage->user_dbids, g_free);
  g_clear_pointer (&storage->user_val_sizes, g_free);
  memset (storage, 0, sizeof (*storage));
}

void
validity_user_clear (ValidityUser *user)
{
  g_clear_pointer (&user->identity, g_free);
  g_clear_pointer (&user->fingers, g_free);
  memset (user, 0, sizeof (*user));
}

void
validity_db_record_clear (ValidityDbRecord *record)
{
  g_clear_pointer (&record->value, g_free);
  memset (record, 0, sizeof (*record));
}

void
validity_record_children_clear (ValidityRecordChildren *children)
{
  g_clear_pointer (&children->children, g_free);
  memset (children, 0, sizeof (*children));
}

/* ================================================================
 * Command builders
 *
 * Each function allocates and returns a binary command payload.
 * The caller must g_free() the result.
 * ================================================================ */

/* cmd 0x45: DB info */
guint8 *
validity_db_build_cmd_info (gsize *out_len)
{
  guint8 *cmd = g_new0 (guint8, 1);

  cmd[0] = VCSFW_CMD_DB_INFO;
  *out_len = 1;

  return cmd;
}

/* cmd 0x4B: Get user storage
 * Format: 0x4B | dbid(2LE) | name_len(2LE) | name(NUL-terminated) */
guint8 *
validity_db_build_cmd_get_user_storage (const gchar *name,
                                        gsize       *out_len)
{
  gsize name_len = 0;
  gsize cmd_len;
  guint8 *cmd;

  if (name && name[0] != '\0')
    name_len = strlen (name) + 1; /* include NUL terminator */

  cmd_len = 1 + 2 + 2 + name_len;
  cmd = g_new0 (guint8, cmd_len);

  cmd[0] = VCSFW_CMD_GET_USER_STORAGE;
  FP_WRITE_UINT16_LE (&cmd[1], 0);          /* dbid = 0 (lookup by name) */
  FP_WRITE_UINT16_LE (&cmd[3], name_len);
  if (name_len > 0)
    memcpy (&cmd[5], name, name_len);

  *out_len = cmd_len;
  return cmd;
}

/* cmd 0x4A: Get user by dbid
 * Format: 0x4A | dbid(2LE) | 0(2LE) | 0(2LE) */
guint8 *
validity_db_build_cmd_get_user (guint16  dbid,
                                gsize   *out_len)
{
  guint8 *cmd = g_new0 (guint8, 7);

  cmd[0] = VCSFW_CMD_GET_USER;
  FP_WRITE_UINT16_LE (&cmd[1], dbid);
  FP_WRITE_UINT16_LE (&cmd[3], 0);
  FP_WRITE_UINT16_LE (&cmd[5], 0);

  *out_len = 7;
  return cmd;
}

/* cmd 0x4A: Lookup user by identity within a storage
 * Format: 0x4A | 0(2LE) | storage_dbid(2LE) | identity_len(2LE) | identity */
guint8 *
validity_db_build_cmd_lookup_user (guint16       storage_dbid,
                                   const guint8 *identity,
                                   gsize         identity_len,
                                   gsize        *out_len)
{
  gsize cmd_len = 1 + 2 + 2 + 2 + identity_len;
  guint8 *cmd = g_new0 (guint8, cmd_len);

  cmd[0] = VCSFW_CMD_GET_USER;
  FP_WRITE_UINT16_LE (&cmd[1], 0);            /* dbid = 0 (lookup by identity) */
  FP_WRITE_UINT16_LE (&cmd[3], storage_dbid);
  FP_WRITE_UINT16_LE (&cmd[5], identity_len);
  if (identity_len > 0)
    memcpy (&cmd[7], identity, identity_len);

  *out_len = cmd_len;
  return cmd;
}

/* cmd 0x49: Get record value
 * Format: 0x49 | dbid(2LE) */
guint8 *
validity_db_build_cmd_get_record_value (guint16  dbid,
                                        gsize   *out_len)
{
  guint8 *cmd = g_new0 (guint8, 3);

  cmd[0] = VCSFW_CMD_GET_RECORD_VALUE;
  FP_WRITE_UINT16_LE (&cmd[1], dbid);

  *out_len = 3;
  return cmd;
}

/* cmd 0x46: Get record children
 * Format: 0x46 | dbid(2LE) */
guint8 *
validity_db_build_cmd_get_record_children (guint16  dbid,
                                           gsize   *out_len)
{
  guint8 *cmd = g_new0 (guint8, 3);

  cmd[0] = VCSFW_CMD_GET_RECORD_CHILDREN;
  FP_WRITE_UINT16_LE (&cmd[1], dbid);

  *out_len = 3;
  return cmd;
}

/* cmd 0x47: New record
 * Format: 0x47 | parent(2LE) | type(2LE) | storage(2LE) | data_len(2LE) | data */
guint8 *
validity_db_build_cmd_new_record (guint16       parent,
                                  guint16       type,
                                  guint16       storage,
                                  const guint8 *data,
                                  gsize         data_len,
                                  gsize        *out_len)
{
  gsize cmd_len = 1 + 2 + 2 + 2 + 2 + data_len;
  guint8 *cmd = g_new0 (guint8, cmd_len);

  cmd[0] = VCSFW_CMD_NEW_RECORD;
  FP_WRITE_UINT16_LE (&cmd[1], parent);
  FP_WRITE_UINT16_LE (&cmd[3], type);
  FP_WRITE_UINT16_LE (&cmd[5], storage);
  FP_WRITE_UINT16_LE (&cmd[7], data_len);
  if (data_len > 0)
    memcpy (&cmd[9], data, data_len);

  *out_len = cmd_len;
  return cmd;
}

/* cmd 0x48: Delete record
 * Format: 0x48 | dbid(2LE) */
guint8 *
validity_db_build_cmd_del_record (guint16  dbid,
                                  gsize   *out_len)
{
  guint8 *cmd = g_new0 (guint8, 3);

  cmd[0] = VCSFW_CMD_DEL_RECORD;
  FP_WRITE_UINT16_LE (&cmd[1], dbid);

  *out_len = 3;
  return cmd;
}

/* cmd 0x1a: Call cleanups (commit pending writes) */
guint8 *
validity_db_build_cmd_call_cleanups (gsize *out_len)
{
  guint8 *cmd = g_new0 (guint8, 1);

  cmd[0] = 0x1a;
  *out_len = 1;

  return cmd;
}

/* cmd 0x69: Create enrollment / End enrollment
 * Format: 0x69 | flag(4LE)
 * start=TRUE: flag=1, start=FALSE: flag=0 */
guint8 *
validity_db_build_cmd_create_enrollment (gboolean start,
                                         gsize   *out_len)
{
  guint8 *cmd = g_new0 (guint8, 5);

  cmd[0] = VCSFW_CMD_CREATE_ENROLLMENT;
  FP_WRITE_UINT32_LE (&cmd[1], start ? 1 : 0);

  *out_len = 5;
  return cmd;
}

/* cmd 0x68: Enrollment update start
 * Format: 0x68 | key(4LE) | 0(4LE) */
guint8 *
validity_db_build_cmd_enrollment_update_start (guint32  key,
                                               gsize   *out_len)
{
  guint8 *cmd = g_new0 (guint8, 9);

  cmd[0] = VCSFW_CMD_ENROLLMENT_UPDATE_START;
  FP_WRITE_UINT32_LE (&cmd[1], key);
  FP_WRITE_UINT32_LE (&cmd[5], 0);

  *out_len = 9;
  return cmd;
}

/* cmd 0x6B: Enrollment update (with template data)
 * Format: 0x6B | prev_data */
guint8 *
validity_db_build_cmd_enrollment_update (const guint8 *prev_data,
                                         gsize         prev_len,
                                         gsize        *out_len)
{
  gsize cmd_len = 1 + prev_len;
  guint8 *cmd = g_new0 (guint8, cmd_len);

  cmd[0] = VCSFW_CMD_ENROLLMENT_UPDATE;
  if (prev_len > 0)
    memcpy (&cmd[1], prev_data, prev_len);

  *out_len = cmd_len;
  return cmd;
}

/* cmd 0x51: Get program status
 * Format: 0x51 | flags(4bytes)
 * extended=FALSE: 00000000, extended=TRUE: 00200000 */
guint8 *
validity_db_build_cmd_get_prg_status (gboolean extended,
                                      gsize   *out_len)
{
  guint8 *cmd = g_new0 (guint8, 5);

  cmd[0] = VCSFW_CMD_GET_PRG_STATUS;
  if (extended)
    cmd[2] = 0x20;  /* 0x00200000 LE = 00 00 20 00 */

  *out_len = 5;
  return cmd;
}

/* cmd 0x04: Capture stop */
guint8 *
validity_db_build_cmd_capture_stop (gsize *out_len)
{
  guint8 *cmd = g_new0 (guint8, 1);

  cmd[0] = VCSFW_CMD_CAPTURE_STOP;
  *out_len = 1;

  return cmd;
}

/* cmd 0x5E: Match finger
 * Format: 0x5E | type(1) | 0xFF | stg_id(2LE) | usr_id(2LE) | 1(2LE) | 0(2LE) | 0(2LE)
 * type=2 matches against any storage/user */
guint8 *
validity_db_build_cmd_match_finger (gsize *out_len)
{
  guint8 *cmd = g_new0 (guint8, 12);

  cmd[0] = VCSFW_CMD_MATCH_FINGER;
  cmd[1] = 0x02;  /* match type */
  cmd[2] = 0xFF;  /* match against all subtypes */
  FP_WRITE_UINT16_LE (&cmd[3], 0);   /* stg_id = any */
  FP_WRITE_UINT16_LE (&cmd[5], 0);   /* usr_id = any */
  FP_WRITE_UINT16_LE (&cmd[7], 1);   /* unknown, always 1 */
  FP_WRITE_UINT16_LE (&cmd[9], 0);
  /* cmd[11] already 0 from g_new0, total = 12 bytes
   * but python-validity uses 11 bytes: pack('<BBBHHHHH', ...) = 1+1+1+2+2+2+2+2 = 13
   * Actually: B(1)+B(1)+B(1)+H(2)+H(2)+H(2)+H(2)+H(2) = 13 */

  /* Correct: recalculate per python-validity format */
  g_free (cmd);

  cmd = g_new0 (guint8, 13);
  cmd[0] = VCSFW_CMD_MATCH_FINGER;
  cmd[1] = 0x02;
  cmd[2] = 0xFF;
  FP_WRITE_UINT16_LE (&cmd[3], 0);   /* stg_id */
  FP_WRITE_UINT16_LE (&cmd[5], 0);   /* usr_id */
  FP_WRITE_UINT16_LE (&cmd[7], 1);
  FP_WRITE_UINT16_LE (&cmd[9], 0);
  FP_WRITE_UINT16_LE (&cmd[11], 0);

  *out_len = 13;
  return cmd;
}

/* cmd 0x60: Get match result
 * Format: 0x60 | 00000000 */
guint8 *
validity_db_build_cmd_get_match_result (gsize *out_len)
{
  guint8 *cmd = g_new0 (guint8, 5);

  cmd[0] = VCSFW_CMD_GET_MATCH_RESULT;
  /* remaining 4 bytes are 0 */

  *out_len = 5;
  return cmd;
}

/* cmd 0x62: Match cleanup
 * Format: 0x62 | 00000000 */
guint8 *
validity_db_build_cmd_match_cleanup (gsize *out_len)
{
  guint8 *cmd = g_new0 (guint8, 5);

  cmd[0] = VCSFW_CMD_MATCH_CLEANUP;
  /* remaining 4 bytes are 0 */

  *out_len = 5;
  return cmd;
}

/* ================================================================
 * Response parsers
 *
 * All data parameters point PAST the 2-byte status.
 * ================================================================ */

/* Parse DB info response (cmd 0x45) */
gboolean
validity_db_parse_info (const guint8   *data,
                        gsize           data_len,
                        ValidityDbInfo *out)
{
  FpiByteReader reader;

  g_return_val_if_fail (data != NULL, FALSE);
  g_return_val_if_fail (out != NULL, FALSE);

  memset (out, 0, sizeof (*out));
  fpi_byte_reader_init (&reader, data, data_len);

  /* Header: unknown1(4LE) unknown0(4LE) total(4LE) used(4LE) free(4LE) records(2LE) nroots(2LE) = 0x18 bytes */
  if (data_len < 0x18)
    return FALSE;

  if (!fpi_byte_reader_get_uint32_le (&reader, &out->unknown1))
    return FALSE;
  if (!fpi_byte_reader_get_uint32_le (&reader, &out->unknown0))
    return FALSE;
  if (!fpi_byte_reader_get_uint32_le (&reader, &out->total))
    return FALSE;
  if (!fpi_byte_reader_get_uint32_le (&reader, &out->used))
    return FALSE;
  if (!fpi_byte_reader_get_uint32_le (&reader, &out->free_space))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->records))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->n_roots))
    return FALSE;

  /* Root record IDs */
  if (out->n_roots > 0)
    {
      out->roots = g_new0 (guint16, out->n_roots);
      for (guint16 i = 0; i < out->n_roots; i++)
        {
          if (!fpi_byte_reader_get_uint16_le (&reader, &out->roots[i]))
            {
              validity_db_info_clear (out);
              return FALSE;
            }
        }
    }

  return TRUE;
}

/* Parse user storage response (cmd 0x4B)
 * Format: recid(2LE) usercnt(2LE) namesz(2LE) unknown(2LE)
 *         usrtab[usercnt * 4 bytes] name[namesz bytes] */
gboolean
validity_db_parse_user_storage (const guint8         *data,
                                gsize                 data_len,
                                ValidityUserStorage  *out)
{
  FpiByteReader reader;
  guint16 name_sz, unknown;

  g_return_val_if_fail (data != NULL, FALSE);
  g_return_val_if_fail (out != NULL, FALSE);

  memset (out, 0, sizeof (*out));
  fpi_byte_reader_init (&reader, data, data_len);

  /* Header: 8 bytes */
  if (data_len < 8)
    return FALSE;

  if (!fpi_byte_reader_get_uint16_le (&reader, &out->dbid))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->user_count))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &name_sz))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &unknown))
    return FALSE;

  /* User table: 4 bytes per entry (dbid(2LE) + value_size(2LE)) */
  if (out->user_count > 0)
    {
      out->user_dbids = g_new0 (guint16, out->user_count);
      out->user_val_sizes = g_new0 (guint16, out->user_count);

      for (guint16 i = 0; i < out->user_count; i++)
        {
          if (!fpi_byte_reader_get_uint16_le (&reader, &out->user_dbids[i]) ||
              !fpi_byte_reader_get_uint16_le (&reader, &out->user_val_sizes[i]))
            {
              validity_user_storage_clear (out);
              return FALSE;
            }
        }
    }

  /* Name */
  if (name_sz > 0)
    {
      const guint8 *name_data;
      if (!fpi_byte_reader_get_data (&reader, name_sz, &name_data))
        {
          validity_user_storage_clear (out);
          return FALSE;
        }
      out->name = g_strndup ((const gchar *) name_data, name_sz);
    }

  return TRUE;
}

/* Parse user response (cmd 0x4A)
 * Format: recid(2LE) fingercnt(2LE) unknown(2LE) identitysz(2LE)
 *         fingertab[8 * fingercnt] identity[identitysz] */
gboolean
validity_db_parse_user (const guint8  *data,
                        gsize          data_len,
                        ValidityUser  *out)
{
  FpiByteReader reader;
  guint16 unknown, identity_sz;

  g_return_val_if_fail (data != NULL, FALSE);
  g_return_val_if_fail (out != NULL, FALSE);

  memset (out, 0, sizeof (*out));
  fpi_byte_reader_init (&reader, data, data_len);

  /* Header: 8 bytes */
  if (data_len < 8)
    return FALSE;

  if (!fpi_byte_reader_get_uint16_le (&reader, &out->dbid))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->finger_count))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &unknown))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &identity_sz))
    return FALSE;

  /* Finger table: 8 bytes per entry */
  if (out->finger_count > 0)
    {
      out->fingers = g_new0 (ValidityFingerEntry, out->finger_count);
      for (guint16 i = 0; i < out->finger_count; i++)
        {
          if (!fpi_byte_reader_get_uint16_le (&reader, &out->fingers[i].dbid) ||
              !fpi_byte_reader_get_uint16_le (&reader, &out->fingers[i].subtype) ||
              !fpi_byte_reader_get_uint16_le (&reader, &out->fingers[i].storage) ||
              !fpi_byte_reader_get_uint16_le (&reader, &out->fingers[i].value_size))
            {
              validity_user_clear (out);
              return FALSE;
            }
        }
    }

  /* Identity bytes */
  if (identity_sz > 0)
    {
      const guint8 *id_data;
      if (!fpi_byte_reader_get_data (&reader, identity_sz, &id_data))
        {
          validity_user_clear (out);
          return FALSE;
        }
      out->identity = g_memdup2 (id_data, identity_sz);
      out->identity_len = identity_sz;
    }

  return TRUE;
}

/* Parse record value response (cmd 0x49)
 * Format: dbid(2LE) type(2LE) storage(2LE) sz(2LE) pad(2bytes) value[sz] */
gboolean
validity_db_parse_record_value (const guint8      *data,
                                gsize              data_len,
                                ValidityDbRecord  *out)
{
  FpiByteReader reader;
  guint16 sz;
  guint16 pad;

  g_return_val_if_fail (data != NULL, FALSE);
  g_return_val_if_fail (out != NULL, FALSE);

  memset (out, 0, sizeof (*out));
  fpi_byte_reader_init (&reader, data, data_len);

  /* Header: 10 bytes (python-validity: unpack('<xxHHHHxx', rsp[:12])
   * but our data is already past status, so: HHHHxx = 10 bytes) */
  if (data_len < 10)
    return FALSE;

  if (!fpi_byte_reader_get_uint16_le (&reader, &out->dbid))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->type))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->storage))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &sz))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &pad))
    return FALSE;

  /* Value data */
  if (sz > 0)
    {
      const guint8 *val_data;
      if (!fpi_byte_reader_get_data (&reader, sz, &val_data))
        {
          validity_db_record_clear (out);
          return FALSE;
        }
      out->value = g_memdup2 (val_data, sz);
      out->value_len = sz;
    }

  return TRUE;
}

/* Parse record children response (cmd 0x46)
 * Format: dbid(2LE) type(2LE) storage(2LE) sz(2LE) cnt(2LE) pad(2bytes)
 *         children[cnt * 4 bytes: dbid(2LE) type(2LE)] */
gboolean
validity_db_parse_record_children (const guint8             *data,
                                   gsize                     data_len,
                                   ValidityRecordChildren   *out)
{
  FpiByteReader reader;
  guint16 sz, pad;

  g_return_val_if_fail (data != NULL, FALSE);
  g_return_val_if_fail (out != NULL, FALSE);

  memset (out, 0, sizeof (*out));
  fpi_byte_reader_init (&reader, data, data_len);

  /* Header: 12 bytes (python-validity: unpack('<xxHHHHHxx', rsp[:14])
   * past status: HHHH H xx = 12 bytes) */
  if (data_len < 12)
    return FALSE;

  if (!fpi_byte_reader_get_uint16_le (&reader, &out->dbid))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->type))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->storage))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &sz))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &out->child_count))
    return FALSE;
  if (!fpi_byte_reader_get_uint16_le (&reader, &pad))
    return FALSE;

  /* Child entries */
  if (out->child_count > 0)
    {
      out->children = g_new0 (ValidityRecordChild, out->child_count);
      for (guint16 i = 0; i < out->child_count; i++)
        {
          if (!fpi_byte_reader_get_uint16_le (&reader, &out->children[i].dbid) ||
              !fpi_byte_reader_get_uint16_le (&reader, &out->children[i].type))
            {
              validity_record_children_clear (out);
              return FALSE;
            }
        }
    }

  return TRUE;
}

/* Parse new record response (cmd 0x47)
 * Format: record_id(2LE) */
gboolean
validity_db_parse_new_record_id (const guint8 *data,
                                 gsize         data_len,
                                 guint16      *out_record_id)
{
  g_return_val_if_fail (data != NULL, FALSE);
  g_return_val_if_fail (out_record_id != NULL, FALSE);

  if (data_len < 2)
    return FALSE;

  *out_record_id = FP_READ_UINT16_LE (data);
  return TRUE;
}

/* ================================================================
 * Identity helpers
 * ================================================================ */

/* Build a UUID-based identity for the sensor DB.
 *
 * python-validity uses Windows SIDs. For libfprint we use a UUID
 * encoded as a type-3 (SID-type) identity with zero-padding to
 * the Windows union minimum size of 0x4C bytes.
 *
 * Format: type(4LE) | len(4LE) | uuid_bytes(len) | padding */
guint8 *
validity_db_build_identity (const gchar *uuid_str,
                            gsize       *out_len)
{
  gsize uuid_len;
  gsize payload_len;
  gsize total_len;
  guint8 *buf;

  g_return_val_if_fail (uuid_str != NULL, NULL);

  uuid_len = strlen (uuid_str);

  /* type(4) + len(4) + uuid bytes */
  payload_len = 4 + 4 + uuid_len;

  /* Pad to minimum identity size as python-validity does */
  total_len = MAX (payload_len, VALIDITY_IDENTITY_MIN_SIZE);
  buf = g_new0 (guint8, total_len);

  FP_WRITE_UINT32_LE (&buf[0], VALIDITY_IDENTITY_TYPE_SID);
  FP_WRITE_UINT32_LE (&buf[4], uuid_len);
  memcpy (&buf[8], uuid_str, uuid_len);

  *out_len = total_len;
  return buf;
}

/* Build finger data for new_finger (from python-validity make_finger_data)
 *
 * Format:
 *   subtype(2LE) | flags=3(2LE) | tinfo_len(2LE) | 0x20(2LE)
 *   tag1=1(2LE) | len(2LE) | template_data
 *   tag2=2(2LE) | len(2LE) | tid
 *   padding[0x20 bytes] */
guint8 *
validity_db_build_finger_data (guint16       subtype,
                               const guint8 *template_data,
                               gsize         template_len,
                               const guint8 *tid,
                               gsize         tid_len,
                               gsize        *out_len)
{
  gsize template_block = 4 + template_len;  /* tag(2) + len(2) + data */
  gsize tid_block = 4 + tid_len;
  gsize tinfo_len = template_block + tid_block;
  gsize header_len = 8;  /* subtype(2) + flags(2) + tinfo_len(2) + 0x20(2) */
  gsize total = header_len + tinfo_len + 0x20;  /* + padding */
  guint8 *buf = g_new0 (guint8, total);
  gsize pos = 0;

  /* Header */
  FP_WRITE_UINT16_LE (&buf[pos], subtype);
  pos += 2;
  FP_WRITE_UINT16_LE (&buf[pos], 3);  /* flags */
  pos += 2;
  FP_WRITE_UINT16_LE (&buf[pos], tinfo_len);
  pos += 2;
  FP_WRITE_UINT16_LE (&buf[pos], 0x20);
  pos += 2;

  /* Template block */
  FP_WRITE_UINT16_LE (&buf[pos], 1);  /* tag */
  pos += 2;
  FP_WRITE_UINT16_LE (&buf[pos], template_len);
  pos += 2;
  if (template_len > 0)
    memcpy (&buf[pos], template_data, template_len);
  pos += template_len;

  /* TID block */
  FP_WRITE_UINT16_LE (&buf[pos], 2);  /* tag */
  pos += 2;
  FP_WRITE_UINT16_LE (&buf[pos], tid_len);
  pos += 2;
  if (tid_len > 0)
    memcpy (&buf[pos], tid, tid_len);
  pos += tid_len;

  /* Remaining 0x20 bytes are zero-filled from g_new0 */

  *out_len = total;
  return buf;
}

/* ================================================================
 * db_write_enable blob access
 * ================================================================ */

const guint8 *
validity_db_get_write_enable_blob (gsize *out_len)
{
  *out_len = sizeof (db_write_enable_009a);
  return db_write_enable_009a;
}
