/*
 * Hardware Abstraction Layer for Validity/Synaptics VCSFW fingerprint sensors
 *
 * Per-device blob data, flash partition layouts, and pairing constants.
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

#pragma once

#include <glib.h>

/* Forward declaration from validity.h */
typedef enum {
  VALIDITY_HAL_DEV_90 = 0,
  VALIDITY_HAL_DEV_97,
  VALIDITY_HAL_DEV_9A,
  VALIDITY_HAL_DEV_9D,
} ValidityHalDeviceType;

/* Flash partition entry — matches python-validity PartitionInfo:
 *   id, type, access_lvl, offset, size */
typedef struct
{
  guint8  id;
  guint8  type;
  guint16 access_lvl;
  guint32 offset;
  guint32 size;
} ValidityPartition;

/* Per-device flash layout with partition table and RSA signature */
typedef struct
{
  const ValidityPartition *partitions;
  gsize                    num_partitions;
  const guint8            *partition_sig;
  gsize                    partition_sig_len;
} ValidityFlashLayout;

/* Per-device encrypted blobs and flash layout.
 * Some blobs may be NULL/0 if not available for the device. */
typedef struct
{
  guint16 vid;
  guint16 pid;

  /* init_hardcoded — sent during USB init (cmd prefix) */
  const guint8 *init_hardcoded;
  gsize         init_hardcoded_len;

  /* init_hardcoded_clean_slate — clean calibration variant */
  const guint8 *init_clean_slate;
  gsize         init_clean_slate_len;

  /* reset_blob — sent before pairing to reset device state */
  const guint8 *reset_blob;
  gsize         reset_blob_len;

  /* db_write_enable — sent before database writes */
  const guint8 *db_write_enable;
  gsize         db_write_enable_len;

  /* Flash partition layout for this device variant */
  const ValidityFlashLayout *flash_layout;
} ValidityDeviceDesc;

/* Number of flash partition entries in the standard layout */
#define VALIDITY_FLASH_NUM_PARTITIONS  5

/* Partition signature size (RSA-2048) */
#define VALIDITY_PARTITION_SIG_SIZE    256

/* Look up device descriptor by ValidityDeviceType enum.
 * Returns NULL if dev_type is out of range. */
const ValidityDeviceDesc *validity_hal_device_lookup (guint dev_type);

/* Look up device descriptor by USB VID/PID.
 * Returns NULL if no matching entry. */
const ValidityDeviceDesc *validity_hal_device_lookup_by_pid (guint16 vid,
                                                             guint16 pid);
