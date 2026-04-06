/*
 * Enrollment state machine for Validity/Synaptics VCSFW sensors
 *
 * Implements the FpDevice::enroll virtual method. The enrollment flow:
 *   1. Create enrollment session on sensor (cmd 0x69)
 *   2. Loop VALIDITY_ENROLL_STAGES times:
 *      a. LED on, build capture cmd, send via TLS
 *      b. Wait for finger-down interrupt (EP 0x83)
 *      c. Wait for scan-complete interrupt
 *      d. Run enrollment_update_start (cmd 0x68)
 *      e. Send db_write_enable, enrollment_update (cmd 0x6B), cleanups
 *      f. Parse response for template/header/tid
 *      g. Report progress, enrollment_update_end (cmd 0x69 flag=0)
 *   3. When tid is returned: store user + finger in DB
 *   4. LED off, report FpPrint to libfprint
 *
 * Reference: python-validity sensor.py Sensor.enroll()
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
#include "fpi-print.h"
#include "validity.h"
#include "vcsfw_protocol.h"

/* Magic length for enrollment response parsing (hardcoded in DLL) */
#define ENROLLMENT_MAGIC_LEN 0x38

/* ================================================================
 * Interrupt helpers — read from EP 0x83
 * ================================================================ */

static void
interrupt_cb (FpiUsbTransfer *transfer,
              FpDevice       *device,
              gpointer        user_data,
              GError         *error)
{
  FpiDeviceValidity *self = FPI_DEVICE_VALIDITY (device);
  FpiSsm *ssm = user_data;
  guint8 int_type;
  int target_state = GPOINTER_TO_INT (fpi_ssm_get_data (ssm));

  if (error)
    {
      if (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
        {
          fpi_ssm_mark_failed (ssm,
                               fpi_device_error_new (FP_DEVICE_ERROR_REMOVED));
          g_error_free (error);
          return;
        }
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  if (transfer->actual_length < 1)
    {
      fpi_ssm_mark_failed (ssm,
                           fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
      return;
    }

  int_type = transfer->buffer[0];

  fp_dbg ("Interrupt: type=0x%02x (len=%" G_GSSIZE_FORMAT ")",
          int_type, transfer->actual_length);

  /* Check if this is the interrupt we're waiting for */
  if (int_type == (guint8) target_state)
    {
      /* Check scan-complete bit if waiting for type 3 */
      if (int_type == 3 && transfer->actual_length >= 3)
        {
          if (!(transfer->buffer[2] & VALIDITY_INT_SCAN_COMPLETE))
            {
              /* Not scan complete yet, keep waiting */
              goto read_again;
            }
        }
      fpi_ssm_next_state (ssm);
      return;
    }

  /* Type 0 = capture started, type 3 without scan_complete = in progress */
  if (int_type == 0 || int_type == 3)
    goto read_again;

  /* Unexpected interrupt type, keep listening */
  fp_dbg ("Ignoring unexpected interrupt type 0x%02x", int_type);

read_again:
  {
    FpiUsbTransfer *new_transfer = fpi_usb_transfer_new (device);
    fpi_usb_transfer_fill_interrupt (new_transfer, VALIDITY_EP_INT_IN,
                                     VALIDITY_USB_INT_DATA_SIZE);
    fpi_usb_transfer_submit (new_transfer, VALIDITY_USB_TIMEOUT,
                             self->interrupt_cancellable,
                             interrupt_cb, ssm);
  }
}

static void
start_interrupt_wait (FpiDeviceValidity *self,
                      FpiSsm            *ssm,
                      guint8             target_type)
{
  FpiUsbTransfer *transfer;

  /* Store the target interrupt type in ssm data temporarily.
   * We'll restore it after the wait. */
  fpi_ssm_set_data (ssm, GINT_TO_POINTER ((int) target_type), NULL);

  transfer = fpi_usb_transfer_new (FP_DEVICE (self));
  fpi_usb_transfer_fill_interrupt (transfer, VALIDITY_EP_INT_IN,
                                   VALIDITY_USB_INT_DATA_SIZE);
  fpi_usb_transfer_submit (transfer, VALIDITY_USB_TIMEOUT,
                           self->interrupt_cancellable,
                           interrupt_cb, ssm);
}

/* ================================================================
 * Enrollment response parsing
 *
 * The enrollment_update (cmd 0x6B) response contains tagged fields:
 *   While data remains:
 *     tag(2LE) | len(2LE) | data[MAGIC_LEN + len]
 *   tag 0 → template, tag 1 → header, tag 3 → tid (enrollment complete)
 * ================================================================ */

typedef struct
{
  guint8 *header;
  gsize   header_len;
  guint8 *template_data;
  gsize   template_len;
  guint8 *tid;
  gsize   tid_len;
} EnrollmentUpdateResult;

static void
enrollment_update_result_clear (EnrollmentUpdateResult *r)
{
  g_clear_pointer (&r->header, g_free);
  g_clear_pointer (&r->template_data, g_free);
  g_clear_pointer (&r->tid, g_free);
  memset (r, 0, sizeof (*r));
}

static gboolean
parse_enrollment_update_response (const guint8            *data,
                                  gsize                    data_len,
                                  EnrollmentUpdateResult  *result)
{
  gsize pos = 0;

  memset (result, 0, sizeof (*result));

  while (pos + 4 <= data_len)
    {
      guint16 tag = FP_READ_UINT16_LE (&data[pos]);
      guint16 len = FP_READ_UINT16_LE (&data[pos + 2]);
      gsize block_size = ENROLLMENT_MAGIC_LEN + len;

      if (pos + block_size > data_len)
        break;

      if (tag == 0)
        {
          /* Template: first MAGIC_LEN + len bytes */
          result->template_data = g_memdup2 (&data[pos], block_size);
          result->template_len = block_size;
        }
      else if (tag == 1)
        {
          /* Header: data after MAGIC_LEN */
          if (len > 0)
            {
              result->header = g_memdup2 (&data[pos + ENROLLMENT_MAGIC_LEN], len);
              result->header_len = len;
            }
        }
      else if (tag == 3)
        {
          /* TID: data after MAGIC_LEN — enrollment is complete */
          if (len > 0)
            {
              result->tid = g_memdup2 (&data[pos + ENROLLMENT_MAGIC_LEN], len);
              result->tid_len = len;
            }
        }

      pos += block_size;
    }

  return TRUE;
}

/* ================================================================
 * Enrollment SSM
 * ================================================================ */

static void
enroll_run_state (FpiSsm   *ssm,
                  FpDevice *dev)
{
  FpiDeviceValidity *self = FPI_DEVICE_VALIDITY (dev);

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case ENROLL_START:
      {
        /* cmd 0x69 flag=1: create enrollment session */
        gsize cmd_len;
        guint8 *cmd = validity_db_build_cmd_create_enrollment (TRUE, &cmd_len);
        self->enroll_key = 0;
        self->enroll_stage = 0;
        g_clear_pointer (&self->enroll_template, g_free);
        self->enroll_template_len = 0;

        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
        g_free (cmd);
      }
      break;

    case ENROLL_START_RECV:
      {
        if (self->cmd_response_status != VCSFW_STATUS_OK)
          {
            fp_warn ("create_enrollment failed: status=0x%04x",
                     self->cmd_response_status);
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
            return;
          }
        fpi_ssm_next_state (ssm);
      }
      break;

    case ENROLL_LED_ON:
      {
        gsize cmd_len;
        const guint8 *cmd = validity_capture_glow_start_cmd (&cmd_len);
        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
      }
      break;

    case ENROLL_LED_ON_RECV:
      /* Glow start doesn't need status check (best effort) */
      fpi_ssm_next_state (ssm);
      break;

    case ENROLL_BUILD_CAPTURE:
      {
        gsize cmd_len;
        guint8 *cmd = validity_capture_build_cmd_02 (&self->capture,
                                                     self->sensor.type_info,
                                                     VALIDITY_CAPTURE_ENROLL,
                                                     &cmd_len);
        if (!cmd)
          {
            fp_warn ("Failed to build enroll capture command");
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_GENERAL));
            return;
          }

        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
        g_free (cmd);
      }
      break;

    case ENROLL_CAPTURE_SEND:
      /* Capture command sent, now handled in RECV */
      fpi_ssm_next_state (ssm);
      break;

    case ENROLL_CAPTURE_RECV:
      {
        if (self->cmd_response_status != VCSFW_STATUS_OK)
          {
            fp_warn ("Capture command failed: status=0x%04x",
                     self->cmd_response_status);
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
            return;
          }

        /* Now wait for finger-down interrupt */
        fpi_ssm_next_state (ssm);
      }
      break;

    case ENROLL_WAIT_FINGER:
      /* Wait for interrupt type 2 (finger down) */
      start_interrupt_wait (self, ssm, VALIDITY_INT_FINGER_DOWN);
      break;

    case ENROLL_WAIT_SCAN_COMPLETE:
      /* Wait for interrupt type 3 with scan_complete bit */
      start_interrupt_wait (self, ssm, 3);
      break;

    case ENROLL_UPDATE_START:
      {
        /* cmd 0x68: enrollment_update_start(key) */
        gsize cmd_len;
        guint8 *cmd = validity_db_build_cmd_enrollment_update_start (
          self->enroll_key, &cmd_len);
        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
        g_free (cmd);
      }
      break;

    case ENROLL_UPDATE_START_RECV:
      {
        if (self->cmd_response_status != VCSFW_STATUS_OK)
          {
            fp_warn ("enrollment_update_start failed: status=0x%04x",
                     self->cmd_response_status);
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
            return;
          }

        /* Response: new_key(4LE) */
        if (self->cmd_response_data && self->cmd_response_len >= 4)
          self->enroll_key = FP_READ_UINT32_LE (self->cmd_response_data);

        fpi_ssm_next_state (ssm);
      }
      break;

    case ENROLL_DB_WRITE_ENABLE:
      {
        /* Send db_write_enable blob before enrollment_update */
        gsize blob_len;
        const guint8 *blob = validity_db_get_write_enable_blob (self->dev_type, &blob_len);
        vcsfw_tls_cmd_send (self, ssm, blob, blob_len, NULL);
      }
      break;

    case ENROLL_DB_WRITE_ENABLE_RECV:
      {
        if (self->cmd_response_status != VCSFW_STATUS_OK)
          {
            fp_warn ("db_write_enable failed: status=0x%04x",
                     self->cmd_response_status);
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
            return;
          }
        fpi_ssm_next_state (ssm);
      }
      break;

    case ENROLL_APPEND_IMAGE:
      {
        /* cmd 0x6B: enrollment_update with current template */
        gsize cmd_len;
        guint8 *cmd = validity_db_build_cmd_enrollment_update (
          self->enroll_template, self->enroll_template_len, &cmd_len);
        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
        g_free (cmd);
      }
      break;

    case ENROLL_APPEND_IMAGE_RECV:
      {
        if (self->cmd_response_status != VCSFW_STATUS_OK)
          {
            fp_warn ("enrollment_update failed: status=0x%04x",
                     self->cmd_response_status);
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
            return;
          }

        /* Parse the enrollment update response */
        if (self->cmd_response_data && self->cmd_response_len > 0)
          {
            EnrollmentUpdateResult result;

            if (parse_enrollment_update_response (self->cmd_response_data,
                                                  self->cmd_response_len,
                                                  &result))
              {
                /* Update template for next iteration */
                g_clear_pointer (&self->enroll_template, g_free);
                if (result.template_data)
                  {
                    self->enroll_template = g_steal_pointer (&result.template_data);
                    self->enroll_template_len = result.template_len;
                  }

                /* If tid is present, enrollment is complete */
                if (result.tid)
                  {
                    /* Store tid for finger creation */
                    /* tid stays in enroll_template context — we'll
                     * build finger data in the commit phase */
                    g_clear_pointer (&self->bulk_data, g_free);
                    self->bulk_data = g_steal_pointer (&result.tid);
                    self->bulk_data_len = result.tid_len;
                  }

                enrollment_update_result_clear (&result);
              }
          }

        fpi_ssm_next_state (ssm);
      }
      break;

    case ENROLL_CLEANUPS:
      {
        /* cmd 0x1a: call_cleanups after db_write_enable + enrollment_update */
        gsize cmd_len;
        guint8 *cmd = validity_db_build_cmd_call_cleanups (&cmd_len);
        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
        g_free (cmd);
      }
      break;

    case ENROLL_CLEANUPS_RECV:
      {
        /* Status 0x0491 = nothing to commit, which is OK */
        if (self->cmd_response_status != VCSFW_STATUS_OK &&
            self->cmd_response_status != 0x0491)
          {
            fp_warn ("call_cleanups failed: status=0x%04x",
                     self->cmd_response_status);
          }
        fpi_ssm_next_state (ssm);
      }
      break;

    case ENROLL_UPDATE_END:
      {
        /* cmd 0x69 flag=0: enrollment_update_end */
        gsize cmd_len;
        guint8 *cmd = validity_db_build_cmd_create_enrollment (FALSE, &cmd_len);
        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
        g_free (cmd);
      }
      break;

    case ENROLL_UPDATE_END_RECV:
      fpi_ssm_next_state (ssm);
      break;

    case ENROLL_LOOP_CHECK:
      {
        self->enroll_stage++;

        /* Report progress */
        fpi_device_enroll_progress (dev, self->enroll_stage, NULL, NULL);

        fp_info ("Enrollment stage %u/%u", self->enroll_stage,
                 VALIDITY_ENROLL_STAGES);

        /* If we have a TID, enrollment is complete — go to DB commit */
        if (self->bulk_data && self->bulk_data_len > 0)
          {
            fpi_ssm_jump_to_state (ssm, ENROLL_DB_WRITE_ENABLE2);
            return;
          }

        /* If we reached max stages without TID, that's an error */
        if (self->enroll_stage >= VALIDITY_ENROLL_STAGES)
          {
            fp_warn ("Enrollment did not complete within %u stages",
                     VALIDITY_ENROLL_STAGES);
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_GENERAL));
            return;
          }

        /* Loop back for next stage */
        fpi_ssm_jump_to_state (ssm, ENROLL_LED_ON);
      }
      break;

    case ENROLL_DB_WRITE_ENABLE2:
      {
        /* Enable DB writes for storing the finger record */
        gsize blob_len;
        const guint8 *blob = validity_db_get_write_enable_blob (self->dev_type, &blob_len);
        vcsfw_tls_cmd_send (self, ssm, blob, blob_len, NULL);
      }
      break;

    case ENROLL_DB_WRITE_ENABLE2_RECV:
      {
        if (self->cmd_response_status != VCSFW_STATUS_OK)
          {
            fp_warn ("db_write_enable for finger creation failed: 0x%04x",
                     self->cmd_response_status);
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
            return;
          }

        /* Proceed to create a new user record with a UUID identity.
         * python-validity: usr = db.new_user(identity) */
        fpi_ssm_next_state (ssm);
      }
      break;

    case ENROLL_CREATE_USER:
      {
        /* Create user with UUID identity via cmd 0x47 (new_record).
         * python-validity: usr = db.new_user(identity)
         * → new_record(stg.dbid, 5, stg.dbid, identity_to_bytes(identity))
         *
         * We generate a UUID for the user identity. */

        FpPrint *print = NULL;
        g_autofree guint8 *identity = NULL;
        gsize identity_len;

        fpi_device_get_enroll_data (dev, &print);

        /* Generate a UUID string for this enrollment.
         * Use g_uuid_string_random() for a unique per-enrollment identity. */
        g_autofree gchar *user_id = g_uuid_string_random ();

        identity = validity_db_build_identity (user_id, &identity_len);
        if (!identity)
          {
            fp_warn ("Failed to build identity for user '%s'", user_id);
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_GENERAL));
            return;
          }

        /* Store user_id in print for later retrieval (e.g. delete) */
        GVariant *data = g_variant_new_string (user_id);
        g_object_set_data_full (G_OBJECT (print), "validity-user-id",
                                g_variant_ref_sink (data),
                                (GDestroyNotify) g_variant_unref);

        /* cmd 0x47: new_record(parent=storage_dbid, type=5=user, storage=storage_dbid, data=identity) */
        gsize cmd_len;
        guint8 *cmd = validity_db_build_cmd_new_record (
          3,  /* root storage dbid (standard for StgWindsor) */
          VALIDITY_DB_RECORD_TYPE_USER,
          3,  /* storage */
          identity, identity_len,
          &cmd_len);
        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
        g_free (cmd);
      }
      break;

    case ENROLL_CREATE_USER_RECV:
      {
        if (self->cmd_response_status != VCSFW_STATUS_OK)
          {
            fp_warn ("create user failed: status=0x%04x",
                     self->cmd_response_status);
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
            return;
          }

        /* Parse the new user record ID — stash for finger creation */
        guint16 user_dbid;
        if (self->cmd_response_data &&
            validity_db_parse_new_record_id (self->cmd_response_data,
                                             self->cmd_response_len,
                                             &user_dbid))
          {
            fp_info ("Created user record: dbid=%u", user_dbid);
            self->enroll_user_dbid = user_dbid;
          }
        else
          {
            fp_warn ("Failed to parse new user record ID");
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
            return;
          }

        fpi_ssm_next_state (ssm);
      }
      break;

    case ENROLL_CREATE_FINGER:
      {
        FpPrint *print = NULL;
        FpFinger finger;

        fpi_device_get_enroll_data (dev, &print);
        finger = fp_print_get_finger (print);

        guint16 subtype = validity_finger_to_subtype (finger);
        guint16 user_dbid = self->enroll_user_dbid;

        /* Build finger data from template + tid */
        gsize finger_data_len;
        guint8 *finger_data = validity_db_build_finger_data (
          subtype,
          self->enroll_template, self->enroll_template_len,
          self->bulk_data, self->bulk_data_len,
          &finger_data_len);

        /* cmd 0x47: new_record(parent=user, type=0x0b, storage=3, data=finger_data)
         * python-validity: type 0xb becomes 0x6 due to db_write_enable magic */
        gsize cmd_len;
        guint8 *cmd = validity_db_build_cmd_new_record (
          user_dbid,
          0x0b,  /* finger type: becomes 0x06 after db_write_enable */
          3,     /* storage */
          finger_data, finger_data_len,
          &cmd_len);
        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
        g_free (cmd);
        g_free (finger_data);
      }
      break;

    case ENROLL_CREATE_FINGER_RECV:
      {
        if (self->cmd_response_status != VCSFW_STATUS_OK)
          {
            fp_warn ("create finger failed: status=0x%04x",
                     self->cmd_response_status);
            fpi_ssm_mark_failed (ssm,
                                 fpi_device_error_new (FP_DEVICE_ERROR_PROTO));
            return;
          }

        guint16 finger_dbid;
        if (self->cmd_response_data &&
            validity_db_parse_new_record_id (self->cmd_response_data,
                                             self->cmd_response_len,
                                             &finger_dbid))
          fp_info ("Created finger record: dbid=%u", finger_dbid);

        fpi_ssm_next_state (ssm);
      }
      break;

    case ENROLL_FINAL_CLEANUPS:
      {
        gsize cmd_len;
        guint8 *cmd = validity_db_build_cmd_call_cleanups (&cmd_len);
        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
        g_free (cmd);
      }
      break;

    case ENROLL_FINAL_CLEANUPS_RECV:
      fpi_ssm_next_state (ssm);
      break;

    case ENROLL_LED_OFF:
      {
        gsize cmd_len;
        const guint8 *cmd = validity_capture_glow_end_cmd (&cmd_len);
        vcsfw_tls_cmd_send (self, ssm, cmd, cmd_len, NULL);
      }
      break;

    case ENROLL_LED_OFF_RECV:
      fpi_ssm_next_state (ssm);
      break;

    case ENROLL_DONE:
      fpi_ssm_mark_completed (ssm);
      break;
    }
}

static void
enroll_ssm_done (FpiSsm   *ssm,
                 FpDevice *dev,
                 GError   *error)
{
  FpiDeviceValidity *self = FPI_DEVICE_VALIDITY (dev);

  if (error)
    {
      g_clear_pointer (&self->enroll_template, g_free);
      self->enroll_template_len = 0;
      g_clear_pointer (&self->bulk_data, g_free);
      self->bulk_data_len = 0;

      fpi_device_enroll_complete (dev, NULL, error);
      return;
    }

  /* Build FpPrint for the enrolled finger */
  FpPrint *print = NULL;

  fpi_device_get_enroll_data (dev, &print);

  /* Set the print metadata */
  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, TRUE);

  /* Store the user ID as driver data for later verify/identify */
  GVariant *user_id_var = g_object_get_data (G_OBJECT (print),
                                             "validity-user-id");
  if (user_id_var)
    {
      GDate *date = g_date_new ();
      g_date_set_time_t (date, time (NULL));
      fp_print_set_enroll_date (print, date);
      g_date_free (date);
    }

  g_clear_pointer (&self->enroll_template, g_free);
  self->enroll_template_len = 0;
  g_clear_pointer (&self->bulk_data, g_free);
  self->bulk_data_len = 0;

  fpi_device_enroll_complete (dev, g_object_ref (print), NULL);
}

void
validity_enroll (FpDevice *device)
{
  FpiSsm *ssm;

  G_DEBUG_HERE ();

  ssm = fpi_ssm_new (device, enroll_run_state, ENROLL_NUM_STATES);
  fpi_ssm_start (ssm, enroll_ssm_done);
}
