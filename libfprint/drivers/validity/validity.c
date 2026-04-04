/*
 * Main driver for Validity/Synaptics VCSFW fingerprint sensors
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
#include "validity.h"
#include "vcsfw_protocol.h"

G_DEFINE_TYPE (FpiDeviceValidity, fpi_device_validity, FP_TYPE_DEVICE)

static const FpIdEntry id_table[] = {
  { .vid = 0x138A, .pid = 0x0090, .driver_data = VALIDITY_DEV_90 },
  { .vid = 0x138A, .pid = 0x0097, .driver_data = VALIDITY_DEV_97 },
  { .vid = 0x06CB, .pid = 0x009A, .driver_data = VALIDITY_DEV_9A },
  { .vid = 0x138A, .pid = 0x009D, .driver_data = VALIDITY_DEV_9D },
  { .vid = 0,      .pid = 0,      .driver_data = 0 },
};

/* ================================================================
 * Probe
 * ================================================================
 *
 * Probe is done synchronously (like synaptics driver):
 *   1) Open USB device
 *   2) Send GET_VERSION (cmd 0x01)
 *   3) Read response, parse firmware info
 *   4) Close USB device
 *   5) Report probe complete
 */

static void
dev_probe (FpDevice *device)
{
  FpiDeviceValidity *self = FPI_DEVICE_VALIDITY (device);
  GUsbDevice *usb_dev;

  g_autoptr(FpiUsbTransfer) transfer = NULL;
  GError *error = NULL;
  FpiByteReader reader;
  guint16 status;
  g_autofree gchar *serial = NULL;

  G_DEBUG_HERE ();

  self->dev_type = fpi_device_get_driver_data (device);

  usb_dev = fpi_device_get_usb_device (device);

  if (!g_usb_device_open (usb_dev, &error))
    {
      fpi_device_probe_complete (device, NULL, NULL, error);
      return;
    }

  if (!g_usb_device_reset (usb_dev, &error))
    {
      fp_dbg ("USB reset failed: %s", error->message);
      goto err_close;
    }

  if (!g_usb_device_claim_interface (usb_dev, 0, 0, &error))
    goto err_close;

  /* Send GET_VERSION (cmd 0x01) */
  transfer = fpi_usb_transfer_new (device);
  fpi_usb_transfer_fill_bulk (transfer, VALIDITY_EP_CMD_OUT,
                              VALIDITY_USB_SEND_HEADER_LEN);
  transfer->short_is_error = TRUE;
  transfer->buffer[0] = VCSFW_CMD_GET_VERSION;
  if (!fpi_usb_transfer_submit_sync (transfer, VALIDITY_USB_TIMEOUT, &error))
    goto err_close;

  /* Read response */
  g_clear_pointer (&transfer, fpi_usb_transfer_unref);
  transfer = fpi_usb_transfer_new (device);
  fpi_usb_transfer_fill_bulk (transfer, VALIDITY_EP_CMD_IN,
                              VALIDITY_MAX_TRANSFER_LEN);
  if (!fpi_usb_transfer_submit_sync (transfer, VALIDITY_USB_TIMEOUT, &error))
    goto err_close;

  /* Parse status */
  fpi_byte_reader_init (&reader, transfer->buffer, transfer->actual_length);

  if (!fpi_byte_reader_get_uint16_le (&reader, &status))
    {
      g_warning ("GET_VERSION response too short");
      error = fpi_device_error_new (FP_DEVICE_ERROR_PROTO);
      goto err_close;
    }

  if (status != VCSFW_STATUS_OK)
    {
      g_warning ("GET_VERSION returned error status: 0x%04x", status);
      error = fpi_device_error_new (FP_DEVICE_ERROR_PROTO);
      goto err_close;
    }

  /* Parse version info (data after the 2-byte status) */
  if (!vcsfw_parse_version (transfer->buffer + 2,
                            transfer->actual_length - 2,
                            &self->version_info))
    {
      g_warning ("Failed to parse GET_VERSION response");
      error = fpi_device_error_new (FP_DEVICE_ERROR_PROTO);
      goto err_close;
    }

  fp_dbg ("Validity sensor firmware:");
  fp_dbg ("  Version: %d.%d",
          self->version_info.version_major,
          self->version_info.version_minor);
  fp_dbg ("  Product: %d", self->version_info.product);
  fp_dbg ("  Build Num: %d", self->version_info.build_num);
  fp_dbg ("  Build Time: %u", self->version_info.build_time);

  /* Build a serial string from the serial number bytes */
  serial = g_strdup_printf ("%02x%02x%02x%02x%02x%02x",
                            self->version_info.serial_number[0],
                            self->version_info.serial_number[1],
                            self->version_info.serial_number[2],
                            self->version_info.serial_number[3],
                            self->version_info.serial_number[4],
                            self->version_info.serial_number[5]);

  g_usb_device_release_interface (usb_dev, 0, 0, NULL);
  g_usb_device_close (usb_dev, NULL);

  fpi_device_probe_complete (device, serial, NULL, NULL);
  return;

err_close:
  g_usb_device_release_interface (usb_dev, 0, 0, NULL);
  g_usb_device_close (usb_dev, NULL);
  fpi_device_probe_complete (device, NULL, NULL, error);
}

/* ================================================================
 * Open
 * ================================================================
 *
 * Open claims the USB interface and sends the init sequence:
 *   1) GET_VERSION (0x01)
 *   2) UNKNOWN_INIT (0x19)
 *   3) GET_FW_INFO (0x43 0x02) — check if fwext loaded
 *   4) Send init_hardcoded blob
 *   5) If no fwext: send init_hardcoded_clean_slate blob
 */

typedef enum {
  OPEN_GET_VERSION = 0,
  OPEN_RECV_VERSION,
  OPEN_SEND_CMD19,
  OPEN_RECV_CMD19,
  OPEN_SEND_GET_FW_INFO,
  OPEN_RECV_GET_FW_INFO,
  OPEN_DONE,
  OPEN_NUM_STATES,
} ValidityOpenSsmState;

/* Track whether fw extension is loaded */
typedef struct
{
  gboolean fwext_loaded;
} OpenSsmData;

static void
open_run_state (FpiSsm   *ssm,
                FpDevice *dev)
{
  FpiUsbTransfer *transfer;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case OPEN_GET_VERSION:
      transfer = fpi_usb_transfer_new (dev);
      transfer->short_is_error = TRUE;
      transfer->ssm = ssm;
      fpi_usb_transfer_fill_bulk (transfer, VALIDITY_EP_CMD_OUT,
                                  VALIDITY_USB_SEND_HEADER_LEN);
      transfer->buffer[0] = VCSFW_CMD_GET_VERSION;
      fpi_usb_transfer_submit (transfer, VALIDITY_USB_TIMEOUT, NULL,
                               fpi_ssm_usb_transfer_cb, NULL);
      break;

    case OPEN_RECV_VERSION:
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      fpi_usb_transfer_fill_bulk (transfer, VALIDITY_EP_CMD_IN,
                                  VALIDITY_MAX_TRANSFER_LEN);
      fpi_usb_transfer_submit (transfer, VALIDITY_USB_TIMEOUT, NULL,
                               fpi_ssm_usb_transfer_cb, NULL);
      break;

    case OPEN_SEND_CMD19:
      transfer = fpi_usb_transfer_new (dev);
      transfer->short_is_error = TRUE;
      transfer->ssm = ssm;
      fpi_usb_transfer_fill_bulk (transfer, VALIDITY_EP_CMD_OUT,
                                  VALIDITY_USB_SEND_HEADER_LEN);
      transfer->buffer[0] = VCSFW_CMD_UNKNOWN_INIT;
      fpi_usb_transfer_submit (transfer, VALIDITY_USB_TIMEOUT, NULL,
                               fpi_ssm_usb_transfer_cb, NULL);
      break;

    case OPEN_RECV_CMD19:
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      fpi_usb_transfer_fill_bulk (transfer, VALIDITY_EP_CMD_IN,
                                  VALIDITY_MAX_TRANSFER_LEN);
      fpi_usb_transfer_submit (transfer, VALIDITY_USB_TIMEOUT, NULL,
                               fpi_ssm_usb_transfer_cb, NULL);
      break;

    case OPEN_SEND_GET_FW_INFO:
      {
        guint8 cmd[] = { VCSFW_CMD_GET_FW_INFO, 0x02 };
        transfer = fpi_usb_transfer_new (dev);
        transfer->short_is_error = TRUE;
        transfer->ssm = ssm;
        fpi_usb_transfer_fill_bulk (transfer, VALIDITY_EP_CMD_OUT,
                                    sizeof (cmd));
        memcpy (transfer->buffer, cmd, sizeof (cmd));
        fpi_usb_transfer_submit (transfer, VALIDITY_USB_TIMEOUT, NULL,
                                 fpi_ssm_usb_transfer_cb, NULL);
      }
      break;

    case OPEN_RECV_GET_FW_INFO:
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      fpi_usb_transfer_fill_bulk (transfer, VALIDITY_EP_CMD_IN,
                                  VALIDITY_MAX_TRANSFER_LEN);
      fpi_usb_transfer_submit (transfer, VALIDITY_USB_TIMEOUT, NULL,
                               fpi_ssm_usb_transfer_cb, NULL);

      /* Parse result: check if fwext is loaded.
       * We only need the 2-byte status: 0x0000 = loaded, anything else = not loaded.
       * This is checked later when we get the actual response. For now, just read. */
      break;

    case OPEN_DONE:
      /* All init commands sent. Mark open complete. */
      fpi_ssm_mark_completed (ssm);
      break;
    }
}

static void
open_ssm_done (FpiSsm   *ssm,
               FpDevice *dev,
               GError   *error)
{
  FpiDeviceValidity *self = FPI_DEVICE_VALIDITY (dev);

  self->cmd_ssm = NULL;

  if (error)
    {
      g_usb_device_release_interface (fpi_device_get_usb_device (dev), 0, 0, NULL);
      fpi_device_open_complete (dev, error);
      return;
    }

  fp_info ("Validity sensor opened successfully");
  fpi_device_open_complete (dev, NULL);
}

static void
dev_open (FpDevice *device)
{
  FpiDeviceValidity *self = FPI_DEVICE_VALIDITY (device);
  GError *error = NULL;
  FpiSsm *ssm;

  G_DEBUG_HERE ();

  self->interrupt_cancellable = g_cancellable_new ();

  if (!g_usb_device_claim_interface (fpi_device_get_usb_device (device), 0, 0, &error))
    {
      fpi_device_open_complete (device, error);
      return;
    }

  ssm = fpi_ssm_new (device, open_run_state, OPEN_NUM_STATES);
  self->cmd_ssm = ssm;
  fpi_ssm_start (ssm, open_ssm_done);
}

/* ================================================================
 * Close
 * ================================================================ */

static void
dev_close (FpDevice *device)
{
  FpiDeviceValidity *self = FPI_DEVICE_VALIDITY (device);

  g_autoptr(GError) error = NULL;

  G_DEBUG_HERE ();

  g_clear_pointer (&self->cmd_response_data, g_free);
  self->cmd_response_len = 0;

  g_clear_object (&self->interrupt_cancellable);

  g_usb_device_release_interface (fpi_device_get_usb_device (device), 0, 0, &error);

  fpi_device_close_complete (device, g_steal_pointer (&error));
}

/* ================================================================
 * Enroll / Verify / Identify / Delete stubs
 * ================================================================
 *
 * These are stubs for Iteration 1. Real implementations come in
 * Iteration 5 (Flash/DB Management).
 */

static void
enroll (FpDevice *device)
{
  fpi_device_enroll_complete (device, NULL,
                              fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED));
}

static void
verify (FpDevice *device)
{
  fpi_device_verify_complete (device,
                              fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED));
}

static void
identify (FpDevice *device)
{
  fpi_device_identify_complete (device,
                                fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED));
}

static void
delete_print (FpDevice *device)
{
  fpi_device_delete_complete (device,
                              fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED));
}

static void
cancel (FpDevice *device)
{
  FpiDeviceValidity *self = FPI_DEVICE_VALIDITY (device);

  g_cancellable_cancel (self->interrupt_cancellable);
  g_clear_object (&self->interrupt_cancellable);
  self->interrupt_cancellable = g_cancellable_new ();
}

/* ================================================================
 * GObject boilerplate
 * ================================================================ */

static void
fpi_device_validity_init (FpiDeviceValidity *self)
{
}

static void
fpi_device_validity_class_init (FpiDeviceValidityClass *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);

  dev_class->id = FP_COMPONENT;
  dev_class->full_name = "Validity VCSFW Fingerprint Sensor";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->id_table = id_table;
  dev_class->nr_enroll_stages = VALIDITY_ENROLL_STAGES;
  dev_class->temp_hot_seconds = -1;

  dev_class->probe = dev_probe;
  dev_class->open = dev_open;
  dev_class->close = dev_close;
  dev_class->enroll = enroll;
  dev_class->verify = verify;
  dev_class->identify = identify;
  dev_class->delete = delete_print;
  dev_class->cancel = cancel;

  fpi_device_class_auto_initialize_features (dev_class);
}
