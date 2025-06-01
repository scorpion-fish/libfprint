/*
 * ChromeOS Fingerprint driver for libfprint
 *
 * Copyright (C) 2024 Abhinav Baid <abhinavbaid@gmail.com>
 * Copyright (C) 2024 Felix Niederer <felix@niederer.dev>
 * Copyright (C) 2025 Michael Evans <mike.67.442@gmail.com>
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

#define FP_COMPONENT "crfpmoc"

#include <glib-unix.h>
#include <sys/fcntl.h>
#include <sys/poll.h>

#include "crfpmoc.h"
#include "drivers_api.h"

struct _FpiDeviceCrfpMoc
{
  FpDevice      parent;
  FpiSsm       *task_ssm;
  GCancellable *interrupt_cancellable;
  int           fd;
  int           emul_fd;
  guint16       max_insize;
  guint16       max_outsize;
  guint16       max_templates;
  guint16       template_size;
};

G_DEFINE_TYPE (FpiDeviceCrfpMoc, fpi_device_crfpmoc, FP_TYPE_DEVICE)

/* State machine private data. All state machines get this and it is
 * cleared/freed at the completion of the state machine.
 */
struct crfpmoc_ssm_data
{
  FpiSsm           *ssm;
  FpiDeviceCrfpMoc *self;
  int               timeout;
  int               timeout_state;
  int               poll;
};

/* Data for the enroll state machine
 */
struct crfpmoc_enroll_data
{
  struct crfpmoc_ssm_data parent;
  FpPrint                *print; /* print template to be completed and returned */
  int                     stage; /* stage of enrollment */
};

/* Data for the verify state machine (not yet used)
 */
struct crfpmoc_verify_data
{
  struct crfpmoc_ssm_data parent;
  FpPrint                *match; /* print matched */
};

static const FpIdEntry crfpmoc_id_table[] = {
  {.udev_types = FPI_DEVICE_UDEV_SUBTYPE_MISC, .misc_name = "cros_fp"},
  {.udev_types = 0}
};

/* Define the variant data format and offsets for FpPrint */
#define CRFPMOC_PRINT_DATA_VARIANT_FMT "(@ay@ayqq)"
#define CRFPMOC_PRINT_DATA_VARIANT_PRINT_ID 0
#define CRFPMOC_PRINT_DATA_VARIANT_TEMPLATE 1

/* Clear and free the state machine private data
 */
static void
crfpmoc_ssm_data_free (void *arg)
{
  struct crfpmoc_ssm_data *data = (struct crfpmoc_ssm_data *) arg;

  /* Cancel any poll source */
  if (data->poll)
    {
      fp_dbg ("crfpmoc_ssm_data_free: remove poll source %d", data->poll);
      g_source_remove (data->poll);
    }

  /* Cancel any timeout source */
  if (data->timeout)
    {
      fp_dbg ("crfpmoc_ssm_data_free: remove timeout source %d", data->timeout);
      g_source_remove (data->timeout);
    }

  g_free (data);
}

/* Wrapper to start a sub-state machine after adding the private data. The data
 * can be supplied and is required to be crfpmoc_ssm_data or contain it as its
 * first member.
 */
static void
crfpmoc_ssm_start_subsm (FpiSsm *parent, FpiSsm *ssm, FpiDeviceCrfpMoc *self,
                         struct crfpmoc_ssm_data *data)
{
  if (data == NULL)
    data = g_malloc0 (sizeof (*data));
  data->self = self;
  data->ssm = ssm;
  fpi_ssm_set_data (ssm, data, crfpmoc_ssm_data_free);
  fpi_ssm_start_subsm (parent, ssm);
}

/* Wrapper to start a state machine after adding the private data. The data
 * can be supplied and is required to be crfpmoc_ssm_data or contain it as its
 * first member.
 */
static void
crfpmoc_ssm_start (FpiSsm *ssm, FpiDeviceCrfpMoc *self,
                   struct crfpmoc_ssm_data *data,
                   FpiSsmCompletedCallback cb)
{
  if (data == NULL)
    data = g_malloc0 (sizeof (*data));
  data->self = self;
  data->ssm = ssm;
  fpi_ssm_set_data (ssm, data, crfpmoc_ssm_data_free);
  fpi_ssm_start (ssm, cb);
}

static const gchar *const crfpmoc_meanings[] = {
  "SUCCESS",
  "INVALID_COMMAND",
  "ERROR",
  "INVALID_PARAM",
  "ACCESS_DENIED",
  "INVALID_RESPONSE",
  "INVALID_VERSION",
  "INVALID_CHECKSUM",
  "IN_PROGRESS",
  "UNAVAILABLE",
  "TIMEOUT",
  "OVERFLOW",
  "INVALID_HEADER",
  "REQUEST_TRUNCATED",
  "RESPONSE_TOO_BIG",
  "BUS_ERROR",
  "BUSY",
  "INVALID_HEADER_VERSION",
  "INVALID_HEADER_CRC",
  "INVALID_DATA_CRC",
  "DUP_UNAVAILABLE",
};

static const gchar *
crfpmoc_strresult (int i)
{
  if (i < 0 || i >= G_N_ELEMENTS (crfpmoc_meanings))
    return "<unknown>";
  return crfpmoc_meanings[i];
}

static const gchar *const crfpmoc_mkbp_event_names[] = {
  "KEY_MATRIX",
  "HOST_EVENT",
  "SENSOR_FIFO",
  "BUTTON",
  "SWITCH",
  "FINGERPRINT",
  "SYSRQ",
  "HOST_EVENT64",
  "CEC_EVENT",
  "CEC_MESSAGE",
  "DP_ALT_MODE_ENTERED",
  "ONLINE_CALIBRATION",
  "PCHG",
};

static const gchar *
crfpmoc_mkbp_event_strresult (int i)
{
  if (i < 0 || i >= G_N_ELEMENTS (crfpmoc_mkbp_event_names))
    return "<unknown>";
  return crfpmoc_mkbp_event_names[i];
}

static char *
crfpmoc_get_print_data_descriptor (FpPrint *print, gint8 template)
{
  const char *driver;
  const char *dev_id;

  driver = fp_print_get_driver (print);
  dev_id = fp_print_get_device_id (print);

  /* Caller is responsible for g_free() */
  return g_strdup_printf ("%s/%s/%d", driver, dev_id, template);
}

static void
crfpmoc_set_print_data (FpPrint *print, gint8 template_idx,
                        guint8 *template, size_t template_size)
{

  fp_dbg ("Setting print data");

  g_autofree gchar *descr = NULL;
  gsize descr_len = 0;
  GVariant *print_id_var = NULL;
  GVariant *fpi_data = NULL;
  GVariant *template_var = NULL;

  fpi_print_set_type (print, FPI_PRINT_RAW);

  descr = crfpmoc_get_print_data_descriptor (print, template_idx);
  descr_len = descr ? strlen (descr) : 0;

  fp_dbg ("template id %d, descr %p (%s)", template_idx, descr, descr ? descr : "");

  print_id_var = g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE, descr,
                                            descr_len, sizeof (guint8));

  if (template == NULL || template_size == 0)
    template_var = g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE, NULL, 0,
                                              sizeof (guint8)); // Empty array
  else
    template_var = g_variant_new_fixed_array (G_VARIANT_TYPE_BYTE, template,
                                              template_size, sizeof (guint8));

  fp_dbg ("crfpmoc_set_print_data: template %p, size %zd",
          template, template_size);

  fpi_data = g_variant_new (CRFPMOC_PRINT_DATA_VARIANT_FMT, print_id_var, template_var);

  g_object_set (print, "fpi-data", fpi_data, NULL);
}

static void
crfpmoc_get_print_data (FpPrint *print, guint8 **template,
                        size_t *template_size)
{
  g_autoptr(GVariant) fpi_data = NULL;
  g_autoptr(GVariant) template_var = NULL;
  g_autoptr(GVariant) print_id_var = NULL;
  const guint8 *template_data = NULL;
  const guint8 *print_id = NULL;
  gsize template_data_size = 0;
  gsize print_id_size = 0;

  if (template)
    *template = NULL;
  if (template_size)
    *template_size = 0;

  g_object_get (print, "fpi-data", &fpi_data, NULL);
  if (!fpi_data)
    {
      fp_warn ("No fpi-data found in the print object.");
      return;
    }

  print_id_var =
    g_variant_get_child_value (fpi_data,
                               CRFPMOC_PRINT_DATA_VARIANT_PRINT_ID);
  if (print_id_var)
    {
      print_id = g_variant_get_fixed_array (print_id_var, &print_id_size,
                                            sizeof (guint8));
      fp_dbg ("print id %.*s", (int) print_id_size, print_id);
    }

  if ((template_var =
         g_variant_get_child_value (fpi_data,
                                    CRFPMOC_PRINT_DATA_VARIANT_TEMPLATE)) == NULL)
    {
      fp_warn ("no template data in print!!");
    }
  else
    {
      template_data = g_variant_get_fixed_array (template_var, &template_data_size,
                                                 sizeof (guint8));
      fp_dbg ("template data %p, size %zd", template_data, template_data_size);
      if (template_data && template_data_size > 0)
        {
          /* Caller is responsible for g_free() */
          if (template)
            *template = g_memdup2 (template_data, template_data_size);
          if (template_size)
            *template_size = template_data_size;
        }
    }
}

/* Self test uses umockdev for replay of a captured sequence. At this
 * time umockdev supports cros_ec only for replay. We need to create
 * the sequence. Record all the ioctls for replay in the format
 * umockdev requires.
 */
static void
crfpmoc_umockdev_record (FpiDeviceCrfpMoc *self, int res,
                         int cmd, void *arg)
{
  g_autofree gchar *buffer = NULL;
  gsize size, bufsiz, len;
  struct crfpmoc_cros_ec_command_v2 *s_cmd =
    (struct crfpmoc_cros_ec_command_v2 *) arg;
  guchar *ptr = (guchar *) arg;

  if (self->emul_fd == -1)
    return;

  switch (cmd)
    {
    case CRFPMOC_CROS_EC_DEV_IOCXCMD_V2:
      size = (sizeof (*s_cmd) + s_cmd->insize);
      bufsiz = size * 2 + 48;
      buffer = g_malloc (bufsiz);
      len = snprintf (buffer, bufsiz, "CROS_EC_DEV_IOCXCMD_V2 %u ",
                      s_cmd->insize);
      g_assert (len < 48);

      /* Send the command */
      while (size > s_cmd->insize)
        {
          len += snprintf (&buffer[len], bufsiz - len, "%02X", *ptr++);
          size--;
        }

      /* Send the data. If this is a frame suppress the actual data for privacy */
      if (s_cmd->command == CRFPMOC_EC_CMD_FP_FRAME)
        {
          memset (&buffer[len], '0', size * 2);
          len += size * 2;
        }
      else
        {
          while (size > 0)
            {
              len += snprintf (&buffer[len], bufsiz - len, "%02X", *ptr++);
              size--;
            }
        }
      g_assert (len < bufsiz);
      buffer[len++] = '\n';
      if (write (self->emul_fd, buffer, len) != len)
        fp_dbg ("emulation trace write failed");
      break;

    default:
      break;
    }
}

static int
crfpmoc_ec_command (FpiDeviceCrfpMoc *self, int command,
                    int version, const void *outdata,
                    int outsize, void *indata, int insize,
                    GError **error)
{
  g_autofree struct crfpmoc_cros_ec_command_v2 *s_cmd = NULL;
  int r;

  g_assert (outsize == 0 || outdata != NULL);
  g_assert (insize == 0 || indata != NULL);

  s_cmd = g_malloc0 (sizeof (struct crfpmoc_cros_ec_command_v2) +
                     MAX (outsize, insize));
  g_assert (s_cmd != NULL);

  s_cmd->command = command;
  s_cmd->version = version;
  s_cmd->result = 0xff;
  s_cmd->outsize = outsize;
  s_cmd->insize = insize;
  if  (outdata != NULL)
    memcpy (s_cmd->data, outdata, outsize);

  r = ioctl (self->fd, CRFPMOC_CROS_EC_DEV_IOCXCMD_V2, s_cmd);
  crfpmoc_umockdev_record (self, r, CRFPMOC_CROS_EC_DEV_IOCXCMD_V2, s_cmd);

  if (r < 0)
    {
      fp_warn ("ioctl %d, errno %d (%s), EC result %d (%s)", r, errno,
               strerror (errno), s_cmd->result, crfpmoc_strresult (s_cmd->result));
    }
  else
    {
      if (indata != NULL)
        memcpy (indata, s_cmd->data, MIN (r, insize));
      if (s_cmd->result != EC_RES_SUCCESS)
        {
          fp_dbg ("EC result %d (%s)", s_cmd->result,
                  crfpmoc_strresult (s_cmd->result));
          r = -CRFPMOC_EECRESULT - s_cmd->result;
        }
    }

  if (r < 0)
    {
      g_propagate_error (error,
                         fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL, "%s",
                                                   crfpmoc_strresult (s_cmd->result)));
    }
  else
    {
      r = s_cmd->result;
    }

  return r;
}

/* Completion callback for event reporting. Get the event and decode
 * for now. The function may be used with timeout support and if so
 * the timeout needs to be cancelled here. The state machine that
 * requested the poll is passed as an argument. Use the private data
 * to see if a timeout is active.
 */
static gboolean
crfpmoc_read_bytes (gint fd, GIOCondition condition,
                    gpointer user_data)
{
  FpiSsm *ssm = (FpiSsm *) user_data;
  struct crfpmoc_ssm_data *data = fpi_ssm_get_data (ssm);
  int rv;
  gint event;
  gboolean has_more;
  struct crfpmoc_ec_response_get_next_event_v1 buffer = {0};

  fp_dbg ("crfpmoc_read_bytes: called");

  /* If there is an active timeout on this state machine remove it */
  if (data->timeout)
    {
      fp_dbg ("crfpmoc_read_bytes: remove timeout source %d", data->timeout);
      g_source_remove (data->timeout);
      data->timeout = 0;
    }

  rv = read (fd, &buffer, sizeof (buffer));
  fp_dbg ("crfpmoc_read_bytes: read %d bytes", rv);

  if (rv == 0)
    {
      fp_warn ("Timeout waiting for MKBP event");
      fpi_ssm_mark_failed (ssm,
                           fpi_device_error_new (FP_DEVICE_ERROR_GENERAL));
      goto one_shot_out;
    }
  else if (rv < 0)
    {
      fp_warn ("Error polling for MKBP event");
      fpi_ssm_mark_failed (ssm,
                           fpi_device_error_new (FP_DEVICE_ERROR_GENERAL));
      goto one_shot_out;
    }

  event = buffer.event_type & CRFPMOC_EC_MKBP_EVENT_TYPE_MASK;
  has_more = buffer.event_type & CRFPMOC_EC_MKBP_HAS_MORE_EVENTS;

  fp_dbg ("MKBP event %d (%s) data, more %d",
          event, crfpmoc_mkbp_event_strresult (event), has_more);
  switch (buffer.event_type)
    {
    case CRFPMOC_EC_MKBP_EVENT_FINGERPRINT:
      fp_dbg ("crfpmoc_read_bytes: fingerprint 0x%08x", buffer.data.fp_events);

      /* Enroll mode
       */
      if (buffer.data.fp_events & CRFPMOC_EC_MKBP_FP_ENROLL)
        {
          guint error = CRFPMOC_EC_MKBP_FP_ERRCODE (buffer.data.fp_events);
          const gchar *reason = NULL;

          fp_dbg ("  Enroll progress %d", CRFPMOC_EC_MKBP_FP_ENROLL_PROGRESS (buffer.data.fp_events));
          switch (error)
            {
            case CRFPMOC_EC_MKBP_FP_ERR_ENROLL_OK:
              reason = "OK";
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_ENROLL_LOW_QUALITY:
              reason = "LOW QUALITY";
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_ENROLL_IMMOBILE:
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_ENROLL_LOW_COVERAGE:
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_ENROLL_INTERNAL:
              break;
            }
          fp_dbg ("    status: %d (%s)", error, reason ? reason : "");
        }

      /* Match mode
       */
      if (buffer.data.fp_events & CRFPMOC_EC_MKBP_FP_MATCH)
        {
          guint error = CRFPMOC_EC_MKBP_FP_ERRCODE (buffer.data.fp_events);
          guint index = CRFPMOC_EC_MKBP_FP_MATCH_IDX (buffer.data.fp_events);
          const gchar *reason = NULL;

          fp_dbg ("  Match index %d, ok %s", index, error & 1 ? "yes" : "no");
          switch (error)
            {
            case CRFPMOC_EC_MKBP_FP_ERR_MATCH_NO:
              reason = "NO";
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_MATCH_NO_INTERNAL:
              reason = "INTERNAL";
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_MATCH_NO_TEMPLATES:
              reason = "TEMPLATES";
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_MATCH_NO_AUTH_FAIL:
              reason = "AUTH FAIL";
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_MATCH_NO_LOW_QUALITY:
              reason = "LOW QUALITY";
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_MATCH_NO_LOW_COVERAGE:
              reason = "LOW COVERAGE";
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_MATCH_YES:
              reason = "YES";
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_MATCH_YES_UPDATED:
              reason = "UPDATED";
              break;

            case CRFPMOC_EC_MKBP_FP_ERR_MATCH_YES_UPDATE_FAILED:
              reason = "UPDATE FAILED";
              break;
            }
          fp_dbg ("    status: %d (%s)", error, reason ? reason : "");
        }

      /* Finger down mode
       */
      if (buffer.data.fp_events & CRFPMOC_EC_MKBP_FP_FINGER_DOWN)
        fp_dbg ("  Finger down");

      /* Finger up mode
       */
      if (buffer.data.fp_events & CRFPMOC_EC_MKBP_FP_FINGER_UP)
        fp_dbg ("  Finger up");

      /* ??
       */
      if (buffer.data.fp_events & CRFPMOC_EC_MKBP_FP_IMAGE_READY)
        fp_dbg ("  Image ready");
      break;
    }
  /* Make sure we do not run in the callback context */
  fpi_ssm_next_state_delayed (ssm, 1);

one_shot_out:
  /* The call of this function with FALSE return will complete
   * the poll source. No need to remove it on close or cancel.
   */
  data->poll = 0;
  fp_dbg ("crfpmoc_read_bytes: return FALSE");
  return FALSE;

#ifdef LATER
rearm_out:
  /* Keep the poll source active */
  fp_dbg ("crfpmoc_read_bytes: return TRUE");
  return TRUE;
#endif
}

/* Enable device event reporting and queue a callback when there is
 * data available to read. The device will notify on mode changes
 * EC_FP_MODE_MATCH, EC_FP_MODE_ENROLL_*, EC_FP_MODE_CAPTURE,
 * EC_FP_MODE_FINGER_UP, EC_FP_MODE_FINGER_DOWN, maybe others ?
 */
static void
crfpmoc_ec_pollevent (FpiSsm *ssm, unsigned long mask)
{
  struct crfpmoc_ssm_data *data = fpi_ssm_get_data (ssm);
  FpiDeviceCrfpMoc *self = data->self;
  int rv;

  rv = ioctl (self->fd, CRFPMOC_CROS_EC_DEV_IOCEVENTMASK_V2, mask);
  if (rv < 0)
    {
      fp_dbg ("crfpmoc_ec_pollevent: ioctl failed %d", rv);
      fpi_ssm_next_state (self->task_ssm);
      return;
    }

  data->poll = g_unix_fd_add (self->fd, G_IO_IN, crfpmoc_read_bytes, ssm);
  fp_dbg ("crfpmoc_ec_pollevent: created poll source %d", data->poll);
}

/* Set the device to the specified mode, see above for list of modes.
 */
static gboolean
crfpmoc_cmd_fp_mode (FpiDeviceCrfpMoc *self, guint32 inmode,
                     guint32 *outmode, GError **error)
{
  struct crfpmoc_ec_params_fp_mode p;
  struct crfpmoc_ec_response_fp_mode r;
  gboolean rv;

  p.mode = inmode;
  rv = crfpmoc_ec_command (self, CRFPMOC_EC_CMD_FP_MODE, 0, &p, sizeof (p), &r,
                           sizeof (r), error);
  if (rv != EC_RES_SUCCESS)
    return FALSE;

  fp_dbg ("FP mode: (0x%x)", r.mode);
  if (outmode != NULL)
    *outmode = r.mode;

  return TRUE;
}

/* The device needs to have a seed set or it will not match. It is
 * not clear when the seed is invalidated so we check if it is set
 * prior to making this call. The call will fail if the seed is
 * already set.
 */
static gboolean
crfpmoc_cmd_fp_seed (FpiDeviceCrfpMoc *self, const char *seed,
                     GError **error)
{
  struct crfpmoc_ec_params_fp_seed p;
  gboolean rv;

  fp_dbg ("Setting seed '%s'", seed);

  if (strlen (seed) != CRFPMOC_FP_CONTEXT_TPM_BYTES)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                   "Seed length should be %d", CRFPMOC_FP_CONTEXT_TPM_BYTES);
      return FALSE;
    }

  p.struct_version = CRFPMOC_FP_TEMPLATE_FORMAT_VERSION;
  memset (p.seed, 0, CRFPMOC_FP_CONTEXT_TPM_BYTES);
  memcpy (p.seed, seed, CRFPMOC_FP_CONTEXT_TPM_BYTES);

  rv = crfpmoc_ec_command (self, CRFPMOC_EC_CMD_FP_SEED, 0, &p, sizeof (p), NULL,
                           0, error);

  if (rv != EC_RES_SUCCESS)
    return FALSE;

  return TRUE;
}

/* Set the device context. This seems to impact the encryption but it
 * is not clear if we should use a print specific seed (like the
 * print id) or a global value. We opt for the latter here.
 *
 * Note: setting the context will remove all templates.
 */
// TODO: should this be converted to a sub state machine instead of
// the sync completion ?
static gboolean
crfpmoc_fp_set_context (FpiDeviceCrfpMoc *self,
                        const char *context, GError **error)
{
  struct crfpmoc_ec_params_fp_context_v1 p;
  gboolean rv = FALSE;
  gint tries = 40;
  const guint base_sleep_us = 80000; // 80ms

  fp_dbg ("Setting context to '%s'", context);

  if (!context || strlen ((const gchar *) context) != sizeof (p.userid))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                   "Context must be exactly %zu bytes.", sizeof (p.userid));
      return FALSE;
    }

  p.action = CRFPMOC_FP_CONTEXT_ASYNC;
  memcpy (p.userid, context, sizeof (p.userid));

  rv = crfpmoc_ec_command (self, CRFPMOC_EC_CMD_FP_CONTEXT, 1, &p, sizeof (p),
                           NULL, 0, error);

  if (rv != EC_RES_SUCCESS)
    {
      g_prefix_error (error, "Initiating context setting failed: ");
      fp_dbg ("Initiating context setting failed. Error: %s", (*error)->message);
      return FALSE;
    }

  for (int i = 0; i < tries; i++)
    {
      guint sleep_us;

      if (i < 10)
        {
          sleep_us = base_sleep_us;
        }
      else if (i < 20)
        {
          // Linear increase from 80ms to 800ms
          double factor = 1.0 + 9.0 * (i - 10) / 9.0;
          sleep_us = (guint) (base_sleep_us * factor);
        }
      else
        {
          sleep_us = base_sleep_us * 10;
        }

      if (i >= 10)
        fp_warn ("Context setting is taking longer than expected. Attempt %d of %d",
                 (i + 1), tries);

      g_usleep (sleep_us);

      p.action = CRFPMOC_FP_CONTEXT_GET_RESULT;
      rv = crfpmoc_ec_command (self, CRFPMOC_EC_CMD_FP_CONTEXT, 1, &p, sizeof (p),
                               NULL, 0, error);

      if (rv == EC_RES_SUCCESS)
        {
          fp_dbg ("Context set successfully.");
          return TRUE;
        }

      if (strcmp ((*error)->message, "BUSY") != 0)
        {
          g_prefix_error (error, "Setting context failed: ");
          fp_warn ("Setting context failed. Error: %s", (*error)->message);
          return FALSE;
        }

      fp_dbg ("Context setting is still in progress. Attempt %d of %d", (i + 1),
              tries);
      g_clear_error (error);
      *error = NULL;
    }

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
               "Failed to set context: operation timed out.");
  return FALSE;
}

/* Get the device info, vendor, version, etc. Get the state of the
 * loaded templates and how many can be loaded as well as the size
 * of templates. All templates have the same size on a given device.
 */
static gboolean
crfpmoc_cmd_fp_info (FpiDeviceCrfpMoc *self,
                     guint16          *enrolled_templates,
                     guint16          *max_templates,
                     guint16          *template_size,
                     GError          **error)
{
  struct crfpmoc_ec_response_fp_info r;
  gchar vendor[5];
  const gchar *model = NULL;
  gboolean rv;

  rv = crfpmoc_ec_command (self, CRFPMOC_EC_CMD_FP_INFO, 1, NULL, 0, &r,
                           sizeof (r), error);
  if (rv != EC_RES_SUCCESS)
    return FALSE;

  vendor[0] = r.vendor_id;
  vendor[1] = r.vendor_id >> 8;
  vendor[2] = r.vendor_id >> 16;
  vendor[3] = r.vendor_id >> 24;
  vendor[4] = '\0';

  if (strcmp (vendor, "FPC ") == 0)
    {
      switch ((r.model_id >> 4) & 0xfff)
        {
        case 0x021:
          model = "FPC1025";
          break;

        case 0x011:
          model = "FPC1035";
          break;

        case 0x140:
          model = "FPC1145";
          break;
        }
    }
  fp_dbg ("Fingerprint sensor: vendor %s product %x model %x (%s) version %x",
          vendor, r.product_id, r.model_id, model ? model : "", r.version);
  fp_dbg ("Image: size %dx%d %d bpp", r.width, r.height, r.bpp);
  fp_dbg ("Templates: version %d size %d count %d/%d dirty bitmap %x",
          r.template_version, r.template_size, r.template_valid, r.template_max,
          r.template_dirty);

  if (enrolled_templates)
    *enrolled_templates = r.template_valid;
  if (max_templates)
    *max_templates = r.template_max;
  if (template_size)
    *template_size = r.template_size;
  return TRUE;
}

/* Get the current device statistics. This returns the match information
 * time of last capture, etc. This can be used to determine if the last
 * match was successful (as done in ectool). The completion MKBP event
 * also seems to return the match status so perhaps that could be used.
 */
static gboolean
crfpmoc_cmd_fp_stats (FpiDeviceCrfpMoc *self,
                      gint8 *template_idx, GError **error)
{
  struct crfpmoc_ec_response_fp_stats r;
  gboolean rv;

  rv = crfpmoc_ec_command (self, CRFPMOC_EC_CMD_FP_STATS, 0, NULL, 0, &r,
                           sizeof (r), error);
  if (rv != EC_RES_SUCCESS)
    return FALSE;

  fp_dbg ("crfpmoc_cmd_fp_stats: ts %llu us, cap %d us, match %d us (finger %d), overall %d us",
          (long long unsigned int) ((uint64_t) r.overall_t0.hi << 32 | r.overall_t0.lo),
          r.capture_time_us,
          r.matching_time_us,
          r.template_matched,
          r.overall_time_us);

  fp_dbg ("crfpmoc_cmd_fp_stats: invalid (0x%02x) %s",
          r.timestamps_invalid,
          r.timestamps_invalid & CRFPMOC_FPSTATS_MATCHING_INV ? "true" : "false");

  if (r.timestamps_invalid & CRFPMOC_FPSTATS_MATCHING_INV)
    {
      fp_dbg ("Last matching time: Invalid");
      *template_idx = -1;
    }
  else
    {
      fp_dbg ("Last matching time: %d us (finger: %d)", r.matching_time_us,
              r.template_matched);
      *template_idx = r.template_matched;
    }

  return TRUE;
}

/* Return the encryption status. This indicates if the seed and
 * context have been set.
 */
static gboolean
crfpmoc_cmd_fp_enc_status (FpiDeviceCrfpMoc *self,
                           guint32 *status, GError **error)
{
  struct crfpmoc_ec_response_fp_encryption_status resp = {0};
  gboolean rv;

  rv = crfpmoc_ec_command (self, CRFPMOC_EC_CMD_FP_ENC_STATUS, 0,
                           NULL, 0,
                           &resp, sizeof (resp),
                           error);
  if (rv != EC_RES_SUCCESS)
    return FALSE;

  fp_dbg ("crfpmoc_cmd_fp_enc_status: FPMCU encryption status: %d", resp.status);
  fp_dbg ("crfpmoc_cmd_fp_enc_status: valid flags: %d", resp.valid_flags);

  // TODO: do we need to mask the status with valid_flags ?
  if (resp.status == CRFPMOC_FP_ENC_STATUS_SEED_SET)
    fp_dbg ("crfpmoc_cmd_fp_enc_status: seed is already set");

  if (status == NULL)
    return FALSE;

  *status = resp.status;

  return TRUE;
}

/* Set the device seed if it has not already been set.
 */
static gboolean
crfmoc_cmd_fp_ensure_seed (FpiDeviceCrfpMoc *self,
                           const char *seed, GError **error)
{
  guint32 status;
  gboolean rv;

  fp_dbg ("crfmoc_cmd_fp_ensure_seed: checking if seed is set");
  rv = crfpmoc_cmd_fp_enc_status (self, &status, error);
  if (!rv)
    return rv;

  fp_dbg ("crfmoc_cmd_fp_ensure_seed: FPMCU encryption status: %d", status);

  // TODO: can there be other flags returned in the status ??
  if (status == 0)
    {
      fp_dbg ("crfmoc_cmd_fp_ensure_seed: seed is not set, setting seed");
      rv = crfpmoc_cmd_fp_seed (self, seed, error);
      if (!rv)
        return rv;
    }
  else
    {
      fp_dbg ("crfmoc_cmd_fp_ensure_seed: seed is already set");
    }

  return TRUE;
}

/* Debug function to print the protocol infomation.
 */
static void
crfpmoc_show_proto_info (struct crfpmoc_ec_response_get_protocol_info *protocol_info)
{
  gsize len = 0;
  gsize buflen = 256;
  g_autofree gchar *buffer = g_malloc (buflen);

  for (int i = 0; i < 32; i++)
    if (protocol_info->protocol_versions & (1ULL << i))
      len += snprintf (&buffer[len], buflen - len, "%s%d", len == 0 ? "" : ",", i);

  buffer[buflen - 1] = '\0';
  fp_dbg ("crfpmoc_show_proto_info: vers %s, max_out %d, max_in %d, flags 0x%08x",
          buffer,
          protocol_info->max_request_packet_size,
          protocol_info->max_response_packet_size,
          protocol_info->flags);
}

/* Return the max in and out sizes from the protocol info request. It
 * is assumed these values determine the size limits for commands.
 */
// Note: ectool uses a fixed smaller value either to work with older
// devices that do not support this request or some other reason.
static gboolean
crfpmoc_ec_max_size (FpiDeviceCrfpMoc *self,
                     guint16 *max_insize, guint16 *max_outsize,
                     GError **error)
{
  struct crfpmoc_ec_response_get_protocol_info protocol_info;
  gboolean rv;

  rv = crfpmoc_ec_command (self, CRFPMOC_EC_CMD_GET_PROTOCOL_INFO, 0, NULL, 0,
                           &protocol_info, sizeof (protocol_info), error);
  if (rv != EC_RES_SUCCESS)
    return FALSE;

  crfpmoc_show_proto_info (&protocol_info);
  if (max_insize)
    *max_insize = protocol_info.max_response_packet_size -
                  sizeof (struct crfpmoc_ec_host_response);
  if (max_outsize)
    *max_outsize = protocol_info.max_request_packet_size -
                   sizeof (struct crfpmoc_ec_host_response);

  return TRUE;
}

/* Stolen BSD sum algorithm. Used for debug to allow matching the
 * templates uploaded using ectool with the sum shell command.
 */
static uint16_t
crfpmoc_sum (guint16 sum, guint8 * buffer, gsize len)
{
  int checksum = sum;             /* The checksum mod 2^16. */
  int i;

  for (i = 0; i < len; i++)
    {
      checksum = (checksum >> 1) + ((checksum & 1) << 15);
      checksum += buffer[i];
      checksum &= 0xffff;       /* Keep it within bounds. */
    }
  return (guint16) checksum;
}

/* Download the last loaded template
 *
 * Issue the EC_CMD_FP_FRAME command to read the template. This is
 * done in max_insize chunks. The command will return EC_RES_BUSY
 * until the last chunk is read at which point it will return
 * EC_REC_SUCCESS. Any other response is considered an error.
 */
static gboolean
crfpmoc_fp_download_template (FpiDeviceCrfpMoc *self,
                              gint index, guint8 **out_buffer,
                              GError **error)
{
  struct crfpmoc_ec_params_fp_template p;
  gsize stride, size;
  g_autofree guint8 *buffer = NULL;
  guint8 *ptr;
  gboolean rv;
  const gint max_attempts = 3;
  gint num_attempts;
  gint template_idx = index + CRFPMOC_FP_FRAME_INDEX_TEMPLATE;
  guint16 sum = 0;

  *out_buffer = NULL;

  size = self->template_size;
  fp_dbg ("crfpmoc_fp_download_template: template size %zd", size);

  buffer = g_malloc0 (size);
  ptr = buffer;
  p.offset = template_idx << CRFPMOC_FP_FRAME_INDEX_SHIFT;
  while (size > 0)
    {
      // self->max_insize ??
      stride = MIN (CRFPMOC_EC_PROTO2_MAX_PARAM_SIZE, size);
      p.size = stride;
      num_attempts = 0;

      while (num_attempts < max_attempts)
        {
          num_attempts++;
          error = NULL;
          fp_dbg ("crfpmoc_fp_download_template: read %zd bytes at %lu, off 0x%04x",
                  stride, ptr - buffer, p.offset);
          rv = crfpmoc_ec_command (self, CRFPMOC_EC_CMD_FP_FRAME,
                                   0, &p, sizeof (p),
                                   ptr, stride,
                                   error);
          if (rv == EC_RES_SUCCESS)
            {
              fp_dbg ("crfpmoc_fp_download_template: frame done");
              break;
            }
          else if (rv == EC_RES_BUSY)
            {
              fp_dbg ("crfpmoc_fp_download_template: retry frame");
            }
          else
            {
              fp_dbg ("Unknown errror, stopping retrying");
              break;
            }
        }

      if (rv != EC_RES_SUCCESS)
        {
          g_free (buffer);
          return FALSE;
        }

      sum = crfpmoc_sum (sum, ptr, stride);

      p.offset += stride;
      size -= stride;
      ptr += stride;
    }

  fp_dbg ("crfpmoc_fp_download_template: done, %lu bytes read, sum %d", ptr - buffer, sum);

  *out_buffer = g_steal_pointer (&buffer);
  return TRUE;
}

/* Write a template to the device. This is done in max_outsize chunks.
 */
static gboolean
crfpmoc_fp_upload_template (FpiDeviceCrfpMoc *self,
                            const guint8     *template_data,
                            gsize             template_size,
                            GError          **error)
{
  struct crfpmoc_ec_params_fp_template *p = NULL;
  guint32 offset = 0;
  guint32 tlen;
  gboolean rv = FALSE;
  gsize struct_size;
  guint32 max_chunk;
  guint16 sum = 0;

  // self->max_outsize ??
  max_chunk = CRFPMOC_EC_PROTO2_MAX_PARAM_SIZE -
              offsetof (struct crfpmoc_ec_params_fp_template, data) - 4;

  while (template_size > 0)
    {
      tlen = MIN (max_chunk, template_size);

      struct_size = offsetof (struct crfpmoc_ec_params_fp_template, data) + tlen;
      /* Note g_autofree does not detect overwrite so dont use it here and
       * do the g_free manually
       */
      p = g_malloc0 (struct_size);

      p->offset = offset;
      p->size = tlen;

      template_size -= tlen;

      if (!template_size)
        p->size |= CRFPMOC_FP_TEMPLATE_COMMIT;

      memcpy (p->data, template_data + offset, tlen);
      sum = crfpmoc_sum (sum, p->data, tlen);

      fp_dbg ("crfpmoc_fp_upload_template: uploading %d bytes at %d", tlen, offset);
      rv = crfpmoc_ec_command (self, CRFPMOC_EC_CMD_FP_TEMPLATE, 0,
                               p, struct_size,
                               NULL, 0,
                               error);
      g_free (p);
      if (rv != EC_RES_SUCCESS)
        {
          g_prefix_error (error,
                          "Failed to upload template chunk at offset %u: ", offset);
          return FALSE;
        }

      offset += tlen;
    }

  fp_dbg ("crfpmoc_fp_upload_template: uploaded %d bytes, sum %d",
          offset, sum);

  return TRUE;
}

/* State machine support functions
 */

static void
crfpmoc_reset_device (FpDevice *device)
{
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);

  fp_dbg ("crfpmoc_reset_device");

  /* Cancel the running state machine, if any */
  if (self->task_ssm != NULL)
    fpi_ssm_mark_failed (self->task_ssm,
                         g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED, "Cancelled"));

  /* Issue reset */
  crfpmoc_cmd_fp_mode (self, 0, NULL, NULL);

  g_cancellable_cancel (self->interrupt_cancellable);
  g_clear_object (&self->interrupt_cancellable);
  self->interrupt_cancellable = g_cancellable_new ();
}

/* Enable event reporting for fingerprint events and queue up a
 * callback to read the next event.
 */
static void
crfpmoc_cmd_wait_event_fingerprint (FpiSsm *ssm)
{
  long event_type = CRFPMOC_EC_MKBP_EVENT_FINGERPRINT;

  crfpmoc_ec_pollevent (ssm, 1 << event_type);
}

/* State machines
 */

/* Generic task completion callback to report any errors. Only to be
 * used for top level tasks since it assumes it is completing
 * self->task_ssm.
 */
static void
crfpmoc_task_ssm_done (FpiSsm *ssm, FpDevice *device,
                       GError *error)
{
  fp_dbg ("Task SSM done");
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);

  g_assert (!self->task_ssm || self->task_ssm == ssm);
  self->task_ssm = NULL;

  if (error)
    fpi_device_action_error (device, error);
}

static void
crfpmoc_wait_for_device_idle (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);
  guint mode;
  GError *error = NULL;

  if (!crfpmoc_cmd_fp_mode (self, CRFPMOC_FP_MODE_DONT_CHANGE, &mode, &error))
    fpi_ssm_mark_failed (ssm, error);
  else if (mode == 0)
    fpi_ssm_next_state (ssm);
  else
    fpi_ssm_jump_to_state_delayed (ssm, fpi_ssm_get_cur_state (ssm), 100);
}

/* Convenience routine to make sure the seed and context are set
 */
static gboolean
crfpmoc_set_keys (FpiDeviceCrfpMoc *self, GError **error)
{
  gboolean r;

  r = crfmoc_cmd_fp_ensure_seed (self, CRFPMOC_DEFAULT_SEED, error);
  if (!r)
    return FALSE;

  r = crfpmoc_fp_set_context (self, CRFPMOC_DEFAULT_CONTEXT, error);
  if (!r)
    return FALSE;

  return TRUE;
}

static gint
crfpmoc_ssm_timeout (gpointer user_data)
{
  struct crfpmoc_ssm_data *data = (struct crfpmoc_ssm_data *) user_data;

  fp_dbg ("crfpmoc_ssm_timeout: timeout %d, move to state %d",
          data->timeout, data->timeout_state);

  /* Timeout should be cancelled, make sure cleanup does not see it */
  data->timeout = 0;

  /* If there is an active poller on this state machine remove it */
  if (data->poll)
    {
      fp_dbg ("crfpmoc_ssm_timeout: remove poll source %d", data->poll);
      g_source_remove (data->poll);
      data->poll = 0;
    }

  /* Is it ok to call the state machine from here ? If not make sure we exit first */
  fpi_ssm_jump_to_state_delayed (data->ssm, data->timeout_state, 1);
  return FALSE;
}

static void
handle_xxx_wait_finger_up (FpDevice         *device,
                           FpiDeviceCrfpMoc *self,
                           FpiSsm           *ssm,
                           int               state,
                           int               timeout)
{
  GError *error = NULL;
  guint32 mode;
  struct crfpmoc_ssm_data *data = fpi_ssm_get_data (ssm);

  data->timeout_state = state;
  data->timeout = g_timeout_add (timeout, crfpmoc_ssm_timeout, data);

  fp_dbg ("handle_xxx_wait_finger_up: start, added timeout %d", data->timeout);

  /* Tell the upper layers the used should remove finger. This does
   * not currently seem to do much. To actually get the upper layers
   * to prompt the user it seems a retry error needs to be returned
   * in a report.
   */
  fpi_device_report_finger_status_changes (device,
                                           FP_FINGER_STATUS_NONE,
                                           FP_FINGER_STATUS_NEEDED);

  if (!crfpmoc_cmd_fp_mode (self, CRFPMOC_FP_MODE_FINGER_UP, &mode, &error))
    fpi_ssm_mark_failed (self->task_ssm, error);

  crfpmoc_cmd_wait_event_fingerprint (ssm);
}

/* Clear storage state machine
 */

static void
crfpmoc_clear_storage_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);
  gboolean r;
  guint32 mode;
  GError *error = NULL;
  int state = fpi_ssm_get_cur_state (ssm);

  switch (state)
    {
    case CLEAR_STORAGE_SENSOR_RESET:
      fp_dbg ("crfpmoc_clear_storage_run_state: reset");
      /* Start with a reset just in case */
      r = crfpmoc_cmd_fp_mode (self, 0, &mode, &error);
      if (!r)
        {
          fpi_ssm_mark_failed (ssm, error);
        }
      else
        {
          fp_dbg ("crfpmoc_clear_storage_run_state: reset sensor");
          r = crfpmoc_cmd_fp_mode (self, CRFPMOC_FP_MODE_RESET_SENSOR, &mode, &error);
          if (!r)
            fpi_ssm_mark_failed (ssm, error);
          else
            fpi_ssm_next_state (ssm);
        }
      break;

    case CLEAR_STORAGE_SENSOR_WAIT:
      crfpmoc_wait_for_device_idle (ssm, device);
      break;

    case CLEAR_STORAGE_SENSOR_DONE:
      if (fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_CLEAR_STORAGE)
        {
          fp_dbg ("crfpmoc_clear_storage_run_state: clear_storage_complete");
          fpi_device_clear_storage_complete (device, NULL);
        }
      fpi_ssm_mark_completed (ssm);
      break;
    }
  fp_dbg ("crfpmoc_clear_storage_run_state: state %d return",
          state);
}

/* Finger up state machine
 */

static void
crfpmoc_finger_up_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);
  int state = fpi_ssm_get_cur_state (ssm);

  switch (state)
    {
    case FINGER_UP_START: /* State 0 */
      handle_xxx_wait_finger_up (device, self, ssm,
                                 FINGER_UP_TIMEOUT,
                                 5000);
      break;

    case FINGER_UP_DONE: /* State 1 */
      fpi_ssm_mark_completed (ssm);
      break;

    /* User has not lifted finger. Send a retry error to prompt them
     */
    case FINGER_UP_TIMEOUT: /* State 2 */
      fpi_ssm_mark_failed (ssm,
                           fpi_device_retry_new (FP_DEVICE_RETRY_REMOVE_FINGER));
      break;
    }
  fp_dbg ("crfpmoc_finger_up_run_state: state %d return",
          state);
}

/* Enroll state machine
 */

static void
handle_enroll_sensor_enroll (FpiSsm *ssm, FpiDeviceCrfpMoc *self)
{
  GError *error = NULL;
  guint32 mode;
  gboolean r = crfpmoc_cmd_fp_mode (self,
                                    CRFPMOC_FP_MODE_ENROLL_IMAGE |
                                    CRFPMOC_FP_MODE_ENROLL_SESSION,
                                    &mode, &error);

  if (!r)
    fpi_ssm_mark_failed (ssm, error);
  else
    fpi_ssm_next_state (ssm);
}

static void
handle_enroll_wait_enroll_complete (FpDevice         *device,
                                    FpiDeviceCrfpMoc *self)
{

  /* Sensor awaits the finger down
   */
  fpi_device_report_finger_status_changes (device,
                                           FP_FINGER_STATUS_NEEDED,
                                           FP_FINGER_STATUS_NONE);
  crfpmoc_cmd_wait_event_fingerprint (self->task_ssm);
}

static void
handle_enroll_sensor_check (FpiSsm *ssm, FpDevice      *device,
                            FpiDeviceCrfpMoc           *self,
                            struct crfpmoc_enroll_data *enroll_data)
{
  GError *error = NULL;
  guint32 mode;
  gboolean r =
    crfpmoc_cmd_fp_mode (self, CRFPMOC_FP_MODE_DONT_CHANGE, &mode, &error);

  if (!r)
    {
      fpi_ssm_mark_failed (ssm, error);
    }
  else
    {
      if (mode & CRFPMOC_FP_MODE_ENROLL_SESSION)
        {
          if (mode & CRFPMOC_FP_MODE_ENROLL_IMAGE)
            {
              fpi_ssm_jump_to_state (ssm, ENROLL_WAIT_ENROLL_COMPLETE);
            }
          else
            {
              fpi_device_report_finger_status_changes (device,
                                                       FP_FINGER_STATUS_PRESENT,
                                                       FP_FINGER_STATUS_NONE);

              enroll_data->stage++;
              fp_info ("Partial capture successful (%d/%d).", enroll_data->stage,
                       CRFPMOC_NR_ENROLL_STAGES);
              fpi_device_enroll_progress (device, enroll_data->stage,
                                          enroll_data->print, NULL);

              fpi_ssm_jump_to_state (ssm, ENROLL_SENSOR_ENROLL);
            }
        }
      else if (mode == 0)
        {
          fpi_device_report_finger_status_changes (device,
                                                   FP_FINGER_STATUS_PRESENT,
                                                   FP_FINGER_STATUS_NONE);

          fpi_ssm_next_state (ssm);
        }
      else
        {
          fpi_device_report_finger_status_changes (device,
                                                   FP_FINGER_STATUS_PRESENT,
                                                   FP_FINGER_STATUS_NONE);

          fpi_device_enroll_progress (device, enroll_data->stage, NULL,
                                      fpi_device_retry_new_msg (FP_DEVICE_RETRY_GENERAL,
                                                                "FP mode:  (0x%x)",
                                                                mode));

          fpi_ssm_jump_to_state (ssm, ENROLL_SENSOR_ENROLL);
        }
    }
}

static void
handle_enroll_commit (FpiSsm *ssm, FpDevice      *device,
                      FpiDeviceCrfpMoc           *self,
                      struct crfpmoc_enroll_data *enroll_data)
{
  GError *error = NULL;
  guint16 enrolled_templates = 0;
  g_autofree guint8 *template = NULL;

  crfpmoc_cmd_fp_info (self, &enrolled_templates, NULL, NULL, &error);
  fp_dbg ("Number of enrolled templates is: %d", enrolled_templates);

  g_autofree gchar *user_id = fpi_print_generate_user_id (enroll_data->print);
  fp_dbg ("New fingerprint ID: %s", user_id);

  g_object_set (enroll_data->print, "description", user_id, NULL);

  gboolean r = crfpmoc_fp_download_template (self, enrolled_templates - 1,
                                             &template, &error);

  if (!r)
    {
      fp_err ("Failed to download template");
      crfpmoc_set_print_data (enroll_data->print, enrolled_templates - 1, NULL, 0);
      fpi_ssm_mark_failed (ssm,
                           fpi_device_retry_new_msg (FP_DEVICE_RETRY_GENERAL,
                                                     "Failed to download template"));
    }
  else
    {
      crfpmoc_set_print_data (enroll_data->print, enrolled_templates - 1,
                              template, self->template_size);
    }

  fp_info ("handle_enroll_commit: enroll_complete");
  fpi_device_enroll_complete (device, g_object_ref (enroll_data->print), NULL);

  fpi_ssm_mark_completed (ssm);
}

static void
crfpmoc_enroll_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);
  struct crfpmoc_enroll_data *enroll_data = fpi_ssm_get_data (ssm);
  int state = fpi_ssm_get_cur_state (ssm);

  switch (state)
    {
    case ENROLL_SENSOR_ENROLL: /* State 0 */
      handle_enroll_sensor_enroll (ssm, self);
      break;

    case ENROLL_WAIT_ENROLL_COMPLETE: /* State 1 */
      handle_enroll_wait_enroll_complete (device, self);
      break;

#ifdef WAIT_ON_ENROLL
    /* During self test recording following an enroll with a verify
     * without lifting the finger seems to randomly fail. This
     * solves the issue but leaves the default enroll screen waiting
     * for the finger up with no user prompt. It will only complete
     * when the finger is removed. Seems to be a poor user interaction.
     */
    case ENROLL_WAIT_FINGER_UP: /* State 2 */
      handle_xxx_wait_finger_up (device, self, ssm);
      break;
#endif

    case ENROLL_SENSOR_CHECK: /* State 3 */
      handle_enroll_sensor_check (ssm, device, self, enroll_data);
      break;

    case ENROLL_COMMIT: /* State 4 */
      handle_enroll_commit (ssm, device, self, enroll_data);
      break;
    }
  fp_dbg ("crfpmoc_enroll_run_state: state %d return",
          state);
}

/* Verify/Identify state machine
 */

static void
handle_verify_clear_storage (FpiSsm *ssm, FpDevice *device,
                             FpiDeviceCrfpMoc *self)
{
  FpiSsm *sub = fpi_ssm_new (device, crfpmoc_clear_storage_run_state,
                             CLEAR_STORAGE_STATES);

  crfpmoc_ssm_start_subsm (self->task_ssm, sub, self, NULL);
}

static void
handle_verify_finger_up (FpiSsm *ssm, FpDevice *device,
                         FpiDeviceCrfpMoc *self)
{
  FpiSsm *sub = fpi_ssm_new (device, crfpmoc_finger_up_run_state,
                             FINGER_UP_STATES);

  crfpmoc_ssm_start_subsm (self->task_ssm, sub, self, NULL);
}

static void
handle_verify_set_seed (FpiSsm *ssm, FpDevice *device,
                        FpiDeviceCrfpMoc *self)
{
  GError *error = NULL;

  if (!crfpmoc_set_keys (self, &error))
    fpi_ssm_mark_failed (ssm, error);
  else
    fpi_ssm_next_state (ssm);
}

static void
handle_verify_upload_template (FpiSsm *ssm, FpDevice *device,
                               FpiDeviceCrfpMoc *self)
{
  GError *error = NULL;
  gboolean upload_successful = FALSE;
  g_autofree guint8 *template = NULL;
  size_t template_size = 0;
  FpPrint *print = NULL;
  GPtrArray *prints = NULL;

  gboolean is_identify =
    fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_IDENTIFY;

  if (is_identify)
    {
      fpi_device_get_identify_data (device, &prints);

      if (prints && prints->len > 0)
        {
          for (guint index = 0; index < prints->len && index < self->max_templates;
               index++)
            {
              print = g_ptr_array_index (prints, index);

              crfpmoc_get_print_data (print, &template, &template_size);

              if (crfpmoc_fp_upload_template (self, template, template_size,
                                              &error))
                {
                  fp_dbg ("uploaded template, %zd bytes", template_size);
                  upload_successful = TRUE;
                }
              else
                {
                  fp_warn ("Failed to upload template nr %d: %s", index, error->message);
                  /* Nothing more to do here */
                  fpi_ssm_mark_failed (ssm, error);
                  return;
                }
            }
        }
    }
  else
    {
      fpi_device_get_verify_data (device, &print);

      if (print)
        {
          crfpmoc_get_print_data (print, &template, &template_size);

          upload_successful = crfpmoc_fp_upload_template (self,
                                                          template, template_size,
                                                          &error);
          if (!upload_successful)
            {
              fp_warn ("Failed to upload template: %s",
                       error ? error->message : "Unknown error");

              /* Nothing more to do here */
              fpi_ssm_mark_failed (ssm, error);
              return;
            }
          else
            {
              fp_dbg ("uploaded template, %zd bytes", template_size);
            }
        }
      else
        {
          fp_warn ("No print data available for verification");
        }
    }

  /* identify can be called with empty gallery */
  if (!upload_successful)
    fp_err ("No template could be uploaded");

  fpi_ssm_next_state (ssm);
}

static void
handle_verify_sensor_match (FpiSsm *ssm, FpiDeviceCrfpMoc *self)
{
  GError *error = NULL;
  guint32 mode;
  gboolean r = crfpmoc_cmd_fp_mode (self, CRFPMOC_FP_MODE_MATCH, &mode, &error);

  if (!r)
    fpi_ssm_mark_failed (ssm, error);
  else
    fpi_ssm_next_state (ssm);
}

static void
handle_verify_wait_match_complete (FpDevice         *device,
                                   FpiDeviceCrfpMoc *self)
{

  /* Sensor awaits the finger down
   */
  fpi_device_report_finger_status_changes (device,
                                           FP_FINGER_STATUS_NEEDED,
                                           FP_FINGER_STATUS_NONE);
  crfpmoc_cmd_wait_event_fingerprint (self->task_ssm);
}

static void
handle_verify_sensor_check (FpiSsm *ssm, FpDevice *device,
                            FpiDeviceCrfpMoc *self)
{
  GError *error = NULL;
  guint32 mode;
  gboolean r =
    crfpmoc_cmd_fp_mode (self, CRFPMOC_FP_MODE_DONT_CHANGE, &mode, &error);

  if (!r)
    {
      fpi_ssm_mark_failed (ssm, error);
    }
  else
    {
      if (mode & CRFPMOC_FP_MODE_MATCH)
        {
          fpi_ssm_jump_to_state (ssm, VERIFY_WAIT_MATCH_COMPLETE);
        }
      else if (mode == 0)
        {
          fpi_device_report_finger_status_changes (device,
                                                   FP_FINGER_STATUS_PRESENT,
                                                   FP_FINGER_STATUS_NONE);
          fpi_ssm_next_state (ssm);
        }
      else
        {
          fpi_device_report_finger_status_changes (device,
                                                   FP_FINGER_STATUS_PRESENT,
                                                   FP_FINGER_STATUS_NONE);
          fpi_ssm_mark_failed (ssm,
                               fpi_device_retry_new_msg (FP_DEVICE_RETRY_GENERAL,
                                                         "FP mode: (0x%x)", mode));
        }
    }
}

/* Verify completion
 *   report (only retry errors can be reported)
 *     FPI_MATCH_SUCCESS
 *       error must be NULL
 *       print same as suppplied
 *     FPI_MATCH_FAIL
 *       error must be NULL
 *       print must be NULL
 *     FPI_MATCH_ERROR (retry)
 *       error must be valid retry domain
 *       print must be NULL
 *   complete
 *     FPI_MATCH_SUCCESS
 *     FPI_MATCH_FAIL
 *       error must be NULL
 *     FPI_MATCH_ERROR
 *       error must be same as report for retry, otherwise no report
 *       and non retry error
 *
 * Identify completion
 *   report (only retry errors can be reported)
 *     Successful match
 *       match from gallery that matched
 *       print from gallery that matched (we have no storage so cant
 *         match anything else)
 *       error must be NULL
 *     No match
 *       match must be NULL
 *       print must be NULL (we have no ability to return a print without enroll)
 *       error must be NULL
 *     Error
 *       match must be NULL
 *       print must be NULL (we have no ability to return a print without enroll)
 *       error must be valid retry domain
 *   complete
 *     Successful match
 *     No match
 *       error must be NULL
 *     Error
 *       error must be same as report for retry, otherwise no report
 *       and non retry error
 */
static void
handle_verify_check (FpiSsm *ssm, FpDevice *device,
                     FpiDeviceCrfpMoc *self)
{
  GError *error = NULL;
  gint8 template_idx = -1;
  gboolean is_identify =
    fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_IDENTIFY;
  GPtrArray *prints = NULL;
  FpPrint *print = NULL;
  guint16 enrolled_templates = 0;

  if (!crfpmoc_cmd_fp_info (self, &enrolled_templates, NULL, NULL, &error))
    {
      fp_dbg ("handle_verify_check: no info");
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  fp_dbg ("handle_verify_check: enrolled templates: %d", enrolled_templates);

  if (!crfpmoc_cmd_fp_stats (self, &template_idx, &error))
    {
      fp_dbg ("handle_verify_check: no stats");
      fpi_ssm_mark_failed (ssm, error);
      return;
    }

  if (template_idx == -1)
    {
      fp_info ("Print was not identified by the device");

      if (is_identify)
        fpi_device_identify_report (device, NULL, NULL, NULL);
      else
        fpi_device_verify_report (device, FPI_MATCH_FAIL, NULL, NULL);
    }
  else
    {
      fp_info ("Identify successful for template %d", template_idx);

      if (is_identify)
        {
          fpi_device_get_identify_data (device, &prints);
          if (prints && template_idx < (gint) prints->len)
            {
              fpi_device_identify_report (device,
                                          g_ptr_array_index (prints, template_idx),
                                          print, NULL);
            }
          else
            {
              // This should not occur as we can only match prints
              // from the gallery
              fp_warn ("Template index %d is out of range", template_idx);
              fpi_device_identify_report (device, NULL, NULL, NULL);
            }
        }
      else
        {
          fpi_device_get_verify_data (device, &print);
          fpi_device_verify_report (device, FPI_MATCH_SUCCESS, print, NULL);
        }
    }

  if (is_identify)
    {
      fp_dbg ("handle_verify_check: identify_complete");
      fpi_device_identify_complete (device, NULL);
    }
  else
    {
      fp_dbg ("handle_verify_check: verify_complete");
      fpi_device_verify_complete (device, NULL);
    }

  fpi_ssm_mark_completed (ssm);
}

static void
crfpmoc_verify_run_state (FpiSsm *ssm, FpDevice *device)
{
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);
  int state = fpi_ssm_get_cur_state (ssm);

  switch (state)
    {
    /* Make sure no residual templates are left in the sensor
     */
    case VERIFY_CLEAR_STORAGE:
      handle_verify_clear_storage (ssm, device, self);
      break;

    /* Make sure the finger is actually up
     */
    case VERIFY_FINGER_UP:
      handle_verify_finger_up (ssm, device, self);
      break;

    /* Set the seed and the context
     */
    case VERIFY_SET_SEED:
      handle_verify_set_seed (ssm, device, self);
      break;

    /* Upload the supplied template(s) for match
     */
    case VERIFY_UPLOAD_TEMPLATE:
      handle_verify_upload_template (ssm, device, self);
      break;

    /* Switch to match mode
     */
    case VERIFY_SENSOR_MATCH:
      handle_verify_sensor_match (ssm, self);
      break;

    /* Wait for the match to report completion event
     */
    case VERIFY_WAIT_MATCH_COMPLETE:
      handle_verify_wait_match_complete (device, self);
      break;

    /* Wait for the match mode to indicate complete
     */
    case VERIFY_SENSOR_CHECK:
      handle_verify_sensor_check (ssm, device, self);
      break;

    /* Get the match status and report it
     */
    case VERIFY_CHECK:
      handle_verify_check (ssm, device, self);
      break;
    }
  fp_dbg ("crfpmoc_verify_run_state: state %d return",
          state);
}

static void
crfpmoc_verify_ssm_done (FpiSsm *ssm, FpDevice *device,
                         GError *error)
{
  fp_dbg ("crfpmoc_verify_ssm_done");
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);

  g_assert (!self->task_ssm || self->task_ssm == ssm);
  self->task_ssm = NULL;

  /* If the state machine failed the report and completion was not
   * sent. Send it here.
   */
  if (error)
    {
      if (error->domain == FP_DEVICE_RETRY)
        {
          if (fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_VERIFY)
            fpi_device_verify_report (device, FPI_MATCH_ERROR, NULL, g_steal_pointer (&error));
          else
            fpi_device_identify_report (device, NULL, NULL, g_steal_pointer (&error));
        }

      if (fpi_device_get_current_action (device) == FPI_DEVICE_ACTION_VERIFY)
        {
          fp_dbg ("crfpmoc_verify_ssm_done: verify_complete");
          fpi_device_verify_complete (device, error);
        }
      else
        {
          fp_dbg ("crfpmoc_verify_ssm_done: identify_complete");
          fpi_device_identify_complete (device, error);
        }
    }
  crfpmoc_reset_device (device);
}

/* Device request handlers
 */

/* Handle the open device request.
 */
static void
crfpmoc_open (FpDevice *device)
{
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);
  GError *err = NULL;
  const char *file =
    fpi_device_get_udev_data (FP_DEVICE (device), FPI_DEVICE_UDEV_SUBTYPE_MISC);

  fp_dbg ("Opening device %s", file);

  self->interrupt_cancellable = g_cancellable_new ();

  int fd = open (file, O_RDWR);

  if (fd < 0)
    {
      g_set_error (&err, G_IO_ERROR, g_io_error_from_errno (errno),
                   "unable to open misc device");
      fp_dbg ("crfpmoc_open: open_complete");
      fpi_device_open_complete (device, err);
      return;
    }

  self->fd = fd;

  /* For testing we need to create the umockdev trace file ourselves
   * since there is no record support. There is playback support.
   */
  if (g_strcmp0 (g_getenv ("FP_DEVICE_EMULATION"), "1") == 0)
    self->emul_fd = creat ("/tmp/crfpmoc.ioctl", 0777);

  if (!crfpmoc_ec_max_size (self, &self->max_insize, &self->max_outsize, &err))
    fp_err ("Failed to get max insize/outsize");
  else if (!crfpmoc_cmd_fp_info (self,
                                 NULL,
                                 &self->max_templates,
                                 &self->template_size,
                                 &err))
    fp_err ("Failed to get max insize/outsize");

  fp_dbg ("crfpmoc_open: open_complete");
  fpi_device_open_complete (device, err);
}

/* Handle the device cancel request.
 */
static void
crfpmoc_cancel (FpDevice *device)
{
  fp_dbg ("Cancel");

  crfpmoc_reset_device (device);
}

/* Handle the device suspend request.
 */
static void
crfpmoc_suspend (FpDevice *device)
{
  fp_dbg ("Suspend");

  crfpmoc_reset_device (device);

  g_cancellable_cancel (fpi_device_get_cancellable (device));
  fp_dbg ("crfpmoc_suspend: suspend_complete");
  fpi_device_suspend_complete (device, NULL);
}

/* Handle the device close request.
 */
static void
crfpmoc_close (FpDevice *device)
{
  fp_dbg ("Closing device");
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);

  crfpmoc_reset_device (device);
  g_clear_object (&self->interrupt_cancellable);

  if (self->fd >= 0)
    {
      close (self->fd);
      self->fd = -1;
    }
  if (self->emul_fd >= 0)
    {
      close (self->emul_fd);
      self->emul_fd = -1;
    }
  fp_dbg ("crfpmoc_close: close_complete");
  fpi_device_close_complete (device, NULL);
}

/* Handle device verify or identify requests. These are very similar
 * only differing in request prints and report formats. The procedure
 * for each is identical.
 */
static void
crfpmoc_identify_verify (FpDevice *device)
{
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);

  fp_dbg ("Identify or Verify");

  g_assert (self->task_ssm == NULL);
  self->task_ssm = fpi_ssm_new (device, crfpmoc_verify_run_state, VERIFY_STATES);
  crfpmoc_ssm_start (self->task_ssm, self, NULL, crfpmoc_verify_ssm_done);
}

/* Handle device enroll request.
 */
static void
crfpmoc_enroll (FpDevice *device)
{
  fp_dbg ("Enroll");
  GError *error = NULL;
  gboolean r;
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);
  struct crfpmoc_enroll_data *enroll_data =
    g_malloc0 (sizeof (struct crfpmoc_enroll_data));

  r = crfpmoc_set_keys (self, &error);
  if (!r)
    {
      fp_dbg ("crfpmoc_enroll: enroll_complete");
      fpi_device_enroll_complete (device, NULL, error);
      return;
    }

  fpi_device_get_enroll_data (device, &enroll_data->print);
  enroll_data->stage = 0;

  g_assert (self->task_ssm == NULL);
  self->task_ssm =
    fpi_ssm_new (device, crfpmoc_enroll_run_state, ENROLL_STATES);
  crfpmoc_ssm_start (self->task_ssm, self,
                     (struct crfpmoc_ssm_data *) enroll_data,
                     crfpmoc_task_ssm_done);
}

/* Handle device clear storage request.
 */
static void
crfpmoc_clear_storage (FpDevice *device)
{
  fp_dbg ("Clear storage");
  FpiDeviceCrfpMoc *self = FPI_DEVICE_CRFPMOC (device);

  g_assert (self->task_ssm == NULL);
  self->task_ssm = fpi_ssm_new (device, crfpmoc_clear_storage_run_state,
                                CLEAR_STORAGE_STATES);
  crfpmoc_ssm_start (self->task_ssm, self, NULL, crfpmoc_task_ssm_done);
}

/* Handle device initialization. Called before any other device op.
 */
static void
fpi_device_crfpmoc_init (FpiDeviceCrfpMoc *self)
{
  memset (&self->task_ssm, 0,
          sizeof (*self) - offsetof (FpiDeviceCrfpMoc, task_ssm));
  self->fd = -1;
  self->emul_fd = -1;
}

/* Register the device. Note, this function is declared in the
 * G_DEFINE_TYPE macro and registered there.
 */
static void
fpi_device_crfpmoc_class_init (FpiDeviceCrfpMocClass *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);

  dev_class->id = FP_COMPONENT;
  dev_class->full_name = CRFPMOC_DRIVER_FULLNAME;

  dev_class->type = FP_DEVICE_TYPE_UDEV;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->id_table = crfpmoc_id_table;
  dev_class->nr_enroll_stages = CRFPMOC_NR_ENROLL_STAGES;
  dev_class->temp_hot_seconds = -1;

  dev_class->open = crfpmoc_open;
  dev_class->cancel = crfpmoc_cancel;
  dev_class->suspend = crfpmoc_suspend;
  // TODO: suspend but no resume ?? do we need either ?
  dev_class->close = crfpmoc_close;
  dev_class->enroll = crfpmoc_enroll;
  dev_class->identify = crfpmoc_identify_verify;
  dev_class->verify = crfpmoc_identify_verify;
  dev_class->clear_storage = crfpmoc_clear_storage;

  fpi_device_class_auto_initialize_features (dev_class);
}
