#include "vfs495-image.h"
#include "vfs495-protocol.h"

#include <math.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>

#define FRAME   272
#define HEADER  8

guint8 *
vfs495_frames_to_lines (const guint8 *plain, gsize len, const guint16 *descramble, int *n_lines,
                        Vfs495DecodeInfo *info)
{
  GByteArray *lines = g_byte_array_new ();
  guint frames = 0, gaps = 0, stray = 0;
  guint16 last_seq = 0;
  gsize i = 0;

  while (i + FRAME <= len)
    {
      if (plain[i] == 0x01 && plain[i + 1] == 0xfe)
        {
          guint8 line[VFS495_LINE_WIDTH];
          guint16 seq = (guint16) (plain[i + 2] | plain[i + 3] << 8);

          if (frames++ > 0 && seq != (guint16) (last_seq + 1))
            gaps++;
          last_seq = seq;
          for (int k = 0; k < VFS495_LINE_WIDTH; k++)
            line[descramble[k]] = plain[i + HEADER + k];
          g_byte_array_append (lines, line, VFS495_LINE_WIDTH);
          i += FRAME;
        }
      else
        {
          i++;
          stray++;
        }
    }
  g_debug ("decoded %u frames, %u sequence gaps, %u stray bytes", frames, gaps, stray);
  if (info)
    *info = (Vfs495DecodeInfo) { frames, gaps, stray };
  *n_lines = (int) (lines->len / VFS495_LINE_WIDTH);
  return g_byte_array_free (lines, FALSE);
}

guint8 *
vfs495_decrypt_stream (const guint8 *stream, gsize len, const guint8 key[32], const guint8 iv[16], gsize *plain_len,
                       GError **error)
{
  gsize usable = len - len % 16;
  guint8 *plain;
  EVP_CIPHER_CTX *ctx;
  int out_len = 0;
  gboolean ok;

  if (len > VFS495_STREAM_MAX_BYTES)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "image stream too long");
      return NULL;
    }
  plain = g_malloc (usable + 16);
  ctx = EVP_CIPHER_CTX_new ();
  ok = ctx && EVP_DecryptInit_ex (ctx, EVP_aes_256_cbc (), NULL, key, iv) && EVP_CIPHER_CTX_set_padding (ctx, 0) &&
       EVP_DecryptUpdate (ctx, plain, &out_len, stream, (int) usable);
  EVP_CIPHER_CTX_free (ctx);
  if (!ok)
    {
      g_free (plain);
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED, "image decryption failed");
      return NULL;
    }
  *plain_len = (gsize) out_len;
  return plain;
}

guint8 *
vfs495_decode_stream (const guint8 *stream, gsize len, const guint8 key[32], const guint8 iv[16],
                      const guint16 *descramble, int *n_lines, Vfs495DecodeInfo *info, GError **error)
{
  gsize plain_len;
  g_autofree guint8 *plain = vfs495_decrypt_stream (stream, len, key, iv, &plain_len, error);

  if (!plain)
    return NULL;
  return vfs495_frames_to_lines (plain, plain_len, descramble, n_lines, info);
}

/* ---- incremental decoding ------------------------------------------------------------- */

struct _Vfs495StreamDecoder
{
  EVP_CIPHER_CTX *ctx;
  guint16         descramble[VFS495_LINE_WIDTH];
  GByteArray     *plain;
  GByteArray     *lines;
  gsize           pos;        /* next byte of plain to scan for frames */
  guint           frames;
  guint16         last_seq;
};

Vfs495StreamDecoder *
vfs495_stream_decoder_new (const guint8 key[32], const guint8 iv[16], const guint16 *descramble)
{
  Vfs495StreamDecoder *d = g_new0 (Vfs495StreamDecoder, 1);

  d->ctx = EVP_CIPHER_CTX_new ();
  if (!d->ctx || !EVP_DecryptInit_ex (d->ctx, EVP_aes_256_cbc (), NULL, key, iv) ||
      !EVP_CIPHER_CTX_set_padding (d->ctx, 0))
    {
      vfs495_stream_decoder_free (d);
      return NULL;
    }
  memcpy (d->descramble, descramble, sizeof d->descramble);
  d->plain = g_byte_array_new ();
  d->lines = g_byte_array_new ();
  return d;
}

void
vfs495_stream_decoder_free (Vfs495StreamDecoder *d)
{
  if (!d)
    return;
  EVP_CIPHER_CTX_free (d->ctx);
  if (d->plain)
    {
      explicit_bzero (d->plain->data, d->plain->len);
      g_byte_array_unref (d->plain);
    }
  if (d->lines)
    {
      explicit_bzero (d->lines->data, d->lines->len);
      g_byte_array_unref (d->lines);
    }
  g_free (d);
}

int
vfs495_stream_decoder_push (Vfs495StreamDecoder *d, const guint8 *data, gsize len, GError **error)
{
  guint old_len = d->plain->len;
  int out_len = 0, added = 0;

  if (len > VFS495_STREAM_MAX_BYTES || (gsize) old_len + len > VFS495_STREAM_MAX_BYTES)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "image stream too long");
      return -1;
    }
  /* CBC: the context keeps the chaining block and any partial block between calls */
  g_byte_array_set_size (d->plain, old_len + len + 16);
  if (!EVP_DecryptUpdate (d->ctx, d->plain->data + old_len, &out_len, data, (int) len))
    {
      g_byte_array_set_size (d->plain, old_len);
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED, "image decryption failed");
      return -1;
    }
  g_byte_array_set_size (d->plain, old_len + out_len);

  /* the scan of vfs495_frames_to_lines, resumed: a decision at pos needs pos + FRAME bytes */
  while (d->pos + FRAME <= d->plain->len)
    {
      const guint8 *p = d->plain->data + d->pos;

      if (p[0] == 0x01 && p[1] == 0xfe)
        {
          guint8 line[VFS495_LINE_WIDTH];
          guint16 seq = (guint16) (p[2] | p[3] << 8);

          d->frames++;
          d->last_seq = seq;
          for (int k = 0; k < VFS495_LINE_WIDTH; k++)
            line[d->descramble[k]] = p[HEADER + k];
          g_byte_array_append (d->lines, line, VFS495_LINE_WIDTH);
          d->pos += FRAME;
          added++;
        }
      else
        {
          d->pos++;
        }
    }
  return added;
}

const guint8 *
vfs495_stream_decoder_lines (Vfs495StreamDecoder *d, int *n_lines)
{
  *n_lines = (int) (d->lines->len / VFS495_LINE_WIDTH);
  return d->lines->data;
}

const guint8 *
vfs495_stream_decoder_plain (Vfs495StreamDecoder *d, gsize *len)
{
  *len = d->plain->len;
  return d->plain->data;
}

/* ---- finger-off detection -------------------------------------------------------------- */

void
vfs495_finger_off_init (Vfs495FingerOff *f)
{
  memset (f, 0, sizeof *f);
  f->low_since = -1;
  f->off_at = -1;
}

/* how much a line varies: the standard deviation of its main pixels. Without a finger the
 * line is flat apart from the column pattern and noise; under any part of a finger, ridges,
 * valleys and the varying contact spread it far wider. (A high-pass at ridge scale is not
 * enough: patches of weak ridges fall to the no-finger level.) */
static double
ridge_energy (const guint8 *line)
{
  guint s = 0, s2 = 0;
  double mean;

  for (int c = 0; c < VFS495_MAIN_WIDTH; c++)
    {
      s += line[c];
      s2 += (guint) line[c] * line[c];
    }
  mean = (double) s / VFS495_MAIN_WIDTH;
  return sqrt (MAX (0.0, (double) s2 / VFS495_MAIN_WIDTH - mean * mean));
}

gboolean
vfs495_finger_off_push (Vfs495FingerOff *f, const guint8 *line)
{
  const int i = f->lines++;
  const int slot = i % VFS495_OFF_SMOOTH;
  const double e = ridge_energy (line);
  double smooth, thr;
  int tail;

  f->sum += e - f->ring[slot];
  f->ring[slot] = e;
  if (f->off_at >= 0)
    return TRUE;
  if (f->lines < VFS495_OFF_SMOOTH)
    return FALSE;
  smooth = f->sum / VFS495_OFF_SMOOTH;
  if (f->lines == VFS495_OFF_SMOOTH)
    f->peak = f->floor = smooth;
  f->peak = MAX (f->peak, smooth);
  f->floor = MIN (f->floor, smooth);

  /* a finger must have been there: ridges well above the level without one */
  thr = f->floor + 0.1 * (f->peak - f->floor);
  /* Do not require the finger energy to be twice the no-finger level. On some VFS495
   * units the fixed column pattern keeps the raw line deviation relatively high even with
   * no finger, so a real swipe can have a clear, sustained drop without a 2:1 ratio.
   * The absolute contrast floor and the long low-energy tail still reject flat/noisy streams. */
  if (f->peak - f->floor < 3.0 || smooth >= thr)
    {
      f->low_since = -1;
      return FALSE;
    }
  if (f->low_since < 0)
    f->low_since = i;
  tail = CLAMP (f->low_since / 4, VFS495_OFF_MIN_TAIL, VFS495_OFF_MAX_TAIL);
  if (i + 1 - f->low_since < tail || f->lines < VFS495_OFF_MIN_LINES)
    return FALSE;
  f->off_at = f->low_since;
  return TRUE;
}
