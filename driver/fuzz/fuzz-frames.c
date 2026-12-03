/* the swipe frame parser (vfs495_frames_to_lines), on decrypted stream bytes; and the
 * incremental decoder and finger-off detector the driver runs while a swipe streams in, on
 * the same bytes taken as the encrypted stream, pushed in pieces */
#include <string.h>

#include "fuzz.h"
#include "vfs495-image.h"

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  static const guint8 key[32] = { 1, 2, 3 };
  static const guint8 iv[16] = { 4, 5, 6 };
  guint16 descramble[VFS495_LINE_WIDTH];
  Vfs495DecodeInfo info;
  Vfs495StreamDecoder *d;
  Vfs495FingerOff off;
  g_autofree guint8 *whole = NULL;
  const guint8 *lines;
  gsize pos = 0, step = size ? 1 + data[0] % 64 * 17 : 1;
  int n = 0, m = 0, k = 0;

  for (int i = 0; i < VFS495_LINE_WIDTH; i++)
    descramble[i] = (guint16) (VFS495_LINE_WIDTH - 1 - i);
  g_free (vfs495_frames_to_lines (data, size, descramble, &n, &info));
  g_assert (n >= 0 && info.frames == (guint) n);

  whole = vfs495_decode_stream (data, size, key, iv, descramble, &m, NULL, NULL);
  d = vfs495_stream_decoder_new (key, iv, descramble);
  vfs495_finger_off_init (&off);
  while (pos < size)
    {
      gsize len = MIN (step, size - pos);
      int added = vfs495_stream_decoder_push (d, data + pos, len, NULL);

      g_assert (added >= 0);
      lines = vfs495_stream_decoder_lines (d, &k);
      for (int i = k - added; i < k; i++)
        vfs495_finger_off_push (&off, lines + (gsize) i * VFS495_LINE_WIDTH);
      pos += len;
      step = step * 5 % 1501 + 1;
    }
  lines = vfs495_stream_decoder_lines (d, &k);
  g_assert (k == m);
  g_assert (m == 0 || memcmp (lines, whole, (gsize) m * VFS495_LINE_WIDTH) == 0);
  vfs495_stream_decoder_free (d);
  return 0;
}
