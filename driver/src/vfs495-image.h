/*
 * VFS495 swipe stream decoding: AES-256-CBC decryption with the key the host chose when
 * arming, then 272-byte frames (`01 fe <seq u16> <4 bytes>` + 264 pixels in sensor column
 * order), descrambled with the table from the command data file.
 */
#pragma once

#include <gio/gio.h>

#include "vfs495-assemble.h"

typedef struct
{
  guint frames;
  guint gaps;    /* breaks in the frame sequence numbers: frames lost on the way */
  guint stray;   /* bytes outside frames */
} Vfs495DecodeInfo;

/*
 * Returns n_lines x VFS495_LINE_WIDTH descrambled pixels (newly allocated), or NULL with error
 * set. descramble maps sensor column i to image column descramble[i]. info may be NULL.
 */
guint8 *vfs495_decode_stream (const guint8     *stream,
                              gsize             len,
                              const guint8      key[32],
                              const guint8      iv[16],
                              const guint16    *descramble,
                              int              *n_lines,
                              Vfs495DecodeInfo *info,
                              GError          **error);

/* the decrypted stream (newly allocated, *plain_len bytes), or NULL with error set */
guint8 *vfs495_decrypt_stream (const guint8 *stream,
                               gsize         len,
                               const guint8  key[32],
                               const guint8  iv[16],
                               gsize        *plain_len,
                               GError      **error);

/* the frames of an already decrypted stream, as vfs495_decode_stream returns them */
guint8 *vfs495_frames_to_lines (const guint8     *plain,
                                gsize             len,
                                const guint16    *descramble,
                                int              *n_lines,
                                Vfs495DecodeInfo *info);

/*
 * Incremental decoding, for use while a swipe streams in: the same bytes pushed in any
 * pieces give exactly the lines, plain bytes and counts of vfs495_decode_stream.
 */
typedef struct _Vfs495StreamDecoder Vfs495StreamDecoder;

Vfs495StreamDecoder *vfs495_stream_decoder_new  (const guint8   key[32],
                                                 const guint8   iv[16],
                                                 const guint16 *descramble);
void                 vfs495_stream_decoder_free (Vfs495StreamDecoder *d);
/* returns the number of new lines, or -1 with error set */
int                  vfs495_stream_decoder_push (Vfs495StreamDecoder *d,
                                                 const guint8        *data,
                                                 gsize                len,
                                                 GError             **error);
/* n_lines x VFS495_LINE_WIDTH descrambled pixels so far */
const guint8        *vfs495_stream_decoder_lines (Vfs495StreamDecoder *d,
                                                  int                 *n_lines);
/* the decrypted bytes so far */
const guint8        *vfs495_stream_decoder_plain (Vfs495StreamDecoder *d,
                                                  gsize               *len);

G_DEFINE_AUTOPTR_CLEANUP_FUNC (Vfs495StreamDecoder, vfs495_stream_decoder_free)

/*
 * Finger-off detection while a swipe streams in. The sensor streams on for 1,000-3,000 lines
 * after the finger has left, and no command may be sent until it stops, so the driver would
 * otherwise wait for all of them. Fed the descrambled lines one by one, this reports when the
 * finger has been gone long enough that the lines so far stitch like the whole stream: ridge
 * energy on the main line fell to the no-finger level and stayed there for
 * MAX (VFS495_OFF_MIN_TAIL, finger lines / 4) lines (the stitcher takes its no-finger level
 * from the last quarter of the lines, so most of that quarter must be finger-free).
 */
#define VFS495_OFF_SMOOTH     16     /* lines of the moving average of ridge energy */
#define VFS495_OFF_MIN_TAIL   300
#define VFS495_OFF_MAX_TAIL   1000
#define VFS495_OFF_MIN_LINES  400    /* never earlier than this many lines */

typedef struct
{
  double ring[VFS495_OFF_SMOOTH];
  double sum;
  int    lines;
  double peak;
  double floor;
  int    low_since;   /* first line of the current run of no-finger lines, or -1 */
  int    off_at;      /* the line where the finger left, once reported */
} Vfs495FingerOff;

void     vfs495_finger_off_init (Vfs495FingerOff *f);
/* one descrambled line (VFS495_LINE_WIDTH pixels); TRUE once the finger has left (see above) */
gboolean vfs495_finger_off_push (Vfs495FingerOff *f,
                                 const guint8    *line);
