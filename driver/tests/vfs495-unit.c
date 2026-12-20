/*
 * Tests that need no recorded data: the stitcher on simulated swipes (vfs495-sim.h), the swipe
 * stream decoder, the command file parser, the session crypto against a locally generated RSA
 * key, signed patches and the beta diagnostics. Run by `meson test` and in CI; the tests on
 * recorded data are in vfs495-test.c.
 */
#include <glib/gstdio.h>
#include <math.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <string.h>
#include <unistd.h>

#include "vfs495-assemble.h"
#include "vfs495-commands.h"
#include "vfs495-diag.h"
#include "vfs495-image.h"
#include "vfs495-protocol.h"
#include "vfs495-sim.h"

/* ---- stitcher on simulated swipes ----------------------------------------------------- */

typedef struct
{
  Vfs495SwipeVerdict verdict;
  Vfs495AssembleInfo info;
  guint8            *image;
  SimMatch           match;
} Swiped;

static Swiped
swipe (guint32 seed, const SimSwipe *s)
{
  g_autoptr(SimFinger) f = sim_finger_new (seed, 600);
  g_autoptr(GError) error = NULL;
  g_autofree guint8 *lines = NULL;
  Swiped out = { 0 };
  int n;

  lines = sim_swipe_lines (f, s, &n);
  out.image = vfs495_assemble (lines, n, &out.info, &error);
  out.verdict = vfs495_swipe_verdict (out.image, &out.info);
  if (out.image)
    out.match = sim_match (f, out.image, out.info.rows);
  g_test_message ("seed %u: %d lines, %s, rows %d, region %d, lag %.1f, fast %.2f, still %.2f, coverage %.2f, "
                  "bad columns %d, correlation %.2f, scale %.3f", seed, n, vfs495_swipe_verdict_name (out.verdict),
                  out.info.rows, out.info.region_lines, out.info.median_lag, out.info.fast, out.info.still_fraction,
                  out.info.coverage, out.info.bad_columns, out.match.correlation, out.match.scale);
  return out;
}

static void
test_assemble_normal (void)
{
  for (guint32 seed = 1; seed <= 4; seed++)
    {
      SimSwipe s = sim_swipe_default ();
      Swiped r;

      s.seed = seed;
      r = swipe (seed, &s);
      g_assert_cmpint (r.verdict, ==, VFS495_SWIPE_OK);
      /* the finger moved 0.3 px per line: a ridge needs 8 / 0.3 = 26.7 lines between the lines */
      g_assert_cmpfloat (fabs (r.info.median_lag - SIM_LINE_DISTANCE / 0.3), <=, 2.0);
      /* nearly all of the 560 rows that passed, at the right scale */
      g_assert_cmpint (r.info.rows, >=, 480);
      g_assert_cmpfloat (r.info.coverage, >=, 0.85);
      g_assert_cmpfloat (r.info.detail_fraction, >=, 0.05);
      g_assert_cmpfloat (r.match.correlation, >=, 0.6);
      g_assert_cmpfloat (fabs (r.match.scale - 1), <=, 0.15);
      g_free (r.image);
    }
}

static void
test_assemble_speed_change (void)
{
  for (guint32 seed = 1; seed <= 3; seed++)
    {
      SimSwipe s = sim_swipe_default ();
      Swiped r;

      s.seed = seed;
      s.speed_start = 0.15;
      s.speed_end = 0.6;
      r = swipe (seed, &s);
      g_assert_cmpint (r.verdict, ==, VFS495_SWIPE_OK);
      g_assert_cmpfloat (r.info.median_lag, >=, SIM_LINE_DISTANCE / 0.6);
      g_assert_cmpfloat (r.info.median_lag, <=, SIM_LINE_DISTANCE / 0.15);
      g_assert_cmpint (r.info.rows, >=, 480);
      g_assert_cmpfloat (r.match.correlation, >=, 0.6);
      g_assert_cmpfloat (fabs (r.match.scale - 1), <=, 0.15);
      g_free (r.image);
    }
}

static void
test_assemble_verdicts (void)
{
  struct
  {
    const char        *name;
    double             speed, travel, start;
    int                rest, right;
    Vfs495SwipeVerdict want;
  } cases[] = {
    /* faster than the 8 lines of lag the stitcher trusts: 1.5 px per line is a 5-line lag */
    { "too fast", 1.5, 560, 20, 0, VFS495_MAIN_WIDTH, VFS495_SWIPE_TOO_FAST },
    /* the finger over the left 90 columns only */
    { "off centre", 0.3, 560, 20, 0, 90, VFS495_SWIPE_OFF_CENTRE },
    /* resting where ridges cross the line, then lifted */
    { "resting", 0.3, 0.5, 300, 800, VFS495_MAIN_WIDTH, VFS495_SWIPE_RESTING },
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    for (guint32 seed = 1; seed <= 4; seed++)
      {
        SimSwipe s = sim_swipe_default ();
        Swiped r;

        g_test_message ("%s", cases[i].name);
        s.seed = seed;
        s.speed_start = s.speed_end = cases[i].speed;
        s.travel = cases[i].travel;
        s.start_row = cases[i].start;
        s.rest_lines = cases[i].rest;
        s.right = cases[i].right;
        r = swipe (seed, &s);
        g_assert_cmpint (r.verdict, ==, cases[i].want);
        g_free (r.image);
      }
}

static void
test_assemble_short (void)
{
  for (guint32 seed = 1; seed <= 4; seed++)
    {
      SimSwipe s = sim_swipe_default ();
      Swiped r;

      s.seed = seed;
      s.travel = 150;
      r = swipe (seed, &s);
      /* a quarter of a finger, stitched right but too little to match */
      g_assert_cmpint (r.verdict, ==, VFS495_SWIPE_TOO_SHORT);
      g_assert_cmpint (r.info.rows, <, 185);
      g_free (r.image);
    }
}

static void
test_assemble_tiny (void)
{
  g_autofree guint8 *lines = g_malloc0 (50 * VFS495_LINE_WIDTH);
  g_autoptr(GError) error = NULL;
  Vfs495AssembleInfo info;
  guint8 *image = vfs495_assemble (lines, 50, &info, &error);

  g_assert_null (image);
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_FAILED);
  g_assert_cmpint (vfs495_swipe_verdict (NULL, &info), ==, VFS495_SWIPE_TOO_SHORT);
}

static void
test_assemble_dead_column (void)
{
  SimSwipe s = sim_swipe_default ();
  Swiped r;
  double mean = 0, var = 0;

  s.dead_column = 37;
  r = swipe (1, &s);
  g_assert_cmpint (r.verdict, ==, VFS495_SWIPE_OK);
  g_assert_cmpint (r.info.bad_columns, >=, 1);
  /* repaired from its neighbours: the column carries ridges like the rest */
  for (int y = 0; y < r.info.rows; y++)
    mean += r.image[(gsize) y * VFS495_MAIN_WIDTH + 37];
  mean /= r.info.rows;
  for (int y = 0; y < r.info.rows; y++)
    var += pow (r.image[(gsize) y * VFS495_MAIN_WIDTH + 37] - mean, 2);
  g_assert_cmpfloat (sqrt (var / r.info.rows), >, 20);
  g_free (r.image);
}

static void
test_assemble_deterministic (void)
{
  g_autoptr(SimFinger) f = sim_finger_new (7, 600);
  SimSwipe s = sim_swipe_default ();
  g_autofree guint8 *lines = NULL;
  g_autofree guint8 *a = NULL;
  g_autofree guint8 *b = NULL;
  Vfs495AssembleInfo ia, ib;
  int n;

  /* the lag search runs on all cores; its result must not depend on their timing */
  lines = sim_swipe_lines (f, &s, &n);
  a = vfs495_assemble (lines, n, &ia, NULL);
  b = vfs495_assemble (lines, n, &ib, NULL);
  g_assert_nonnull (a);
  g_assert_cmpint (ia.rows, ==, ib.rows);
  g_assert_cmpmem (a, (gsize) ia.rows * VFS495_MAIN_WIDTH, b, (gsize) ib.rows * VFS495_MAIN_WIDTH);
}

/* ---- swipe stream ------------------------------------------------------------------------ */

static const guint8 image_key[32] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                      17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };
static const guint8 image_iv[16] = { 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
                                     0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf };

static void
test_stream_round_trip (void)
{
  g_autoptr(SimFinger) f = sim_finger_new (3, 600);
  SimSwipe s = sim_swipe_default ();
  g_autofree guint8 *lines = NULL;
  g_autofree guint8 *decoded = NULL;
  g_autoptr(GByteArray) plain = NULL;
  g_autoptr(GByteArray) stream = NULL;
  g_autoptr(GError) error = NULL;
  guint16 table[VFS495_LINE_WIDTH];
  Vfs495DecodeInfo info;
  int n, m;

  s.travel = 120;
  s.tail_lines = 10;
  lines = sim_swipe_lines (f, &s, &n);
  sim_descramble_table (table);
  plain = sim_frames (lines, n, table, NULL, 0);
  stream = sim_encrypt (plain, image_key, image_iv);
  decoded = vfs495_decode_stream (stream->data, stream->len, image_key, image_iv, table, &m, &info, &error);
  g_assert_no_error (error);
  g_assert_cmpint (m, ==, n);
  g_assert_cmpmem (decoded, (gsize) m * VFS495_LINE_WIDTH, lines, (gsize) n * VFS495_LINE_WIDTH);
  g_assert_cmpuint (info.frames, ==, n);
  g_assert_cmpuint (info.gaps, ==, 0);
  /* the status frame: its first byte is skipped, then less than a frame is left */
  g_assert_cmpuint (info.stray, ==, 1);
}

static void
test_stream_dropped_frames (void)
{
  g_autofree guint8 *lines = g_malloc0 (300 * VFS495_LINE_WIDTH);
  g_autofree guint8 *decoded = NULL;
  g_autoptr(GByteArray) plain = NULL;
  const int drop[] = { 10, 11, 200 };
  guint16 table[VFS495_LINE_WIDTH];
  Vfs495DecodeInfo info;
  int m;

  sim_descramble_table (table);
  plain = sim_frames (lines, 300, table, drop, G_N_ELEMENTS (drop));
  /* a stream cut short mid-frame, and junk between frames */
  g_byte_array_set_size (plain, plain->len - 272 - 100);
  {
    const guint8 junk[5] = { 0x01, 0x00, 0xfe, 0x01, 0x02 };
    g_byte_array_prepend (plain, junk, sizeof junk);
  }
  decoded = vfs495_frames_to_lines (plain->data, plain->len, table, &m, &info);
  g_assert_cmpint (m, ==, 300 - 3 - 1);
  g_assert_cmpuint (info.gaps, ==, 2);
  g_assert_cmpuint (info.stray, ==, 5);
}

static void
test_stream_wrong_key (void)
{
  g_autofree guint8 *lines = g_malloc0 (100 * VFS495_LINE_WIDTH);
  g_autofree guint8 *decoded = NULL;
  g_autoptr(GByteArray) plain = NULL;
  g_autoptr(GByteArray) stream = NULL;
  guint8 other[32] = { 0 };
  guint16 table[VFS495_LINE_WIDTH];
  Vfs495DecodeInfo info;
  int m;

  sim_descramble_table (table);
  plain = sim_frames (lines, 100, table, NULL, 0);
  stream = sim_encrypt (plain, image_key, image_iv);
  /* an odd length, as a stream cut off mid-block */
  decoded = vfs495_decode_stream (stream->data, stream->len - 7, other, image_iv, table, &m, &info, NULL);
  g_assert_cmpint (m, ==, 0);
  g_assert_cmpuint (info.frames, ==, 0);
}

/* the same stream pushed in uneven pieces decodes exactly as in one go, junk and drops included */
static void
test_stream_incremental (void)
{
  g_autoptr(SimFinger) f = sim_finger_new (5, 600);
  SimSwipe s = sim_swipe_default ();
  g_autofree guint8 *lines = NULL;
  g_autofree guint8 *whole = NULL;
  g_autoptr(GByteArray) plain = NULL;
  g_autoptr(GByteArray) stream = NULL;
  g_autoptr(Vfs495StreamDecoder) d = NULL;
  const int drop[] = { 3, 4, 500 };
  const guint8 junk[3] = { 0x01, 0x00, 0xfe };
  guint16 table[VFS495_LINE_WIDTH];
  const guint8 *got, *got_plain;
  gsize off = 0, plain_len, whole_plain_len;
  g_autofree guint8 *whole_plain = NULL;
  int n, m, k, total = 0;
  guint32 step = 1;

  s.travel = 200;
  s.tail_lines = 50;
  lines = sim_swipe_lines (f, &s, &n);
  sim_descramble_table (table);
  plain = sim_frames (lines, n, table, drop, G_N_ELEMENTS (drop));
  g_byte_array_prepend (plain, junk, sizeof junk);
  g_byte_array_set_size (plain, plain->len - plain->len % 16);
  stream = sim_encrypt (plain, image_key, image_iv);
  whole = vfs495_decode_stream (stream->data, stream->len, image_key, image_iv, table, &m, NULL, NULL);
  whole_plain = vfs495_decrypt_stream (stream->data, stream->len, image_key, image_iv, &whole_plain_len, NULL);

  d = vfs495_stream_decoder_new (image_key, image_iv, table);
  g_assert_nonnull (d);
  while (off < stream->len)
    {
      /* piece sizes 1 .. 1500, not multiples of the block or frame size */
      gsize len = MIN (stream->len - off, 1 + (step = step * 1103515245 + 12345) % 1500);
      int added = vfs495_stream_decoder_push (d, stream->data + off, len, NULL);

      g_assert_cmpint (added, >=, 0);
      total += added;
      off += len;
    }
  got = vfs495_stream_decoder_lines (d, &k);
  got_plain = vfs495_stream_decoder_plain (d, &plain_len);
  g_assert_cmpint (k, ==, m);
  g_assert_cmpint (total, ==, m);
  g_assert_cmpint (m, ==, n - (int) G_N_ELEMENTS (drop));
  g_assert_cmpmem (got, (gsize) k * VFS495_LINE_WIDTH, whole, (gsize) m * VFS495_LINE_WIDTH);
  g_assert_cmpmem (got_plain, plain_len, whole_plain, whole_plain_len);
}

typedef struct
{
  int      lines;   /* in the stream */
  int      stop;    /* lines fed when the finger was reported off, or -1 */
  int      off_at;
  Swiped   full;    /* stitched from the whole stream */
  Swiped   early;   /* stitched from the lines up to stop */
} OffResult;

static OffResult
finger_off (guint32 seed, const SimSwipe *s)
{
  g_autoptr(SimFinger) f = sim_finger_new (seed, 600);
  g_autofree guint8 *lines = NULL;
  Vfs495FingerOff off;
  OffResult r = { 0 };
  int n;

  lines = sim_swipe_lines (f, s, &n);
  r.lines = n;
  r.stop = -1;
  vfs495_finger_off_init (&off);
  for (int i = 0; i < n; i++)
    if (vfs495_finger_off_push (&off, lines + (gsize) i * VFS495_LINE_WIDTH))
      {
        r.stop = i + 1;
        break;
      }
  r.off_at = off.off_at;
  for (int pass = 0; pass < 2; pass++)
    {
      Swiped *w = pass ? &r.early : &r.full;
      int m = pass && r.stop > 0 ? r.stop : n;
      g_autoptr(GError) error = NULL;

      w->image = vfs495_assemble (lines, m, &w->info, &error);
      w->verdict = vfs495_swipe_verdict (w->image, &w->info);
      if (w->image)
        w->match = sim_match (f, w->image, w->info.rows);
    }
  g_test_message ("seed %u: %d lines, off at %d, stop at %d; full %s rows %d corr %.2f; early %s rows %d "
                  "corr %.2f", seed, n, r.off_at, r.stop, vfs495_swipe_verdict_name (r.full.verdict),
                  r.full.info.rows, r.full.match.correlation, vfs495_swipe_verdict_name (r.early.verdict),
                  r.early.info.rows, r.early.match.correlation);
  return r;
}

static void
off_result_clear (OffResult *r)
{
  g_free (r->full.image);
  g_free (r->early.image);
}

/* every kind of swipe: reported when the finger has really left, and the early lines judge
 * and stitch like the whole stream */
static void
test_finger_off_swipes (void)
{
  struct
  {
    const char *name;
    double      speed_start, speed_end, travel, start, noise;
    int         rest, right, dead, tail;
  } cases[] = {
    { "normal", 0.3, 0.3, 560, 20, 4, 0, VFS495_MAIN_WIDTH, -1, 1200 },
    { "long tail", 0.3, 0.3, 560, 20, 4, 0, VFS495_MAIN_WIDTH, -1, 3000 },
    { "speed change", 0.2, 0.6, 560, 20, 4, 0, VFS495_MAIN_WIDTH, -1, 1200 },
    { "slow", 0.15, 0.15, 560, 20, 4, 0, VFS495_MAIN_WIDTH, -1, 1200 },
    { "noisy", 0.3, 0.3, 560, 20, 10, 0, VFS495_MAIN_WIDTH, -1, 1200 },
    { "dead column", 0.3, 0.3, 560, 20, 4, 0, VFS495_MAIN_WIDTH, 50, 1200 },
    { "too fast", 1.5, 1.5, 560, 20, 4, 0, VFS495_MAIN_WIDTH, -1, 1200 },
    { "off centre", 0.3, 0.3, 560, 20, 4, 0, 90, -1, 1200 },
    { "resting", 0.3, 0.3, 0.5, 300, 4, 800, VFS495_MAIN_WIDTH, -1, 1200 },
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    for (guint32 seed = 1; seed <= 3; seed++)
      {
        SimSwipe s = sim_swipe_default ();
        int finger_lines;
        OffResult r;

        g_test_message ("%s", cases[i].name);
        s.seed = seed;
        s.speed_start = cases[i].speed_start;
        s.speed_end = cases[i].speed_end;
        s.travel = cases[i].travel;
        s.start_row = cases[i].start;
        s.noise = cases[i].noise;
        s.rest_lines = cases[i].rest;
        s.right = cases[i].right;
        s.dead_column = cases[i].dead;
        s.tail_lines = cases[i].tail;
        r = finger_off (seed, &s);
        finger_lines = r.lines - s.tail_lines;

        /* Reported after the finger had left, well before the end. off_at is where the
         * smoothed energy crossed the threshold: as the fingertip leaves, contact (and
         * energy) declines gradually, so the crossing can land up to one smoothing window
         * before the last finger line. The early image is stitched from every line up to
         * the stop, not truncated at off_at, and its quality is asserted below. */
        g_assert_cmpint (r.stop, >, 0);
        g_assert_cmpint (r.off_at, >=, finger_lines - VFS495_OFF_SMOOTH);
        g_assert_cmpint (r.off_at, <=, finger_lines + 2 * VFS495_OFF_SMOOTH);
        g_assert_cmpint (r.stop, <=, r.off_at + VFS495_OFF_MAX_TAIL);
        g_assert_cmpint (r.stop - r.off_at, >=, VFS495_OFF_MIN_TAIL);
        /* the same verdict, and as good a print */
        g_assert_cmpint (r.early.verdict, ==, r.full.verdict);
        if (r.full.verdict == VFS495_SWIPE_OK)
          {
            /* the bar of /assemble/normal, or near the full stream's when that is lower */
            g_assert_cmpfloat (r.early.match.correlation, >=, MIN (0.6, r.full.match.correlation - 0.1));
            g_assert_cmpint (r.early.info.rows, >=, r.full.info.rows * 9 / 10);
          }
        off_result_clear (&r);
      }
}

/* not reported when it cannot be sure: a tail too short to stitch from (the whole stream is
 * processed then, as before), a finger resting a long time, or no finger at all */
static void
test_finger_off_not_reported (void)
{
  for (guint32 seed = 1; seed <= 3; seed++)
    {
      SimSwipe s = sim_swipe_default ();
      OffResult r;

      s.seed = seed;
      s.tail_lines = VFS495_OFF_MIN_TAIL - 50;
      r = finger_off (seed, &s);
      g_assert_cmpint (r.stop, ==, -1);
      off_result_clear (&r);

      /* resting for 1500 lines before moving: not reported until it has moved and left */
      s = sim_swipe_default ();
      s.seed = seed;
      s.rest_lines = 1500;
      r = finger_off (seed, &s);
      g_assert_cmpint (r.off_at, >=, r.lines - s.tail_lines - VFS495_OFF_SMOOTH);
      g_assert_cmpint (r.early.verdict, ==, r.full.verdict);
      off_result_clear (&r);
    }

  {
    g_autofree guint8 *flat = g_malloc (2000 * VFS495_LINE_WIDTH);
    GRand *rand = g_rand_new_with_seed (1);
    Vfs495FingerOff off;

    /* the sensor's no-finger level with a column pattern and noise */
    for (int i = 0; i < 2000; i++)
      for (int c = 0; c < VFS495_LINE_WIDTH; c++)
        flat[i * VFS495_LINE_WIDTH + c] = (guint8) (122 + (c * 7) % 11 - 5 + g_rand_int_range (rand, -4, 5));
    vfs495_finger_off_init (&off);
    for (int i = 0; i < 2000; i++)
      g_assert_false (vfs495_finger_off_push (&off, flat + (gsize) i * VFS495_LINE_WIDTH));
    g_rand_free (rand);
  }

  {
    /* Some readers have a strong fixed column pattern: no-finger energy is high enough that
     * the finger is not twice as energetic, although the drop after removal is clear. */
    g_autofree guint8 *pattern = g_malloc (3000 * VFS495_LINE_WIDTH);
    Vfs495FingerOff off;
    int stopped = -1;

    for (int r = 0; r < 3000; r++)
      for (int c = 0; c < VFS495_LINE_WIDTH; c++)
        {
          int value = 100 + (c * 37) % 31 - 15;
          if (r < 1800 && c < VFS495_MAIN_WIDTH)
            value += (c & 1) ? 12 : -12;
          pattern[(gsize) r * VFS495_LINE_WIDTH + c] = (guint8) value;
        }

    vfs495_finger_off_init (&off);
    for (int r = 0; r < 3000; r++)
      if (vfs495_finger_off_push (&off, pattern + (gsize) r * VFS495_LINE_WIDTH))
        {
          stopped = r + 1;
          break;
        }

    g_assert_cmpint (stopped, >, 0);
    g_assert_cmpint (off.off_at, >=, 1795);
    g_assert_cmpint (off.off_at, <=, 1816);
    g_assert_cmpint (stopped - off.off_at, >=, VFS495_OFF_MIN_TAIL);
  }
}

/* ---- command file -------------------------------------------------------------------------- */

static void
put_entry (GByteArray *b, guint8 phase, guint8 flags, guint16 key, guint32 data_len, const guint8 *p, guint32 n)
{
  guint8 e[12] = { phase, flags, (guint8) key, (guint8) (key >> 8),
                   (guint8) data_len, (guint8) (data_len >> 8), (guint8) (data_len >> 16), (guint8) (data_len >> 24),
                   (guint8) n, (guint8) (n >> 8), (guint8) (n >> 16), (guint8) (n >> 24) };

  g_byte_array_append (b, e, sizeof e);
  g_byte_array_append (b, p, n);
}

/* a small command file in the real file's order: pre, hello, setup, arm, close and the
 * descramble table last (count may be wrong on purpose) */
static GByteArray *
command_file (guint32 count, const guint16 *table)
{
  GByteArray *b = g_byte_array_new ();
  const guint8 hdr[12] = { 'V', 'F', 'S', '4', '9', '5', 'C', '2', (guint8) count, 0, 0, 0 };
  const guint8 status[1] = { 0x01 }, hello[50] = { 0x11 }, setup[4] = { 0x02 }, arm[120] = { 0x02 };
  guint8 t[2 * VFS495_LINE_WIDTH];

  for (int i = 0; i < VFS495_LINE_WIDTH; i++)
    {
      t[2 * i] = (guint8) table[i];
      t[2 * i + 1] = (guint8) (table[i] >> 8);
    }
  g_byte_array_append (b, hdr, sizeof hdr);
  put_entry (b, VFS495_PHASE_PRE, 0, VFS495_NO_KEY, 4096, status, sizeof status);
  put_entry (b, VFS495_PHASE_HELLO, 0, VFS495_NO_KEY, 0, hello, sizeof hello);
  put_entry (b, VFS495_PHASE_SETUP, 0, VFS495_NO_KEY, 0, setup, sizeof setup);
  put_entry (b, VFS495_PHASE_ARM, 0, 10, 0, arm, sizeof arm);
  put_entry (b, VFS495_PHASE_CLOSE, 0, VFS495_NO_KEY, 0, setup, sizeof setup);
  put_entry (b, VFS495_PHASE_DESCRAMBLE, 0, VFS495_NO_KEY, 0, t, sizeof t);
  return b;
}

static void
test_commands_parse (void)
{
  guint16 table[VFS495_LINE_WIDTH];
  g_autoptr(GByteArray) b = NULL;
  g_autoptr(GError) error = NULL;
  Vfs495Commands *cmds;
  const Vfs495Command *c;

  sim_descramble_table (table);
  b = command_file (6, table);
  cmds = vfs495_commands_parse (b->data, b->len, "test", &error);
  g_assert_no_error (error);
  g_assert_cmpuint (cmds->commands->len, ==, 5);
  c = g_ptr_array_index (cmds->commands, 0);
  g_assert_cmpint (c->phase, ==, VFS495_PHASE_PRE);
  g_assert_cmpuint (c->data_len, ==, 4096);
  g_assert_cmpuint (c->key_offset, ==, VFS495_NO_KEY);
  c = g_ptr_array_index (cmds->commands, 3);
  g_assert_cmpint (c->phase, ==, VFS495_PHASE_ARM);
  g_assert_cmpuint (c->key_offset, ==, 10);
  g_assert_cmpuint (g_bytes_get_size (c->payload), ==, 120);
  g_assert_cmpmem (cmds->descramble, sizeof table, table, sizeof table);
  vfs495_commands_free (cmds);
}

static void
expect_bad (const GByteArray *b)
{
  g_autoptr(GError) error = NULL;

  g_assert_null (vfs495_commands_parse (b->data, b->len, "test", &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
}

static void
test_commands_malformed (void)
{
  guint16 table[VFS495_LINE_WIDTH];

  sim_descramble_table (table);
  {
    g_autoptr(GByteArray) b = command_file (6, table);
    b->data[0] = 'X';                                  /* not a command file */
    expect_bad (b);
  }
  {
    g_autoptr(GByteArray) b = command_file (7, table);  /* more entries than the file has */
    expect_bad (b);
  }
  {
    g_autoptr(GByteArray) b = command_file (5, table);  /* no descramble table */
    expect_bad (b);
  }
  {
    g_autoptr(GByteArray) b = command_file (6, table);
    g_byte_array_set_size (b, b->len - 1);              /* truncated table */
    expect_bad (b);
  }
  {
    g_autoptr(GByteArray) b = command_file (6, table);
    b->data[12] = 9;                                   /* unknown phase */
    expect_bad (b);
  }
  {
    guint16 dup[VFS495_LINE_WIDTH];
    memcpy (dup, table, sizeof dup);
    dup[5] = dup[6];                                   /* not a permutation */
    g_autoptr(GByteArray) b = command_file (6, dup);
    expect_bad (b);
  }
  {
    guint16 big[VFS495_LINE_WIDTH];
    memcpy (big, table, sizeof big);
    big[0] = VFS495_LINE_WIDTH;                        /* outside the line */
    g_autoptr(GByteArray) b = command_file (6, big);
    expect_bad (b);
  }
  {
    g_autoptr(GByteArray) b = command_file (6, table);
    g_byte_array_append (b, (const guint8 *) "x", 1);  /* trailing garbage */
    expect_bad (b);
  }
  {
    g_autoptr(GByteArray) b = command_file (6, table);
    b->data[13] = 0x02;                                /* unknown flag on the first entry */
    expect_bad (b);
  }
  {
    g_autoptr(GByteArray) b = command_file (6, table);
    /* first entry payload length 0: the driver would read payload[0] of an empty command */
    b->data[12 + 8] = b->data[12 + 9] = b->data[12 + 10] = b->data[12 + 11] = 0;
    expect_bad (b);
  }
  {
    g_autoptr(GByteArray) b = command_file (6, table);
    b->data[12 + 4] = 0xff;                            /* data_len far beyond any real block */
    b->data[12 + 5] = 0xff;
    b->data[12 + 6] = 0xff;
    b->data[12 + 7] = 0x7f;
    expect_bad (b);
  }
}

/* ---- session crypto ---------------------------------------------------------------------- */

/* the sensor's side of the records: a copy of the client with the directions swapped */
static Vfs495Crypto
sensor_side (const Vfs495Crypto *host)
{
  Vfs495Crypto s = { 0 };

  s.client = host->server;
  s.server = host->client;
  return s;
}

static void
test_crypto_records (void)
{
  const guint8 premaster[48] = { 3, 0, 7 }, cr[32] = { 1 }, sr[32] = { 2 };
  const guint8 msg[] = "configuration program";
  guint8 master[48], keyblock[136];
  Vfs495Crypto host = { 0 }, sensor;

  vfs495_crypto_derive (&host, premaster, cr, sr, master, keyblock);
  sensor = sensor_side (&host);
  for (int round = 0; round < 3; round++)
    {
      g_autoptr(GByteArray) rec = vfs495_crypto_seal (&host, 0x17, msg, sizeof msg);
      g_autoptr(GByteArray) reply_rec = vfs495_crypto_seal (&sensor, 0x17, msg, round + 1);
      g_autoptr(GByteArray) got = NULL;
      g_autoptr(GByteArray) reply = NULL;
      g_autoptr(GError) error = NULL;

      g_assert_cmpuint (rec->len % 16, ==, 5 % 16);
      got = vfs495_crypto_open (&sensor, rec->data, rec->len, &error);
      g_assert_no_error (error);
      g_assert_cmpmem (got->data, got->len, msg, sizeof msg);
      reply = vfs495_crypto_open (&host, reply_rec->data, reply_rec->len, &error);
      g_assert_no_error (error);
      g_assert_cmpmem (reply->data, reply->len, msg, (gsize) round + 1);
    }
  /* a changed byte fails the MAC, and a cut record is refused */
  {
    g_autoptr(GByteArray) rec = vfs495_crypto_seal (&sensor, 0x17, msg, sizeof msg);
    g_autoptr(GError) error = NULL;
    Vfs495Crypto copy = host;

    rec->data[rec->len - 20] ^= 1;
    g_assert_null (vfs495_crypto_open (&copy, rec->data, rec->len, &error));
    g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
    g_clear_error (&error);
    copy = host;
    g_assert_null (vfs495_crypto_open (&copy, rec->data, rec->len - 1, &error));
    g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
  }
  /* trailing bytes, an unknown record type and an empty reply are refused, not ignored */
  {
    g_autoptr(GByteArray) rec = vfs495_crypto_seal (&sensor, 0x17, msg, sizeof msg);
    g_autoptr(GError) error = NULL;
    Vfs495Crypto copy = host;

    g_byte_array_append (rec, (const guint8 *) "xyz", 3);
    g_assert_null (vfs495_crypto_open (&copy, rec->data, rec->len, &error));
    g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
    g_clear_error (&error);
    copy = host;
    rec->data[0] = 0x42;
    g_assert_null (vfs495_crypto_open (&copy, rec->data, rec->len - 3, &error));
    g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
    g_clear_error (&error);
    copy = host;
    g_assert_null (vfs495_crypto_open (&copy, rec->data, 0, &error));
    g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
  }
}

/* the sensor's handshake reply: CCS alone is not a Finished, and neither is a first
 * record that is not one; CCS + Finished + the unsolicited record is accepted */
static void
test_crypto_finish (void)
{
  const guint8 premaster[48] = { 3, 0, 7 }, cr[32] = { 1 }, sr[32] = { 2 };
  const guint8 ccs[6] = { 0x14, 0x03, 0x00, 0x00, 0x01, 0x01 };
  const guint8 fin_hs[40] = { 0x14, 0x00, 0x00, 0x24 };
  guint8 master[48], keyblock[136];
  Vfs495Crypto host = { 0 }, sensor;

  vfs495_crypto_derive (&host, premaster, cr, sr, master, keyblock);
  sensor = sensor_side (&host);
  {
    g_autoptr(GError) error = NULL;
    Vfs495Crypto copy = host;

    g_assert_false (vfs495_crypto_finish (&copy, ccs, sizeof ccs, &error));
    g_assert_nonnull (error);
  }
  {
    g_autoptr(GByteArray) reply = g_byte_array_new ();
    g_autoptr(GByteArray) rec = NULL;

    sensor = sensor_side (&host);
    rec = vfs495_crypto_seal (&sensor, 0x17, fin_hs, sizeof fin_hs);
    g_autoptr(GError) error = NULL;
    Vfs495Crypto copy = host;

    g_byte_array_append (reply, ccs, sizeof ccs);
    g_byte_array_append (reply, rec->data, rec->len);   /* application data, not a Finished */
    g_assert_false (vfs495_crypto_finish (&copy, reply->data, reply->len, &error));
    g_assert_nonnull (error);
  }
  {
    g_autoptr(GByteArray) reply = g_byte_array_new ();
    g_autoptr(GByteArray) fin = NULL;
    g_autoptr(GByteArray) extra = NULL;

    sensor = sensor_side (&host);
    fin = vfs495_crypto_seal (&sensor, 0x16, fin_hs, sizeof fin_hs);
    extra = vfs495_crypto_seal (&sensor, 0x17, fin_hs, 4);
    g_autoptr(GError) error = NULL;
    Vfs495Crypto copy = host;

    g_byte_array_append (reply, ccs, sizeof ccs);
    g_byte_array_append (reply, fin->data, fin->len);
    g_byte_array_append (reply, extra->data, extra->len);
    g_assert_true (vfs495_crypto_finish (&copy, reply->data, reply->len, &error));
    g_assert_no_error (error);
    g_assert_cmpuint (copy.server.seq, ==, 2);
  }
}

static EVP_PKEY *
rsa_key (guint8 modulus_le[VFS495_RSA_LEN])
{
  EVP_PKEY *pkey = EVP_RSA_gen (2048);
  BIGNUM *n = NULL;

  g_assert_nonnull (pkey);
  g_assert_true (EVP_PKEY_get_bn_param (pkey, OSSL_PKEY_PARAM_RSA_N, &n));
  g_assert_cmpint (BN_bn2lebinpad (n, modulus_le, VFS495_RSA_LEN), ==, VFS495_RSA_LEN);
  BN_free (n);
  return pkey;
}

/* a ClientHello template: command 11, length, record header, then the hello message */
static GBytes *
hello_template (void)
{
  guint8 t[3 + 5 + 4 + 2 + 32 + 4] = { 0x11, 0, 0, 0x16, 0x03, 0x00, 0, 42, 0x01, 0, 0, 38, 0x03, 0x00 };

  t[1] = sizeof t - 3;
  return g_bytes_new (t, sizeof t);
}

/*
 * The key exchange against a key made here: the sensor's private key recovers a well-formed
 * pre-master secret from the PKCS#1 block, and the host's Finished verifies under the keys both
 * sides derive from it.
 */
static void
test_crypto_handshake (void)
{
  guint8 modulus[VFS495_RSA_LEN], premaster[VFS495_RSA_LEN], master[48], keyblock[136], fin[36];
  /* with fields after the random and trailing bytes after the record, as the sensor sends */
  guint8 server_hello[5 + 42 + 2] = { 0x16, 0x03, 0x00, 0, 42, 0x02, 0, 0, 38, 0x03, 0x00 };
  g_autoptr(GBytes) tpl = hello_template ();
  g_autoptr(GByteArray) hello = NULL;
  g_autoptr(GByteArray) flight = NULL;
  g_autoptr(GByteArray) hs = g_byte_array_new ();
  g_autoptr(GByteArray) finished = NULL;
  g_autoptr(GError) error = NULL;
  EVP_PKEY *pkey = rsa_key (modulus);
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey (NULL, pkey, NULL);
  Vfs495Crypto host = { 0 }, sensor = { 0 };
  guint8 client_random[32], cke_be[VFS495_RSA_LEN];
  size_t pm_len = sizeof premaster;   /* OpenSSL wants room for a whole RSA block */
  const guint8 *cke;

  for (int i = 0; i < 32; i++)
    server_hello[11 + i] = (guint8) (0x40 + i);
  hello = vfs495_crypto_hello (&host, tpl, &error);
  g_assert_no_error (error);
  memcpy (client_random, hello->data + 3 + 11, 32);
  flight = vfs495_crypto_key_exchange (&host, server_hello, sizeof server_hello, modulus, &error);
  g_assert_no_error (error);

  /* 11 | len | 16 03 00 01 04 | 10 00 01 00 | RSA block | CCS | Finished record */
  g_assert_cmpuint (flight->data[0], ==, 0x11);
  g_assert_cmpuint (flight->len - 3, ==, (gsize) (flight->data[1] | flight->data[2] << 8));
  cke = flight->data + 3 + 5 + 4;
  memcpy (cke_be, cke, sizeof cke_be);
  g_assert_true (EVP_PKEY_decrypt_init (ctx) > 0);
  g_assert_true (EVP_PKEY_CTX_set_rsa_padding (ctx, RSA_PKCS1_PADDING) > 0);
  g_assert_true (EVP_PKEY_decrypt (ctx, premaster, &pm_len, cke_be, sizeof cke_be) > 0);
  g_assert_cmpuint (pm_len, ==, 48);
  g_assert_cmpuint (premaster[0], ==, 0x03);
  g_assert_cmpuint (premaster[1], ==, 0x00);

  vfs495_crypto_derive (&sensor, premaster, client_random, server_hello + 11, master, keyblock);
  g_byte_array_append (hs, hello->data + 3 + 5, hello->len - 3 - 5);
  g_byte_array_append (hs, server_hello + 5, 42);   /* the record only, not the trailing bytes */
  g_byte_array_append (hs, cke - 4, 4 + VFS495_RSA_LEN);
  vfs495_crypto_finished (master, hs->data, hs->len, fin);
  {
    Vfs495Crypto s = sensor_side (&sensor);
    const guint8 *rec = cke + VFS495_RSA_LEN + 6;

    finished = vfs495_crypto_open (&s, rec, flight->data + flight->len - rec, &error);
    g_assert_no_error (error);
    g_assert_cmpuint (finished->len, ==, 40);
    g_assert_cmpmem (finished->data + 4, 36, fin, 36);
  }
  EVP_PKEY_CTX_free (ctx);
  EVP_PKEY_free (pkey);
  vfs495_crypto_clear (&host);
}

/* deterministic mode repeats a session's random values; normal mode never does */
static void
test_crypto_deterministic (void)
{
  g_autoptr(GBytes) tpl = hello_template ();
  Vfs495Crypto c = { 0 };
  guint8 a[64], b[64];

  for (int mode = 1; mode >= 0; mode--)
    {
      g_autoptr(GByteArray) h1 = NULL;
      g_autoptr(GByteArray) h2 = NULL;

      vfs495_random_set_deterministic (mode);
      h1 = vfs495_crypto_hello (&c, tpl, NULL);
      g_assert_true (vfs495_random (a, sizeof a));
      vfs495_random_set_deterministic (mode);
      h2 = vfs495_crypto_hello (&c, tpl, NULL);
      g_assert_true (vfs495_random (b, sizeof b));
      if (mode)
        {
          g_assert_cmpmem (h1->data, h1->len, h2->data, h2->len);
          g_assert_cmpmem (a, sizeof a, b, sizeof b);
        }
      else
        {
          g_assert_true (memcmp (h1->data + 14, h2->data + 14, 32) != 0);
          g_assert_true (memcmp (a, b, sizeof a) != 0);
        }
    }
  vfs495_crypto_clear (&c);
}

/* ---- signed patches ---------------------------------------------------------------------- */

static void
test_patch_for_sensor (void)
{
  const guint8 label[8] = { 0x00, 0x40, 0x00, 0x00, 0x02, 'P', 'S', 0xff };
  guint8 payload[8 + 5 + 256 + 20], flash[4096];
  g_autofree guint8 *rsa = NULL;
  g_autofree guint8 *cached = NULL;
  g_autoptr(GError) error = NULL;
  gsize len;

  memcpy (payload, label, 8);
  payload[8] = 0x06;
  payload[9] = 0x02;
  payload[10] = 0x00;
  payload[11] = 0x00;
  payload[12] = 0x01;
  memset (payload + 13, 0x5a, 256);                    /* RSA signature */
  memset (payload + 13 + 256, 0xb0, 20);               /* body */

  /* no cache entry: the patch as HP ships it */
  memset (flash, 0xff, sizeof flash);
  rsa = vfs495_patch_for_sensor (payload, sizeof payload, flash, sizeof flash, &len, &error);
  g_assert_no_error (error);
  g_assert_cmpmem (rsa, len, payload + 8, sizeof payload - 8);

  /* the label at a non-cache offset is not a cache entry: still the RSA form */
  memcpy (flash + 3000, label, 8);
  memset (flash + 3008, 0xee, 32);
  {
    g_autofree guint8 *again = vfs495_patch_for_sensor (payload, sizeof payload, flash, sizeof flash, &len, &error);

    g_assert_no_error (error);
    g_assert_cmpmem (again, len, payload + 8, sizeof payload - 8);
  }
  /* with the entry in a cache slot: 06 02 00 20 00, the cached HMAC, the body */
  memcpy (flash + 3936, label, 8);
  memset (flash + 3936 + 8, 0xcc, 32);
  cached = vfs495_patch_for_sensor (payload, sizeof payload, flash, sizeof flash, &len, &error);
  g_assert_no_error (error);
  g_assert_cmpuint (len, ==, 5 + 32 + 20);
  g_assert_cmpmem (cached, 5, ((const guint8[]) { 0x06, 0x02, 0x00, 0x20, 0x00 }), 5);
  g_assert_cmpuint (cached[5], ==, 0xcc);
  g_assert_cmpuint (cached[5 + 31], ==, 0xcc);
  g_assert_cmpuint (cached[5 + 32], ==, 0xb0);

  /* not a signed patch */
  payload[8] = 0x07;
  g_assert_null (vfs495_patch_for_sensor (payload, sizeof payload, flash, sizeof flash, &len, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
}

/* ---- beta diagnostics -------------------------------------------------------------------- */

static char *
diag_dir_with_until (gint64 until)
{
  g_autofree char *dir = g_dir_make_tmp ("vfs495-diag-XXXXXX", NULL);
  g_autofree char *path = g_build_filename (dir, "until", NULL);
  g_autofree char *text = g_strdup_printf ("%" G_GINT64_FORMAT "\n", until);

  g_assert_true (g_file_set_contents (path, text, -1, NULL));
  g_setenv ("VFS495_DIAG_DIR", dir, TRUE);
  return g_steal_pointer (&dir);
}

static void
remove_tree (const char *path)
{
  g_autoptr(GDir) d = g_dir_open (path, 0, NULL);
  const char *name;

  while (d && (name = g_dir_read_name (d)))
    {
      g_autofree char *p = g_build_filename (path, name, NULL);

      if (g_file_test (p, G_FILE_TEST_IS_DIR))
        remove_tree (p);
      else
        g_unlink (p);
    }
  g_rmdir (path);
}

static guint
count_swipes (const char *dir)
{
  g_autoptr(GDir) d = g_dir_open (dir, 0, NULL);
  const char *name;
  guint n = 0;

  while ((name = g_dir_read_name (d)))
    n += g_ascii_isdigit (name[0]);
  return n;
}

static void
test_diag_switch (void)
{
  gint64 now = g_get_real_time () / G_USEC_PER_SEC;
  g_autofree char *past = diag_dir_with_until (now - 1);
  g_autofree char *future = NULL;
  Vfs495Diag *d;

  g_assert_null (vfs495_diag_open ());                 /* expired */
  remove_tree (past);
  g_assert_null (vfs495_diag_open ());                 /* no folder: off */
  future = diag_dir_with_until (now + 3600);
  d = vfs495_diag_open ();
  g_assert_nonnull (d);
  vfs495_diag_unref (d);
  remove_tree (future);
  g_unsetenv ("VFS495_DIAG_DIR");
}

static void
test_diag_records (void)
{
  g_autofree char *dir = diag_dir_with_until (g_get_real_time () / G_USEC_PER_SEC + 3600);
  g_autoptr(Vfs495Diag) d = vfs495_diag_open ();
  g_autoptr(GDir) list = NULL;
  g_autofree char *swipe_dir = NULL;
  g_autofree char *json = NULL;
  g_autofree char *events = NULL;
  g_autofree char *pgm = NULL;
  g_autofree char *path = NULL;
  const guint8 image[VFS495_MAIN_WIDTH * 2] = { 7 }, plain[272] = { 1, 0xfe };
  Vfs495DiagSwipe w = { .action = "verify", .verdict = "ok", .error = "a \"quoted\" message", .lines = 2 };
  const char *name;
  gsize len;
  GStatBuf st;

  g_assert_nonnull (d);
  vfs495_diag_event (d, "armed: %s", "waiting");
  w.info.rows = 2;
  vfs495_diag_swipe (d, &w, plain, sizeof plain, image, 2);

  path = g_build_filename (dir, "events.log", NULL);
  g_assert_true (g_file_get_contents (path, &events, NULL, NULL));
  g_assert_nonnull (strstr (events, "ms  armed: waiting\n"));
  g_assert_cmpint (g_stat (path, &st), ==, 0);
  g_assert_cmpint (st.st_mode & 0777, ==, 0600);

  list = g_dir_open (dir, 0, NULL);
  while ((name = g_dir_read_name (list)))
    if (g_ascii_isdigit (name[0]))
      swipe_dir = g_build_filename (dir, name, NULL);
  g_assert_nonnull (swipe_dir);
  g_assert_true (g_str_has_suffix (swipe_dir, "-verify"));
  g_assert_cmpint (g_stat (swipe_dir, &st), ==, 0);
  g_assert_cmpint (st.st_mode & 0777, ==, 0700);
  g_clear_pointer (&path, g_free);
  path = g_build_filename (swipe_dir, "swipe.json", NULL);
  g_assert_true (g_file_get_contents (path, &json, NULL, NULL));
  g_assert_nonnull (strstr (json, "\"verdict\": \"ok\""));
  g_assert_nonnull (strstr (json, "\"error\": \"a \\\"quoted\\\" message\""));
  g_assert_nonnull (strstr (json, "\"rows\": 2"));
  g_clear_pointer (&path, g_free);
  path = g_build_filename (swipe_dir, "image.pgm", NULL);
  g_assert_true (g_file_get_contents (path, &pgm, &len, NULL));
  g_assert_true (g_str_has_prefix (pgm, "P5\n200 2\n255\n"));
  g_assert_cmpuint (len, ==, strlen ("P5\n200 2\n255\n") + sizeof image);
  g_assert_cmpint (g_stat (path, &st), ==, 0);
  g_assert_cmpint (st.st_mode & 0777, ==, 0600);

  remove_tree (dir);
  g_unsetenv ("VFS495_DIAG_DIR");
}

static void
test_diag_prune (void)
{
  g_autofree char *dir = diag_dir_with_until (g_get_real_time () / G_USEC_PER_SEC + 3600);
  g_autoptr(Vfs495Diag) d = vfs495_diag_open ();
  Vfs495DiagSwipe w = { .action = "verify", .verdict = "ok" };

  /* things that are not our swipe folders must survive pruning: a digit-named folder
   * with a file in it, and a symlink with a swipe-like name pointing at it */
  {
    g_autofree char *keep = g_build_filename (dir, "20200101-keep", NULL);
    g_autofree char *keep_file = g_build_filename (keep, "important.txt", NULL);
    g_autofree char *link = g_build_filename (dir, "20200101-000000.000-verify", NULL);

    g_assert_cmpint (g_mkdir (keep, 0700), ==, 0);
    g_assert_true (g_file_set_contents (keep_file, "keep me", -1, NULL));
    g_assert_cmpint (symlink (keep, link), ==, 0);
    for (int i = 0; i < VFS495_DIAG_MAX_SWIPES + 5; i++)
      vfs495_diag_swipe (d, &w, NULL, 0, NULL, 0);
    g_assert_true (g_file_test (keep_file, G_FILE_TEST_EXISTS));
    g_assert_true (g_file_test (link, G_FILE_TEST_IS_SYMLINK));
  }
  g_assert_cmpuint (count_swipes (dir), ==, VFS495_DIAG_MAX_SWIPES + 2);   /* + keep folder and link */
  remove_tree (dir);
  g_unsetenv ("VFS495_DIAG_DIR");
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/assemble/normal", test_assemble_normal);
  g_test_add_func ("/assemble/speed-change", test_assemble_speed_change);
  g_test_add_func ("/assemble/verdicts", test_assemble_verdicts);
  g_test_add_func ("/assemble/short", test_assemble_short);
  g_test_add_func ("/assemble/tiny", test_assemble_tiny);
  g_test_add_func ("/assemble/dead-column", test_assemble_dead_column);
  g_test_add_func ("/assemble/deterministic", test_assemble_deterministic);
  g_test_add_func ("/stream/round-trip", test_stream_round_trip);
  g_test_add_func ("/stream/dropped-frames", test_stream_dropped_frames);
  g_test_add_func ("/stream/wrong-key", test_stream_wrong_key);
  g_test_add_func ("/stream/incremental", test_stream_incremental);
  g_test_add_func ("/finger-off/swipes", test_finger_off_swipes);
  g_test_add_func ("/finger-off/not-reported", test_finger_off_not_reported);
  g_test_add_func ("/commands/parse", test_commands_parse);
  g_test_add_func ("/commands/malformed", test_commands_malformed);
  g_test_add_func ("/crypto/records", test_crypto_records);
  g_test_add_func ("/crypto/finish", test_crypto_finish);
  g_test_add_func ("/crypto/handshake", test_crypto_handshake);
  g_test_add_func ("/crypto/deterministic", test_crypto_deterministic);
  g_test_add_func ("/patch/for-sensor", test_patch_for_sensor);
  g_test_add_func ("/diag/switch", test_diag_switch);
  g_test_add_func ("/diag/records", test_diag_records);
  g_test_add_func ("/diag/prune", test_diag_prune);
  return g_test_run ();
}
