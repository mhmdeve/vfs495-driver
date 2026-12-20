#include "vfs495-commands.h"
#include "vfs495-protocol.h"

#include <string.h>

#define HEADER_LEN 12   /* magic, u32 count */
#define ENTRY_LEN  12   /* u8 phase, u8 flags, u16 key offset, u32 data length, u32 length */
/* Bounds from the real command file (26 commands, the largest payload the 3033-byte arming
 * program, the largest data block the 512 KB flash read), with generous headroom. The driver
 * runs as root inside fprintd and sends payload[0] as the command byte, so an empty or absurd
 * entry must be refused here, not trusted there. */
#define MAX_COMMANDS 256
#define MAX_PAYLOAD  16384
#define MAX_DATA_LEN (1024 * 1024)

static void
command_free (gpointer p)
{
  Vfs495Command *c = p;

  g_bytes_unref (c->payload);
  g_free (c);
}

/* little-endian reads that are valid at any alignment */
static guint16
le16 (const guint8 *p)
{
  return (guint16) (p[0] | p[1] << 8);
}

static guint32
le32 (const guint8 *p)
{
  return (guint32) p[0] | (guint32) p[1] << 8 | (guint32) p[2] << 16 | (guint32) p[3] << 24;
}

/* The decoder writes pixel i of a line to column descramble[i], so the table must be a
 * permutation of the line's columns. */
static gboolean
read_descramble (const guint8 *p, guint16 table[VFS495_LINE_WIDTH])
{
  gboolean seen[VFS495_LINE_WIDTH] = { FALSE };

  for (int k = 0; k < VFS495_LINE_WIDTH; k++)
    {
      guint16 v = le16 (p + 2 * k);

      if (v >= VFS495_LINE_WIDTH || seen[v])
        return FALSE;
      seen[v] = TRUE;
      table[k] = v;
    }
  return TRUE;
}

/* where a phase sits in the file; the descramble table is written last although its
 * phase number (5) is lower than close (6) */
static int
phase_rank (guint8 phase)
{
  return phase == VFS495_PHASE_DESCRAMBLE ? VFS495_PHASE_CLOSE + 1 : phase;
}

Vfs495Commands *
vfs495_commands_parse (const guint8 *data, gsize len, const char *name, GError **error)
{
  gsize pos = HEADER_LEN;
  guint32 count;
  guint seen[VFS495_PHASE_CLOSE + 1] = { 0 };
  int last_phase = -1;
  Vfs495Commands *cmds;

  if (len < HEADER_LEN || memcmp (data, "VFS495C2", 8) != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "%s: not a VFS495 command file", name);
      return NULL;
    }
  count = le32 (data + 8);
  if (count == 0 || count > MAX_COMMANDS)
    goto bad_count;
  cmds = g_new0 (Vfs495Commands, 1);
  cmds->commands = g_ptr_array_new_with_free_func (command_free);
  for (guint32 i = 0; i < count; i++)
    {
      const guint8 *e = data + pos;
      Vfs495Command *c;
      guint32 n;
      guint16 key_offset;

      if (len - pos < ENTRY_LEN)
        goto bad;
      n = le32 (e + 8);
      key_offset = le16 (e + 2);
      /* phases in file order (pre, hello, setup, rearm, arm, close, descramble -- note the
       * descramble phase number is lower than close, so rank by file order, not by number),
       * each entry bounded, no empty payload, only the one known flag, key field fits */
      if (len - pos - ENTRY_LEN < n || e[0] > VFS495_PHASE_CLOSE ||
          phase_rank (e[0]) < last_phase ||
          n == 0 || n > MAX_PAYLOAD || le32 (e + 4) > MAX_DATA_LEN ||
          (e[1] & ~VFS495_FLAG_FLASH_SIGNATURE) != 0 ||
          (key_offset != VFS495_NO_KEY && (gsize) key_offset + VFS495_KEY_FIELD_LEN > n) ||
          ((e[1] & VFS495_FLAG_FLASH_SIGNATURE) && n < 8 + 5 + 256))
        goto bad;
      last_phase = phase_rank (e[0]);
      seen[e[0]]++;
      pos += ENTRY_LEN + n;
      if (e[0] == VFS495_PHASE_DESCRAMBLE)
        {
          if (seen[e[0]] > 1 || n != 2 * VFS495_LINE_WIDTH ||
              !read_descramble (e + ENTRY_LEN, cmds->descramble))
            goto bad;
          continue;
        }
      c = g_new0 (Vfs495Command, 1);
      c->phase = e[0];
      c->flags = e[1];
      c->key_offset = key_offset;
      c->data_len = le32 (e + 4);
      c->payload = g_bytes_new (e + ENTRY_LEN, n);
      g_ptr_array_add (cmds->commands, c);
    }
  /* exactly the entries the count promised, and every phase the driver needs to run a
   * session: without a hello or an arming command it could only fail later, mid-claim */
  if (pos != len || seen[VFS495_PHASE_PRE] == 0 || seen[VFS495_PHASE_HELLO] != 1 ||
      seen[VFS495_PHASE_SETUP] == 0 || seen[VFS495_PHASE_ARM] != 1 ||
      seen[VFS495_PHASE_DESCRAMBLE] != 1)
    goto bad;
  return cmds;

bad_count:
  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "%s: implausible command count %u", name, count);
  return NULL;
bad:
  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "%s: malformed entry at offset %zu", name, pos);
  vfs495_commands_free (cmds);
  return NULL;
}

Vfs495Commands *
vfs495_commands_load (const char *path, GError **error)
{
  g_autofree char *data = NULL;
  gsize len;

  if (!g_file_get_contents (path, &data, &len, error))
    return NULL;
  return vfs495_commands_parse ((const guint8 *) data, len, path, error);
}

void
vfs495_commands_free (Vfs495Commands *cmds)
{
  if (!cmds)
    return;
  g_ptr_array_unref (cmds->commands);
  g_free (cmds);
}
