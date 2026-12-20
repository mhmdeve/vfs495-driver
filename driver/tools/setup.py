#!/usr/bin/env python3
"""vfs495-setup: set up fingerprints for the Validity VFS495 reader, phone-style.

All ten fingers fprintd knows can be enrolled (that is the maximum: one print per
named finger), each with the driver's eight enrollment swipes plus fprintd's
duplicate check. Enrollment, deletion and verification go through fprintd over
D-Bus, so prints land exactly where login, the lock screen and sudo look for
them, and any enrolled finger unlocks.

While enrolling, an animated fingerprint fills in swipe by swipe and the guidance
text says what to do next (swipe, lift, centre, slower), like a phone's setup.
fprintd does not send fingerprint images over D-Bus, so "Preview a swipe"
captures one swipe directly through libfprint and shows the real image the
sensor saw, revealed top to bottom. The preview image lives only in memory:
it is never saved, and it is cleared when you leave the preview or close the
window.

Usage:
  vfs495-setup            open the setup window
  vfs495-setup --demo     simulated reader, to see the flow without hardware
  vfs495-setup --self-test  check the finger/status tables and exit
"""
import math
import os
import sys

# fprintd's ten named fingers: the maximum that can be enrolled per user.
FINGERS = [
    ("left-thumb", "Left thumb"),
    ("left-index-finger", "Left index"),
    ("left-middle-finger", "Left middle"),
    ("left-ring-finger", "Left ring"),
    ("left-little-finger", "Left little"),
    ("right-thumb", "Right thumb"),
    ("right-index-finger", "Right index"),
    ("right-middle-finger", "Right middle"),
    ("right-ring-finger", "Right ring"),
    ("right-little-finger", "Right little"),
]
FINGER_NAMES = dict(FINGERS)
MAX_FINGERS = len(FINGERS)

# Guidance for each accepted swipe, like a phone asking for the edges of the print.
STAGE_TIPS = [
    "Place your finger flat on the reader and swipe slowly downward.",
    "Lift your finger, then swipe again — use the centre of the fingertip.",
    "Again, a little to the left this time.",
    "Again, a little to the right.",
    "Swipe with the tip of your finger.",
    "Swipe with more of the finger pad.",
    "Nearly there — one steady swipe.",
    "Last ones: swipe naturally, as you will to unlock.",
    "One more natural swipe.",
]

ENROLL_MESSAGES = {
    "enroll-stage-passed": "Good swipe. Lift your finger, then swipe again.",
    "enroll-completed": "Fingerprint saved.",
    "enroll-duplicate": "That finger is already enrolled — try a different finger.",
    "enroll-retry-scan": "That swipe was not clear. Swipe again, slowly and flat.",
    "enroll-swipe-too-short": "Swipe was too short. Start higher and swipe the whole finger.",
    "enroll-finger-not-centered": "Finger was off centre. Centre it on the reader and swipe again.",
    "enroll-too-fast": "Too fast. Swipe slowly, with light steady pressure.",
    "enroll-remove-and-retry": "Lift your finger completely, then swipe again.",
    "enroll-data-full": "No room for more fingerprints.",
    "enroll-failed": "Enrollment failed. Please try again.",
    "enroll-disconnected": "The reader disconnected. Reconnect it and try again.",
    "enroll-unknown-error": "Something went wrong. Please try again.",
}

VERIFY_MESSAGES = {
    "verify-match": "Matched — this finger can unlock.",
    "verify-no-match": "No match. That finger is not enrolled, or the swipe was unclear.",
    "verify-retry-scan": "That swipe was not clear. Try again.",
    "verify-swipe-too-short": "Swipe was too short. Swipe the whole finger.",
    "verify-finger-not-centered": "Finger was off centre. Centre it and try again.",
    "verify-too-fast": "Too fast. Swipe slowly.",
    "verify-disconnected": "The reader disconnected.",
    "verify-unknown-error": "Something went wrong. Please try again.",
}


def stage_tip(stage, total):
    """Guidance before swipe number `stage` (0-based) of `total`."""
    if stage <= 0:
        return STAGE_TIPS[0]
    if stage >= total - 1:
        return STAGE_TIPS[-1]
    return STAGE_TIPS[min(stage, len(STAGE_TIPS) - 2)]


def enroll_message(status):
    return ENROLL_MESSAGES.get(status, "Swipe again.")


def verify_message(status):
    return VERIFY_MESSAGES.get(status, "Try again.")


def is_retry(status):
    return status not in ("enroll-stage-passed", "enroll-completed", "verify-match")


def synthetic_preview(width=200, height=320):
    """A fingerprint-like greyscale image for --demo (never a real print)."""
    cx, cy = width / 2, height * 0.42
    out = bytearray(width * height)
    for y in range(height):
        for x in range(width):
            d = math.hypot((x - cx) * 1.25, y - cy)
            ridge = math.sin(d * 0.55 + 2.2 * math.sin(math.atan2(y - cy, x - cx) * 2))
            edge = max(0.0, 1.0 - (abs(x - cx) / (width * 0.46)) ** 3)
            out[y * width + x] = int(235 - edge * (110 + 90 * ridge))
    return bytes(out), width, height


def self_test():
    assert MAX_FINGERS == 10
    assert len({name for name, _ in FINGERS}) == 10
    assert FINGER_NAMES["right-index-finger"] == "Right index"
    assert stage_tip(0, 9).startswith("Place")
    assert stage_tip(8, 9).startswith("One more")
    assert "already enrolled" in enroll_message("enroll-duplicate")
    assert "off centre" in enroll_message("enroll-finger-not-centered")
    assert "Matched" in verify_message("verify-match")
    assert is_retry("enroll-too-fast") and not is_retry("enroll-completed")
    img, w, h = synthetic_preview(40, 50)
    assert len(img) == w * h
    print("vfs495-setup self-test: ok (10 fingers, guidance, messages, demo image)")
    return 0


# ---------------------------------------------------------------------------
# GUI (GTK 4). Imported lazily so --self-test works without a display stack.
# ---------------------------------------------------------------------------

def run_gui(demo=False):
    try:
        import gi

        try:
            gi.require_foreign("cairo")   # GTK4 draw functions hand us a cairo.Context
            cairo_ok = True
        except ImportError:
            cairo_ok = False   # python3-gi-cairo missing: GUI works, animation does not
        gi.require_version("Gtk", "4.0")
        gi.require_version("Gdk", "4.0")
        from gi.repository import Gdk, GdkPixbuf, Gio, GLib, Gtk
    except (ImportError, ValueError) as exc:
        print(f"vfs495-setup needs GTK 4 Python bindings: {exc}\n"
              "Install them with: sudo apt install python3-gi python3-gi-cairo "
              "gir1.2-gtk-4.0 gir1.2-fprint-2.0",
              file=sys.stderr)
        return 1

    import cairo

    FPRINT = "net.reactivated.Fprint"
    ACCENT = (0.13, 0.55, 0.95)
    GREEN = (0.16, 0.72, 0.38)
    RED = (0.88, 0.28, 0.25)
    GREY = (0.55, 0.57, 0.60)

    class FingerprintView(Gtk.DrawingArea):
        """Phone-style animated fingerprint: ridges fill in as swipes pass, a scan
        line sweeps while waiting, success draws a check, a retry shakes."""

        def __init__(self):
            super().__init__()
            self.set_size_request(210, 250)
            self.set_draw_func(self._draw)
            self.mode = "idle"          # idle | waiting | success | retry
            self.fill = 0.0             # 0..1 of the print filled in
            self.fill_target = 0.0
            self.phase = 0.0
            self.shake = 0.0
            GLib.timeout_add(16, self._tick)

        def _tick(self):
            self.phase += 0.016
            if abs(self.fill_target - self.fill) > 0.001:
                self.fill += (self.fill_target - self.fill) * 0.12
            if self.shake > 0:
                self.shake = max(0.0, self.shake - 0.05)
            self.queue_draw()
            return True

        def set_progress(self, done, total):
            self.fill_target = done / total if total else 0.0

        def reset(self):
            self.mode = "idle"
            self.fill = self.fill_target = 0.0

        def _ridges(self, cr, w, h, colour, alpha, clip_top=None):
            cx, cy = w / 2, h * 0.46
            cr.save()
            if clip_top is not None:
                cr.rectangle(0, clip_top, w, h - clip_top)
                cr.clip()
            cr.set_source_rgba(*colour, alpha)
            cr.set_line_width(3.2)
            cr.set_line_cap(cairo.LINE_CAP_ROUND)
            for i in range(1, 15):
                rx, ry = i * 7.6, i * 10.2
                gap = 0.55 + 0.35 * math.sin(i * 2.3)
                start = -math.pi / 2 + gap
                cr.save()
                cr.translate(cx, cy)
                cr.scale(1.0, ry / rx)
                cr.arc(0, 0, rx, start, start + 2 * math.pi - 2 * gap)
                cr.restore()
                cr.stroke()
            cr.restore()

        def _draw(self, _area, cr, w, h):
            shake_x = math.sin(self.phase * 55) * 7 * self.shake if self.shake > 0 else 0
            cr.translate(shake_x, 0)
            pulse = 0.75 + 0.25 * math.sin(self.phase * 2.4) if self.mode in ("idle", "waiting") else 1.0
            # fingertip outline
            cr.set_source_rgba(*GREY, 0.35 * pulse)
            cr.set_line_width(2)
            cr.save()
            cr.translate(w / 2, h * 0.46)
            cr.scale(1.0, 1.34)
            cr.arc(0, 0, w * 0.40, 0, 2 * math.pi)
            cr.restore()
            cr.stroke()
            self._ridges(cr, w, h, GREY, 0.38)
            if self.fill > 0:
                colour = GREEN if self.mode == "success" else ACCENT
                self._ridges(cr, w, h, colour, 0.95, clip_top=h * (1.0 - self.fill))
            if self.mode == "waiting":
                y = (self.phase * 0.45 % 1.0) * h
                grad = cairo.LinearGradient(0, y - 46, 0, y + 6)
                grad.add_color_stop_rgba(0, *ACCENT, 0)
                grad.add_color_stop_rgba(1, *ACCENT, 0.30)
                cr.set_source(grad)
                cr.rectangle(w * 0.08, y - 46, w * 0.84, 52)
                cr.fill()
                cr.set_source_rgba(*ACCENT, 0.9)
                cr.set_line_width(2.5)
                cr.move_to(w * 0.08, y)
                cr.line_to(w * 0.92, y)
                cr.stroke()
            if self.mode == "success":
                cr.set_source_rgba(*GREEN, 1)
                cr.set_line_width(9)
                cr.set_line_cap(cairo.LINE_CAP_ROUND)
                cr.set_line_join(cairo.LINE_JOIN_ROUND)
                cx, cy = w / 2, h * 0.46
                cr.move_to(cx - 42, cy + 2)
                cr.line_to(cx - 13, cy + 32)
                cr.line_to(cx + 46, cy - 36)
                cr.stroke()
            if self.mode == "retry":
                cr.set_source_rgba(*RED, 0.85)
                cr.set_line_width(4)
                cr.arc(w / 2, h * 0.46, w * 0.43, 0, 2 * math.pi)
                cr.stroke()

    class _NoAnimation(Gtk.Label):
        """Stand-in with the FingerprintView interface when python3-gi-cairo is absent."""

        def __init__(self, label):
            super().__init__(label=label, justify=Gtk.Justification.CENTER)
            self.set_size_request(210, 250)
            self.mode = "idle"
            self.fill = self.fill_target = self.shake = 0.0

        def set_progress(self, done, total):
            self.fill_target = done / total if total else 0.0

        def reset(self):
            self.mode = "idle"
            self.fill = self.fill_target = 0.0

    class SetupWindow(Gtk.ApplicationWindow):
        def __init__(self, app):
            super().__init__(application=app, title="Fingerprint Setup — VFS495")
            self.set_default_size(1020, 620)
            self.demo = demo
            self.username = GLib.get_user_name()
            self.device = None          # Gio.DBusProxy for the fprintd device
            self.enrolled = set()
            self.total_stages = 9       # 8 driver swipes + fprintd duplicate check
            self.busy = None            # None | enroll | verify | preview | delete
            self.current_finger = None
            self.stage = 0
            self.queue = []             # enroll-all queue of finger names
            self.claimed = False
            self.preview_pixbuf = None
            self._build_ui()
            if demo:
                self.enrolled = {"right-index-finger"}
                self._set_status("Demo reader (simulated) — no hardware is used.")
                self._refresh_fingers()
            else:
                self._connect_fprintd()

        # -- layout ---------------------------------------------------------
        def _build_ui(self):
            css = Gtk.CssProvider()
            css_text = """
                .card { border: 1px solid alpha(currentColor, 0.18); border-radius: 12px; padding: 7px; }
                .card-enrolled { border-color: rgba(41,184,97,0.65); }
                .guidance { font-size: 17px; font-weight: 600; }
                .subtle { opacity: 0.72; }
                .chip { border-radius: 999px; padding: 2px 10px; font-size: 12px; }
            """
            try:
                css.load_from_string(css_text)
            except (AttributeError, TypeError):
                css.load_from_data(css_text.encode(), -1)
            Gtk.StyleContext.add_provider_for_display(
                Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

            root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
            for setter, value in (("set_margin_top", 14), ("set_margin_bottom", 14),
                                  ("set_margin_start", 16), ("set_margin_end", 16)):
                getattr(root, setter)(value)
            self.set_child(root)

            title = Gtk.Label(label="Fingerprint setup", xalign=0)
            title.add_css_class("title-1")
            root.append(title)
            self.status = Gtk.Label(label="Looking for the fingerprint reader…", xalign=0, wrap=True)
            self.status.add_css_class("subtle")
            root.append(self.status)
            self.count_bar = Gtk.ProgressBar(show_text=True)
            root.append(self.count_bar)

            panes = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
            panes.set_vexpand(True)
            root.append(panes)

            # left: the ten fingers
            left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            left.set_size_request(430, -1)
            panes.append(left)
            hands = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            hands.set_vexpand(True)
            left.append(hands)
            self.cards = {}
            for hand, fingers in (("Left hand", FINGERS[:5]), ("Right hand", FINGERS[5:])):
                column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
                column.set_hexpand(True)
                heading = Gtk.Label(label=hand, xalign=0)
                heading.add_css_class("heading")
                column.append(heading)
                for name, label in fingers:
                    column.append(self._finger_card(name, label))
                hands.append(column)
            self.enroll_all_btn = Gtk.Button(label="Enroll all remaining fingers (maximum setup)")
            self.enroll_all_btn.add_css_class("suggested-action")
            self.enroll_all_btn.connect("clicked", lambda *_: self._enroll_all())
            left.append(self.enroll_all_btn)

            # right: animated stage + guidance + preview
            right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            right.set_hexpand(True)
            panes.append(right)
            if cairo_ok:
                self.view = FingerprintView()
            else:
                self.view = _NoAnimation(
                    label="Animation unavailable — install python3-gi-cairo.\n"
                          "Enrollment, preview and guidance still work.")
            self.view.set_halign(Gtk.Align.CENTER)
            right.append(self.view)
            self.preview_picture = Gtk.Picture()
            self.preview_picture.set_size_request(180, 250)
            self.preview_picture.set_halign(Gtk.Align.CENTER)
            self.preview_picture.set_visible(False)
            right.append(self.preview_picture)
            self.guidance = Gtk.Label(
                label="Choose a finger to enroll. You can set up all 10 fingers.",
                wrap=True, justify=Gtk.Justification.CENTER)
            self.guidance.add_css_class("guidance")
            right.append(self.guidance)
            self.detail = Gtk.Label(label="", wrap=True, justify=Gtk.Justification.CENTER)
            self.detail.add_css_class("subtle")
            right.append(self.detail)
            self.dots = Gtk.Label(label="")
            self.dots.set_halign(Gtk.Align.CENTER)
            right.append(self.dots)
            buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            buttons.set_halign(Gtk.Align.CENTER)
            self.preview_btn = Gtk.Button(label="Preview a swipe (see my fingerprint)")
            self.preview_btn.connect("clicked", lambda *_: self._preview())
            buttons.append(self.preview_btn)
            self.verify_btn = Gtk.Button(label="Test unlock (any finger)")
            self.verify_btn.connect("clicked", lambda *_: self._verify())
            buttons.append(self.verify_btn)
            self.cancel_btn = Gtk.Button(label="Cancel")
            self.cancel_btn.set_visible(False)
            self.cancel_btn.connect("clicked", lambda *_: self._cancel())
            buttons.append(self.cancel_btn)
            right.append(buttons)
            note = Gtk.Label(
                label="Enrollment is stored by fprintd for login, lock screen and sudo. "
                      "The preview image is shown only here and is never saved.",
                wrap=True, justify=Gtk.Justification.CENTER)
            note.add_css_class("subtle")
            right.append(note)
            credit = Gtk.Button(label="Developed by Muhammad Hamza Mushtaq (mhmdeve)")
            credit.add_css_class("flat")
            credit.add_css_class("subtle")
            credit.connect("clicked", lambda *_: self._about())
            right.append(credit)
            self.connect("close-request", self._on_close)

        def _about(self):
            dialog = Gtk.AboutDialog(
                transient_for=self, modal=True,
                program_name="Fingerprint Setup — VFS495",
                version="0.9.0",
                comments="Setup for the Validity VFS495 fingerprint reader: enroll all "
                         "10 fingers with guided animation and swipe preview.",
                authors=["Muhammad Hamza Mushtaq (mhmdeve)"],
                website="https://github.com/mhmdeve/vfs495-driver",
                website_label="github.com/mhmdeve/vfs495-driver",
                license_type=Gtk.License.LGPL_2_1,
                copyright="© Muhammad Hamza Mushtaq (mhmdeve)")
            dialog.present()

        def _finger_card(self, name, label):
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            card.add_css_class("card")
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            title = Gtk.Label(label=label, xalign=0)
            title.set_hexpand(True)
            row.append(title)
            chip = Gtk.Label(label="Not set up")
            chip.add_css_class("chip")
            row.append(chip)
            card.append(row)
            actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            enroll = Gtk.Button(label="Enroll")
            enroll.set_hexpand(True)
            enroll.connect("clicked", lambda *_a, n=name: self._start_enroll([n]))
            actions.append(enroll)
            delete = Gtk.Button(label="Delete")
            delete.connect("clicked", lambda *_a, n=name, b=delete: self._delete(n, b))
            actions.append(delete)
            card.append(actions)
            self.cards[name] = {"card": card, "chip": chip, "enroll": enroll, "delete": delete}
            return card

        def _refresh_fingers(self):
            for name, _label in FINGERS:
                widgets = self.cards[name]
                done = name in self.enrolled
                widgets["chip"].set_label("✓ Enrolled" if done else "Not set up")
                widgets["enroll"].set_label("Re-enroll" if done else "Enroll")
                widgets["delete"].set_sensitive(done and not self.busy)
                widgets["enroll"].set_sensitive(not self.busy)
                if done:
                    widgets["card"].add_css_class("card-enrolled")
                else:
                    widgets["card"].remove_css_class("card-enrolled")
            count = len(self.enrolled)
            self.count_bar.set_fraction(count / MAX_FINGERS)
            self.count_bar.set_text(f"{count} of {MAX_FINGERS} fingers enrolled"
                                    + (" — maximum setup complete" if count == MAX_FINGERS else ""))
            self.enroll_all_btn.set_sensitive(not self.busy and count < MAX_FINGERS)
            self.preview_btn.set_sensitive(not self.busy)
            self.verify_btn.set_sensitive(not self.busy and count > 0)

        def _set_status(self, text):
            self.status.set_text(text)

        def _guide(self, main, detail=""):
            self.guidance.set_text(main)
            self.detail.set_text(detail)

        def _dots(self):
            if self.busy == "enroll":
                self.dots.set_text("●" * self.stage + "○" * max(0, self.total_stages - self.stage)
                                   + f"   swipe {min(self.stage + 1, self.total_stages)} of {self.total_stages}")
            else:
                self.dots.set_text("")

        def _set_busy(self, busy):
            self.busy = busy
            self.cancel_btn.set_visible(bool(busy))
            self._refresh_fingers()
            self._dots()

        # -- fprintd over D-Bus ----------------------------------------------
        def _connect_fprintd(self):
            try:
                manager = Gio.DBusProxy.new_for_bus_sync(
                    Gio.BusType.SYSTEM, Gio.DBusProxyFlags.NONE, None,
                    FPRINT, "/net/reactivated/Fprint/Manager", f"{FPRINT}.Manager", None)
                devices = manager.call_sync("GetDevices", None, Gio.DBusCallFlags.NONE, 5000, None)
                paths = devices.unpack()[0]
            except GLib.Error as exc:
                self._set_status(f"fprintd is not reachable: {exc.message}")
                self._guide("Start fprintd, then reopen this window.")
                return
            if not paths:
                self._set_status("No fingerprint reader found. Check the reader is present (lsusb: 138a:003f).")
                return
            # Prefer the VFS495 if several readers exist.
            chosen = paths[0]
            for path in paths:
                proxy = self._device_proxy(path)
                name = self._prop(proxy, "name") or ""
                if "vfs495" in name.lower() or "validity" in name.lower():
                    chosen = path
                    break
            self.device = self._device_proxy(chosen)
            self.device.connect("g-signal", self._on_signal)
            name = self._prop(self.device, "name") or "Fingerprint reader"
            stages = self._prop(self.device, "num-enroll-stages")
            if stages:
                self.total_stages = int(stages)
            self._set_status(f"{name} — {self.total_stages} swipes per finger "
                             f"(first swipe checks the finger is not already enrolled).")
            # Take the reader from fprintd now and hold it for the whole setup
            # session: login/lock-screen prompts cannot steal it between preview
            # and enrollment, and every operation below starts from a known state.
            # The claim does not open the USB device, so preview can still capture
            # directly while the claim is held. Released when the window closes.
            self._claim(lambda ok: self._reload_enrolled())

        def _device_proxy(self, path):
            return Gio.DBusProxy.new_for_bus_sync(
                Gio.BusType.SYSTEM, Gio.DBusProxyFlags.NONE, None,
                FPRINT, path, f"{FPRINT}.Device", None)

        @staticmethod
        def _prop(proxy, name):
            value = proxy.get_cached_property(name)
            return value.unpack() if value is not None else None

        def _call(self, method, params, callback):
            self.device.call(method, params, Gio.DBusCallFlags.NONE, 30000, None, callback)

        def _reload_enrolled(self, then=None):
            if self.demo:
                self._refresh_fingers()
                if then:
                    then()
                return

            def done(proxy, result):
                try:
                    self.enrolled = set(proxy.call_finish(result).unpack()[0])
                except GLib.Error:
                    self.enrolled = set()
                self._refresh_fingers()
                if then:
                    then()

            self._call("ListEnrolledFingers", GLib.Variant("(s)", (self.username,)), done)

        def _claim(self, then, attempt=0):
            if self.demo or self.claimed:
                then(True)
                return
            if getattr(self, "_preview_dev", None) is not None:
                # A preview still holds the reader directly; fprintd cannot open it
                # until that closes. Wait for the close instead of failing the claim.
                self._guide("Reader is finishing the preview…", "One moment.")
                if attempt < 20:
                    GLib.timeout_add(400, lambda: self._claim(then, attempt + 1) or False)
                else:
                    self._fail("The preview did not release the reader. Close and reopen setup.")
                    then(False)
                return

            def done(proxy, result):
                try:
                    proxy.call_finish(result)
                    self.claimed = True
                    then(True)
                except GLib.Error as exc:
                    if "already open" in exc.message.lower() and attempt < 8:
                        # fprintd/PAM may still be finishing another operation.
                        self._guide("Reader is busy…", "Waiting for it to free up.")
                        GLib.timeout_add(700, lambda: self._claim(then, attempt + 1) or False)
                        return
                    self._fail(f"Could not claim the reader: {exc.message}")
                    then(False)

            self._call("Claim", GLib.Variant("(s)", (self.username,)), done)

        def _release(self, then=None):
            if self.demo or not self.claimed:
                if then:
                    then()
                return
            self.claimed = False

            def done(proxy, result):
                self._swallow(proxy, result)
                if then:
                    then()

            self.device.call("Release", None, Gio.DBusCallFlags.NONE, 5000, None, done)

        @staticmethod
        def _swallow(proxy, result):
            try:
                proxy.call_finish(result)
            except GLib.Error:
                pass

        # -- enrollment --------------------------------------------------------
        def _enroll_all(self):
            remaining = [name for name, _ in FINGERS if name not in self.enrolled]
            if remaining:
                self._start_enroll(remaining)

        def _start_enroll(self, fingers):
            if self.busy or not fingers:
                return
            self.queue = list(fingers)
            self._next_in_queue()

        def _next_in_queue(self):
            if not self.queue:
                self._set_busy(None)
                self._reload_enrolled()   # claim held for the session
                return
            self.current_finger = self.queue.pop(0)
            self.stage = 0
            self._show_animation()
            self.view.reset()
            self.view.mode = "waiting"
            self._set_busy("enroll")
            label = FINGER_NAMES[self.current_finger]
            remaining = f" ({len(self.queue)} more after this)" if self.queue else ""
            self._guide(f"Enroll your {label.lower()}{remaining}",
                        stage_tip(0, self.total_stages))
            self._dots()
            if self.demo:
                GLib.timeout_add(1400, self._demo_stage)
                return
            def claimed(ok):
                if not ok:
                    self.queue = []
                    self._set_busy(None)
                    self.view.reset()
                    return
                self._call("EnrollStart", GLib.Variant("(s)", (self.current_finger,)),
                           lambda proxy, result: self._started(proxy, result, "Enroll"))

            self._claim(claimed)

        def _started(self, proxy, result, what):
            try:
                proxy.call_finish(result)
            except GLib.Error as exc:
                hint = (" Delete the finger first, then enroll it again."
                        if "already" in exc.message.lower() else "")
                self._fail(f"{what} could not start: {exc.message}.{hint}")
                self.queue = []
                self._set_busy(None)

        def _demo_stage(self):
            if self.busy != "enroll":
                return False
            self._enroll_status("enroll-stage-passed", False)
            if self.busy == "enroll" and self.stage < self.total_stages:
                GLib.timeout_add(1400, self._demo_stage)
            return False

        def _enroll_status(self, status, done):
            label = FINGER_NAMES.get(self.current_finger, "finger")
            if status == "enroll-stage-passed" and not done:
                self.stage = min(self.stage + 1, self.total_stages)
                self.view.set_progress(self.stage, self.total_stages)
                self.view.mode = "waiting"
                self._guide(f"{label}: good swipe ({self.stage}/{self.total_stages})",
                            stage_tip(self.stage, self.total_stages))
                self._dots()
                if self.stage >= self.total_stages:
                    self._enroll_status("enroll-completed", True)
            elif status == "enroll-completed" or done and status == "enroll-stage-passed":
                self.enrolled.add(self.current_finger)
                self.view.fill_target = 1.0
                self.view.mode = "success"
                self._guide(f"{label} enrolled ✓",
                            "This finger can now unlock. " +
                            (f"Next: {FINGER_NAMES[self.queue[0]].lower()}." if self.queue else ""))
                self._finish_operation()
                GLib.timeout_add(1600, self._after_success)
            elif is_retry(status) and not done:
                self.view.mode = "retry"
                self.view.shake = 1.0
                self._guide(enroll_message(status), stage_tip(self.stage, self.total_stages))
                GLib.timeout_add(900, self._back_to_waiting)
            else:
                self._guide(enroll_message(status),
                            "Skipping this finger." if self.queue else "")
                self.view.mode = "retry"
                self.view.shake = 1.0
                self._finish_operation()
                GLib.timeout_add(1600, self._after_success)

        def _back_to_waiting(self):
            if self.busy == "enroll":
                self.view.mode = "waiting"
            return False

        def _after_success(self):
            self.view.reset()
            self._next_in_queue()
            return False

        def _finish_operation(self):
            if not self.demo and self.busy == "enroll":
                self.device.call("EnrollStop", None, Gio.DBusCallFlags.NONE, 5000, None,
                                 lambda proxy, result: self._swallow(proxy, result))
            self.busy = None
            self.cancel_btn.set_visible(False)
            self._refresh_fingers()
            self._dots()

        # -- verify --------------------------------------------------------------
        def _verify(self):
            if self.busy:
                return
            self._show_animation()
            self.view.reset()
            self.view.mode = "waiting"
            self._set_busy("verify")
            self._guide("Test unlock", "Swipe any enrolled finger.")
            if self.demo:
                GLib.timeout_add(1600, lambda: self._verify_status("verify-match", True) or False)
                return
            def claimed(ok):
                if not ok:
                    self._set_busy(None)
                    self.view.reset()
                    return
                self._call("VerifyStart", GLib.Variant("(s)", ("any",)),
                           lambda proxy, result: self._started(proxy, result, "Verify"))

            self._claim(claimed)

        def _verify_status(self, status, done):
            if status == "verify-match":
                self.view.fill_target = 1.0
                self.view.mode = "success"
                self._guide(verify_message(status))
            elif done or status in ("verify-no-match", "verify-disconnected", "verify-unknown-error"):
                self.view.mode = "retry"
                self.view.shake = 1.0
                self._guide(verify_message(status))
            else:
                self.view.mode = "retry"
                self.view.shake = 1.0
                self._guide(verify_message(status), "Swipe again.")
                GLib.timeout_add(900, self._back_to_waiting)
                return
            if not self.demo:
                self.device.call("VerifyStop", None, Gio.DBusCallFlags.NONE, 5000, None,
                                 lambda proxy, result: self._swallow(proxy, result))
            self._set_busy(None)
            self._reload_enrolled()

        # -- delete ----------------------------------------------------------------
        def _delete(self, name, button):
            if self.busy:
                return
            if button.get_label() != "Confirm delete?":
                button.set_label("Confirm delete?")
                GLib.timeout_add(3000, lambda: button.set_label("Delete") or False)
                return
            button.set_label("Delete")
            self._set_busy("delete")
            self._guide(f"Deleting {FINGER_NAMES[name].lower()}…")

            def do_delete():
                self.enrolled.discard(name)
                self._set_busy(None)
                self._guide(f"{FINGER_NAMES[name]} deleted.",
                            "Enroll it again any time.")
                self._reload_enrolled()

            if self.demo:
                GLib.timeout_add(500, lambda: do_delete() or False)
                return

            def claimed(ok):
                if not ok:
                    self._set_busy(None)
                    return

                def done(proxy, result):
                    try:
                        proxy.call_finish(result)
                    except GLib.Error as exc:
                        self._fail(f"Delete failed: {exc.message}")
                    do_delete()

                self._call("DeleteEnrolledFinger", GLib.Variant("(s)", (name,)), done)

            self._claim(claimed)

        # -- preview: the real image, through libfprint directly -------------------
        def _show_animation(self):
            self.preview_picture.set_visible(False)
            self.preview_pixbuf = None
            self.view.set_visible(True)

        def _preview(self):
            if self.busy:
                return
            self._set_busy("preview")
            self._show_animation()
            self.view.reset()
            self.view.mode = "waiting"
            self._guide("Opening the reader…",
                        "Keep your finger off the sensor until it says Swipe now — "
                        "swiping during opening can stall the capture.")
            if self.demo:
                GLib.timeout_add(1600, self._demo_preview)
                return
            # fprintd's claim holds the USB device open, so preview cannot open it
            # directly while claimed. Release, capture, then re-claim in
            # _preview_closed -- the session claim resumes by itself.
            self._release(lambda: GLib.timeout_add(250, lambda: self._preview_start() or False))

        def _preview_start(self):
            # Capture in a subprocess: libfprint allows one Context per process and
            # re-opening its device hangs, and a stalled/crashed capture must never
            # take the setup window down. The helper prints READY, then a header
            # line "width height minutiae", then the raw greyscale bytes.
            try:
                proc = Gio.Subprocess.new(
                    [sys.executable, os.path.abspath(__file__), "--preview-capture"],
                    Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE)
            except GLib.Error as exc:
                self._fail(f"Could not start preview capture: {exc.message}")
                self._set_busy(None)
                self._claim(lambda ok: None)
                return
            self._preview_proc = proc
            self._preview_dev = proc   # claim waits while this is set
            stream = Gio.DataInputStream.new(proc.get_stdout_pipe())
            stream.read_line_async(GLib.PRIORITY_DEFAULT, None, self._preview_ready, (proc, stream))
            GLib.timeout_add_seconds(60, self._preview_watchdog, proc)

        def _preview_ready(self, stream, result, data):
            proc, stream = data
            try:
                line, _ = stream.read_line_finish(result)
            except GLib.Error:
                line = None
            if line is None or line.decode(errors="replace").strip() != "READY":
                self._preview_failed(proc, "the reader did not open")
                return
            self._guide("Preview a swipe", "Swipe now, slowly and flat.")
            stream.read_line_async(GLib.PRIORITY_DEFAULT, None, self._preview_header, data)

        def _preview_header(self, stream, result, data):
            proc, stream = data
            try:
                line, _ = stream.read_line_finish(result)
                width, height, minutiae = (int(x) for x in line.decode().split())
            except Exception:
                self._preview_failed(proc, "that swipe was not clear")
                return
            stream.read_bytes_async(width * height, GLib.PRIORITY_DEFAULT, None,
                                    self._preview_bytes, (proc, width, height, minutiae))

        def _preview_bytes(self, stream, result, data):
            proc, width, height, minutiae = data
            try:
                gray = stream.read_bytes_finish(result).get_data()
            except GLib.Error:
                gray = b""
            if len(gray) != width * height:
                self._preview_failed(proc, "that swipe was not clear")
                return
            self._show_preview_image(
                gray, width, height,
                f"Your swipe as the sensor saw it ({width}×{height}"
                + (f", {minutiae} ridge points found" if minutiae else "") +
                "). Clear, centred ridges enroll and unlock best.")
            self._preview_done(proc)

        def _preview_failed(self, proc, what):
            if self.busy == "preview":
                self._guide("Preview did not finish.", f"{what.capitalize()} — preview again, "
                            "keeping your finger off until Swipe now.")
                self.view.mode = "retry"
                self.view.shake = 1.0
            self._preview_done(proc)

        def _preview_done(self, proc):
            if getattr(self, "_preview_proc", None) is proc:
                self._preview_proc = None
                self._preview_dev = None
            if self.busy == "preview":
                self._set_busy(None)
            proc.wait_async(None, lambda p, r: p.wait_finish(r))
            GLib.timeout_add(400, lambda: self._claim(lambda ok: None) or False)

        def _preview_watchdog(self, proc):
            if self.busy == "preview" and getattr(self, "_preview_proc", None) is proc:
                self._guide("Preview timed out.", "The capture stalled; preview again and "
                            "keep your finger off until Swipe now.")
                proc.force_exit()
            return False

        def _show_preview_image(self, gray, width, height, caption):
            rgb = bytearray(width * height * 3)
            rgb[0::3] = gray
            rgb[1::3] = gray
            rgb[2::3] = gray
            pixbuf = GdkPixbuf.Pixbuf.new_from_bytes(
                GLib.Bytes(bytes(rgb)), GdkPixbuf.Colorspace.RGB, False, 8,
                width, height, width * 3)
            self.preview_pixbuf = pixbuf
            self.view.set_visible(False)
            self.preview_picture.set_visible(True)
            self._guide("Your fingerprint", caption)
            # Reveal top to bottom, like a phone showing the captured print.
            steps = 24

            def reveal(step=0):
                shown = max(1, int(height * (step + 1) / steps))
                self.preview_picture.set_paintable(Gdk.Texture.new_for_pixbuf(pixbuf.new_subpixbuf(0, 0, width, shown)))
                if step + 1 < steps:
                    GLib.timeout_add(28, reveal, step + 1)
                return False   # never repeat this source; the next step is scheduled above

            reveal()
            self._set_busy(None)

        # -- signals / cancel / misc -------------------------------------------------
        def _on_signal(self, _proxy, _sender, signal, params):
            values = params.unpack()
            if signal == "EnrollStatus" and self.busy == "enroll":
                self._enroll_status(values[0], values[1])
            elif signal == "VerifyStatus" and self.busy == "verify":
                self._verify_status(values[0], values[1])
            elif signal == "VerifyFingerSelected":
                finger = FINGER_NAMES.get(values[0], values[0])
                self.detail.set_text(f"Reader is checking your {finger.lower()}.")

        def _cancel(self):
            self.queue = []
            if self.busy == "preview" and getattr(self, "_preview_proc", None) is not None:
                self._preview_proc.force_exit()   # helper dies, claim resumes in its callback
            if self.demo:
                self._set_busy(None)
                self.view.reset()
                self._guide("Cancelled.", "Choose a finger to enroll.")
                return
            if self.busy == "enroll":
                self.device.call("EnrollStop", None, Gio.DBusCallFlags.NONE, 5000, None,
                                 lambda proxy, result: self._swallow(proxy, result))
            elif self.busy == "verify":
                self.device.call("VerifyStop", None, Gio.DBusCallFlags.NONE, 5000, None,
                                 lambda proxy, result: self._swallow(proxy, result))
            self._set_busy(None)
            self.view.reset()
            self._guide("Cancelled.", "Choose a finger to enroll.")
            self._reload_enrolled()

        def _fail(self, message):
            self._guide("Something went wrong", message)
            self.view.mode = "retry"
            self.view.shake = 1.0

        def _on_close(self, *_args):
            self.preview_pixbuf = None      # the preview image is never kept
            if self.busy and not self.demo:
                self._cancel()
            self._release()                 # give the reader back to fprintd
            return False

    app = Gtk.Application(application_id="com.loopguy.vfs495.setup")
    app.connect("activate", lambda a: SetupWindow(a).present())
    return app.run([sys.argv[0]])


def preview_capture():
    """One swipe via libfprint, for the GUI's preview subprocess. Stdout protocol:
    READY line, "width height minutiae" line, then raw greyscale bytes."""
    import gi
    gi.require_version("FPrint", "2.0")
    from gi.repository import FPrint
    ctx = FPrint.Context()
    ctx.enumerate()
    devices = [d for d in ctx.get_devices() if d.get_driver() == "vfs495"] or ctx.get_devices()
    if not devices:
        print("no reader", file=sys.stderr)
        return 1
    dev = devices[0]
    dev.open_sync(None)
    try:
        print("READY", flush=True)
        img = dev.capture_sync(True, None)
        try:
            minutiae = len(img.get_minutiae())
        except Exception:
            minutiae = 0
        sys.stdout.write(f"{img.get_width()} {img.get_height()} {minutiae}\n")
        sys.stdout.flush()
        sys.stdout.buffer.write(bytes(img.get_data()))
        sys.stdout.buffer.flush()
    finally:
        dev.close_sync(None)
    # Exit without interpreter teardown: disposing the libfprint context/device in
    # GC order segfaults in libusb_unref_device after a successful capture.
    sys.stdout.flush()
    os._exit(0)


def main(argv):
    if "--preview-capture" in argv:
        try:
            return preview_capture()
        except Exception as exc:   # reported to the GUI as a failed preview
            print(exc, file=sys.stderr)
            return 1
    if "--self-test" in argv:
        return self_test()
    return run_gui(demo="--demo" in argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
