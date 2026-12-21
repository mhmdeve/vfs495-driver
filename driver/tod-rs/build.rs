use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=VFS495_VERSION");
    println!("cargo:rerun-if-env-changed=VFS495_HAVE_RETRY_TOO_FAST");
    if std::env::var("VFS495_HAVE_RETRY_TOO_FAST").as_deref() == Ok("1") {
        println!("cargo:rustc-cfg=have_retry_too_fast");
    }
    println!("cargo:rustc-check-cfg=cfg(have_retry_too_fast)");

    // The libraries the C module linked: libfprint TOD + public libfprint
    // (fp_image_new, the image device type), GUsb, GLib/GIO/GObject/GModule
    // and OpenSSL libcrypto (through the core).
    for lib in [
        "fprint-2-tod",
        "fprint-2",
        "gusb",
        "gio-2.0",
        "gobject-2.0",
        "gmodule-2.0",
        "glib-2.0",
        "crypto",
    ] {
        println!("cargo:rustc-link-lib={lib}");
    }

    // Exactly the two TOD entry points are exported, as with the C
    // module's hidden visibility + --exclude-libs: the version script
    // keeps every Rust/core symbol local. -z defs turns a symbol the
    // libraries do not export into a build error (meson sets
    // VFS495_NO_Z_DEFS for sanitizer builds, whose runtime symbols are
    // resolved at load time).
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let script = manifest.join("exports.map");
    println!("cargo:rerun-if-changed={}", script.display());
    println!(
        "cargo:rustc-cdylib-link-arg=-Wl,--version-script={}",
        script.display()
    );
    println!("cargo:rerun-if-env-changed=VFS495_NO_Z_DEFS");
    if std::env::var_os("VFS495_NO_Z_DEFS").is_none() {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,defs");
    }
}
