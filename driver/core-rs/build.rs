// Link the system libraries the FFI calls need, for the crate's own
// binaries and tests. The staticlib carries no link directives; meson
// links the module/tool against the same libraries.
fn main() {
    println!("cargo:rerun-if-env-changed=VFS495_VERSION");
    for lib in ["glib-2.0", "gio-2.0", "gobject-2.0", "gusb", "crypto"] {
        println!("cargo:rustc-link-lib={lib}");
    }
}
