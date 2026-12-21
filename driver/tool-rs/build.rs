fn main() {
    for lib in ["glib-2.0", "gio-2.0", "gobject-2.0", "gusb", "crypto", "fprint-2", "z", "lzma"] {
        println!("cargo:rustc-link-lib={lib}");
    }
}
