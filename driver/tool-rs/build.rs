fn main() {
    for lib in ["glib-2.0", "gio-2.0", "gobject-2.0", "gusb", "crypto"] {
        println!("cargo:rustc-link-lib={lib}");
    }
}
