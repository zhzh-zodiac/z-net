fn main() {
    println!("cargo:rerun-if-changed=src/process/macos_socket.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/process/macos_socket.c")
            .compile("znet_proc_socket");
    }
}
