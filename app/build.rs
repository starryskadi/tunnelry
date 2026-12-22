fn main() {
    println!("cargo:rerun-if-changed=../assets/tunnelry.rc");
    #[cfg(windows)]
    embed_resource::compile("../assets/tunnelry.rc", embed_resource::NONE).manifest_optional().unwrap();
}
