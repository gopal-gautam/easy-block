fn main() {
    // The dev-only `unelevated` feature embeds an asInvoker manifest instead.
    let macros: &[&str] = if std::env::var_os("CARGO_FEATURE_UNELEVATED").is_some() {
        &["UNELEVATED"]
    } else {
        &[]
    };
    embed_resource::compile("assets/easy-block.rc", macros)
        .manifest_required()
        .unwrap();
    println!("cargo:rerun-if-changed=assets/easy-block.rc");
    println!("cargo:rerun-if-changed=assets/easy-block.manifest");
    println!("cargo:rerun-if-changed=assets/easy-block-unelevated.manifest");
    println!("cargo:rerun-if-changed=assets/icon/easy-block.ico");
    println!("cargo:rerun-if-changed=assets/icon/easy-block-256.png");
}
