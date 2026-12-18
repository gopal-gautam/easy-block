fn main() {
    embed_resource::compile("assets/easy-block.rc", embed_resource::NONE)
        .manifest_required()
        .unwrap();
    println!("cargo:rerun-if-changed=assets/easy-block.rc");
    println!("cargo:rerun-if-changed=assets/easy-block.manifest");
}
