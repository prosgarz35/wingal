// Icon extracted from C:\Gal9_234\exe\galnet.exe; rebuild via: rc.exe /nologo /fo wingal.res wingal.rc
fn main() {
    println!("cargo:rerun-if-changed=wingal.res");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-arg-bins={}/wingal.res", env!("CARGO_MANIFEST_DIR"));
    }
}
