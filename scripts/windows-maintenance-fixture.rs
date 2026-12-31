//! CI-only stopped service stand-in. It has no SCM entry point or network code.
//! The maintenance worker may only inspect the sentinel profile in this fixture.
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2
        || args[0] != "--check-config"
        || std::fs::read(&args[1]).as_deref().ok() != Some(&b"windows-maintenance-fixture"[..])
    {
        std::process::exit(1);
    }
    println!(
        "{}",
        r#"{"version":"0.0.47","service_protocol":2,"config":"fixture","handoff_present":false,"rollback_id":""}"#
    );
}
