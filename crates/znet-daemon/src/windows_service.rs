//! Safe Windows SCM bridge delegating Win32 FFI to `znet-platform`.

use std::sync::OnceLock;

use tokio::sync::watch;

use crate::{run_with_runtime, Args};

static STOP: OnceLock<watch::Sender<bool>> = OnceLock::new();

pub(super) fn subscribe() -> Option<watch::Receiver<bool>> {
    STOP.get().map(watch::Sender::subscribe)
}

pub(super) fn run(args: Args) -> Result<(), String> {
    let (stop, _) = watch::channel(false);
    STOP.set(stop)
        .map_err(|_| "stop channel already set".to_owned())?;
    znet_platform::windows::run_windows_service(
        Box::new(|| {
            if let Some(tx) = STOP.get() {
                tx.send_replace(true);
            }
        }),
        Box::new(move || run_with_runtime(args)),
    )
}
