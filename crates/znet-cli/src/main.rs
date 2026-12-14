//! `znet-cli` 入口。
//!
//! 退出码约定：
//!
//! - `0`：daemon 接受并成功执行；
//! - `1`：连接 / 协议失败，或 daemon 明确拒绝（`ok=false`）；
//! - `2`：命令行用法错误。
//!
//! 把「用法错误」与「运行失败」分开，脚本里才能区分「我写错了」和「服务没起来」。

fn main() {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!(
            "{} {} ({}, {})",
            env!("CARGO_PKG_NAME"),
            znet_updater::VERSION,
            znet_updater::GIT_SHA,
            znet_updater::BUILD_TARGET
        );
        return;
    }
    let parsed = match znet_cli::parse_env() {
        Ok(parsed) => parsed,
        Err(err) => {
            // 帮助请求不是错误：打 usage 到 stdout 并正常退出。
            if err.wants_help {
                println!("{err}");
                return;
            }
            eprintln!("{err}");
            std::process::exit(2);
        }
    };

    match znet_cli::run(&parsed) {
        Ok(outcome) => {
            print!("{}", outcome.text);
            if !outcome.text.ends_with('\n') {
                println!();
            }
            if !outcome.success {
                std::process::exit(1);
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}
