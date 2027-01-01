use anyhow::Result;
use security_islandd::{config::Config, run, scanners::Pipeline, setup};

#[tokio::main]
async fn main() -> Result<()> {
    // SAFETY: getuid has no preconditions and can't fail.
    let uid = unsafe { libc::getuid() };
    let config = Config::from_env(uid);

    if let Err(error) = setup::ensure_cmux_config(uid) {
        eprintln!("cannot update the cmux config: {error}");
    }
    if let Err(error) = setup::ensure_shims(uid) {
        eprintln!("cannot install the agent shims: {error}");
    }

    println!(
        "Security Island is listening in {}",
        config.runtime_dir.display()
    );
    println!("Forwarding to cmux at {}", config.upstream.display());
    run(config, Pipeline::new()).await
}
