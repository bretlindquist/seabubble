use anyhow::Result;
use security_islandd::{config::Config, run, scanners::Pipeline};

#[tokio::main]
async fn main() -> Result<()> {
    let config = Config::from_env();
    println!(
        "Security Island is listening in {}",
        config.runtime_dir.display()
    );
    println!("Forwarding to cmux at {}", config.upstream.display());
    let pipeline = Pipeline::load(&config.plugins)?;
    run(config, pipeline).await
}
