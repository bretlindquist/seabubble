//! Stands in for cmux, or for an agent, so the firewall can be tried without
//! either. `scripts/demo.sh` runs both.
//!
//!     demo cmux <socket>   print every request that arrives
//!     demo send <text>     type text through CMUX_SOCKET_PATH, as an agent

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["cmux", socket] => cmux(socket),
        ["send", text] => send(text),
        _ => bail!("usage: demo cmux <socket> | demo send <text>"),
    }
}

fn cmux(socket: &str) -> Result<()> {
    let _ = std::fs::remove_file(socket);
    for stream in UnixListener::bind(socket)?.incoming() {
        let mut stream = stream?;
        std::thread::spawn(move || -> Result<()> {
            for line in BufReader::new(stream.try_clone()?).lines() {
                let request: Value = serde_json::from_str(&line?)?;
                println!("  cmux received: {}", request["params"]["text"]);
                let reply = json!({"id": request["id"], "ok": true, "result": {}});
                writeln!(stream, "{reply}")?;
            }
            Ok(())
        });
    }
    Ok(())
}

fn send(text: &str) -> Result<()> {
    let socket = std::env::var_os("CMUX_SOCKET_PATH").context("CMUX_SOCKET_PATH isn't set")?;
    let mut stream = UnixStream::connect(socket)?;
    println!("agent sends:     {text:?}");
    let params = json!({"text": format!("{text}\n")});
    let request = json!({"id": 1, "method": "surface.send_text", "params": params});
    writeln!(stream, "{request}")?;

    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply)?;
    let reply: Value = serde_json::from_str(&reply).context("the connection was closed")?;
    match reply["error"]["message"].as_str() {
        Some(message) => println!("  agent is told: {message}"),
        None => println!("  agent is told: ok"),
    }
    Ok(())
}
