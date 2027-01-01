# Writing a plugin

A plugin is a WebAssembly file that adds rules. It runs in a sandbox with no network and no files, 16 MB of memory and one second per request.

The daemon loads every `.wasm` file in `~/.seabubble/plugins` when it starts. If one doesn't load, the daemon doesn't start.

## Input

Plugins use [Extism](https://extism.org). Export a function named `scan`. It gets each request as JSON:

```json
{ "capability": "terminal.send_text", "payload": "nmap 10.0.0.0/24\n", "cwd": "/" }
```

- `capability`: what the agent wants to do, such as `terminal.send_text` or `browser.eval`.
- `payload`: all text in the request. For typing, this is the whole command line, followed by the newly typed part on a line of its own.
- `cwd`: the folder, if the request gave one, otherwise `/`.

## Output

Return a JSON list with a finding for each thing worth raising, or an empty list:

```json
[{
  "effect": "hold",
  "rule_id": "DEMO-01",
  "risk": 75,
  "reason": "scans the network",
  "evidence": ["uses nmap"]
}]
```

- `effect`: `hold` stops the request until someone decides. `watch` forwards it and shows it.
- `rule_id`: your own name for the rule.
- `risk`: 0 to 100. It decides which finding is shown first and in which color, never what happens.
- `reason`: shown as the title. Say what the request does, starting with a verb.
- `evidence`: optional details.

A plugin can add findings but not remove those of other rules. If it crashes, runs out of time or returns anything else, the request is held.

## Example

[`plugins/demo-scanner`](../plugins/demo-scanner/src/lib.rs) asks before an agent scans a network. To build and install it:

```sh
rustup target add wasm32-unknown-unknown
plugins/demo-scanner/build.sh
```
