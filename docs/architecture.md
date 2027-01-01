# How it works

```text
agent ── cmux request ──▶ security-islandd ── if allowed ──▶ cmux
                               │     ▲
                      incident │     │ decision
                               ▼     │
                          Security Island app
```

The daemon alone decides what is forwarded. The app shows what the daemon reports and sends back what you pressed. If the app is closed, held requests wait and are then denied.

## One request, step by step

1. **Identify.** The kernel says which process is connecting. What the client says about itself is never used.
2. **Parse.** One JSON object per line, up to 1 MB. A request with parts the daemon doesn't know is rejected.
3. **Scan.** Every rule sees the request. All text in it is checked, also for methods the daemon doesn't know, because cmux keeps adding new ones.
4. **Decide.** With no finding, it is forwarded. A *watch* finding forwards it and shows it. A *hold* finding stops it there.
5. **Forward.** The daemon sends cmux what it parsed, written out again.

## Decisions that matter

**Scan before forwarding.** The first version copied a request to cmux and then checked it, so the warning came after the command had run. Now a held request hasn't reached cmux, and a denied one never will.

**Never forward the client's own bytes.** JSON allows the same key twice, and parsers disagree on which one counts. With `{"text": "ls", "text": "rm -rf ~"}` the scanner could read one command and cmux run the other. Writing the request out again leaves only what was scanned.

**Check the line, not the request.** An agent can send `rm -rf` and ` ~` separately, or fix up a harmless word with backspaces. The daemon keeps each agent's unfinished line and checks it as the shell would see it.

**Parse the shell.** Searching for `curl` misses `c"ur"l`, and finds it in `echo "use curl"`. A small parser resolves quotes, pipes, substitutions and wrappers such as `sudo` and `env`, so that rules can ask which program runs with which arguments. It isn't a full grammar. Where it is unsure it says so, and the request is shown.

**When in doubt, don't forward.** A timeout, a closed connection or a rule that crashes ends with the request not being forwarded. A plugin that fails gets the request held. A plugin that doesn't load stops the daemon from starting, because running without it would give you less than you set up.

## Who is asking

The launcher registers the agent and keeps its connection open. The daemon creates a socket for that agent and removes it when the connection ends. Only the agent, and programs it started, may use it.

On macOS the daemon reads the client's audit token. The token names one run of a process, while a process ID can be reused by another program a moment later. On Linux, which is only for development, it uses `SO_PEERCRED`.

An agent may not connect to the socket the app uses, so it can't approve its own requests. That check follows parent processes, so a program that detaches from the agent can escape it. Stopping that takes a separate user or a sandbox, which this project doesn't have.

Programs that the launcher didn't start can use a shared socket. Their requests are checked the same way, but they are never paused or killed, because their process group could include your own shell.

## Pausing and killing

While a request is held, the agent's whole process group is paused, so it can't try another route in the meantime. To kill it, the daemon sends `SIGTERM`, resumes it, and sends `SIGKILL` a second later. Without the resume, a paused process never receives the `SIGTERM`.

## Rules

| Rule | Looks for |
| --- | --- |
| `SI-TERM-01` | Code run straight from the internet |
| `SI-TERM-02` | Code that was encoded, or is only known when it runs |
| `SI-TERM-03` | Running a file that was just downloaded |
| `SI-TERM-04` | Deleting folders, overwriting disks |
| `SI-TERM-05` | Running as an administrator or another user |
| `SI-TERM-06` | Background jobs, controlling other apps, making files executable |
| `SI-TERM-07` | Connecting to another machine |
| `SI-TERM-08`, `SI-TERM-09` | Commands the parser can't read, or that are nested too deeply |
| `SI-TERM-10` | Edits that hide what a line does |
| `SI-DATA-01` to `SI-DATA-04` | Reading or sending files with secrets, the keychain, keys in plain text |
| `SI-BROWSER-00` to `SI-BROWSER-02` | Browser scripts, and what websites store |
| `SI-MAGIKA-01` | Files that are really programs or scripts, if [Magika](https://github.com/google/magika) is installed |
| `SI-PLUGIN-01` | A plugin that couldn't answer |

## Keeping the two halves in step

The daemon is in Rust and the app in Swift, and each has its own definition of every message. The files in `fixtures/` hold examples of each. Both test suites read them, so a change that only one side knows about fails a test.
