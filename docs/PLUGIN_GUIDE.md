# Plugin Guide

A plugin is a program plus a manifest. BugRaiser starts it with
`bugraiser scan plugin <manifest> <path>`, writes one JSON request to its standard input, and
reads findings from its standard output, one JSON object per line. Write it in any language; in
Rust, the [`bugraiser-plugin`](https://github.com/mohi2006august/Vulnerabilities-issuer/tree/main/crates/bugraiser-plugin) crate handles the protocol for you.

## Rules every plugin must follow

1. **Never make network requests directly.** Plugins that declare `network = true` are refused until BugRaiser provides a scoped proxy that enforces the authorization scope, rate limits, and audit logging.
2. **Detect, do not exploit.** No payloads that gain access, change data, or cause outages.
3. **Declare** whether you need network access and authorization.
4. **Report a confidence** between 0.0 and 1.0 and a deterministic reproduction where possible.
5. **Never write secrets** into findings. Report location and type, not the value.

## Rust plugins

The `bugraiser-plugin` crate reads the request, writes each finding in the line format below as
soon as you emit it (so findings already written are kept if the scan later fails), drops
findings past the request's limit, and exits with the codes in the table below. It is not on
crates.io yet; depend on it from the repository:

```toml
[dependencies]
bugraiser-plugin = { git = "https://github.com/mohi2006august/Vulnerabilities-issuer" }
```

A complete plugin that flags `DEBUG = True` in a Django settings file:

```rust
use bugraiser_plugin::{Finding, Kind, Location, run};

fn main() {
    run(|request, output| {
        let settings = request.target.path.join("settings.py");
        for (number, line) in std::fs::read_to_string(&settings)?.lines().enumerate() {
            if line.trim() == "DEBUG = True" {
                output.emit(&Finding {
                    title: "Debug mode enabled in production settings".to_owned(),
                    kind: Some(Kind::Hardening),
                    location: Some(Location {
                        file: "settings.py".to_owned(),
                        line: Some(number as u64 + 1),
                    }),
                    severity: Some("low".to_owned()),
                    confidence: Some(0.9),
                    ..Finding::default()
                })?;
            }
        }
        Ok(())
    })
}
```

Build it, put the program next to a manifest with `command = ["./debug-check"]` (see below), and
run `bugraiser scan plugin ./bugraiser-plugin.toml ./project`. Any error from the closure exits
with code 1, and findings already emitted are kept. Return `bugraiser_plugin::MissingDependency`
when a tool or file the plugin needs is missing, to exit with code 3: BugRaiser treats that as a
setup error and keeps no findings, so check dependencies before emitting any.

Test a plugin without BugRaiser through `run_with`, which takes the request as any reader and
returns the exit code:

```rust
let request = r#"{"protocol":1,"target":{"kind":"repo","path":"tests/fixtures/app"},"limits":{"timeout_seconds":300,"max_findings":500}}"#;
let (mut output, mut errors) = (Vec::new(), Vec::new());
assert_eq!(bugraiser_plugin::run_with(request.as_bytes(), &mut output, &mut errors, scan), 0);
```

Test against local fixtures only, never real third-party sites or repositories.

## External plugin (any language)

An external plugin is an executable plus a manifest. BugRaiser starts it as a subprocess, writes one JSON request to its stdin, and reads findings as newline-delimited JSON from stdout. Logs go to stderr.

```sh
bugraiser scan plugin ./my-scanner/bugraiser-plugin.toml ./project
```

Command parts that start with `./` are files in the manifest's directory (the program, or a script it runs, as in `command = ["python", "./scan.py"]`); bare names such as `python` are found on `PATH`. Plugins that set `network = true` or `requires_authorization = true` are refused until the scoped proxy described below exists.

### Manifest

```toml
# bugraiser-plugin.toml
name = "my-scanner"
version = "0.1.0"
category = "sast"
requires_authorization = false
network = false                 # true => you receive a proxy URL; direct access is blocked
command = ["./my-scanner"]
```

### Request (stdin)

```json
{
  "protocol": 1,
  "target": { "kind": "repo", "path": "/tmp/bugraiser/work/abc123" },
  "limits": { "timeout_seconds": 300, "max_findings": 500 },
  "proxy": null
}
```

### Findings (stdout, one JSON object per line)

```json
{"title":"Hardcoded password","kind":"vulnerability","component":"app/config.py","location":{"file":"app/config.py","line":14},"severity":{"label":"high"},"confidence":0.8,"description":"...","recommendation":"..."}
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed (with or without findings) |
| 2 | Invalid request |
| 3 | Missing dependency (message on stderr) |
| other | Failed; findings already emitted are kept |

### Sandboxing

External plugins run with a minimal environment (`PATH`, home, temporary-directory, locale, and proxy variables only, so tokens are not inherited), in a private temporary working directory (not the scan target, so files in the target cannot change how the plugin runs), with a 300-second timeout after which the plugin's whole process tree is stopped, and `bugraiser stop` support. Output is limited to 32 MiB and 500 findings; text fields are truncated, severities may be a string or `{"label": ...}`, unknown `kind` values become `vulnerability`, `references` keep only advisory IDs, and lines that are not valid findings are skipped and reported. Operating-system filesystem and network restrictions (Landlock/seccomp on Linux, sandbox profiles on macOS) are not implemented yet, so only install plugins you trust.

## Publishing

1. Choose a clear name: `bugraiser-scanner-<name>`.
2. Document what it detects, what it does not, its requests per target, and its false-positive rate.
3. License it (MIT OR Apache-2.0 is recommended for compatibility).
4. Publish to crates.io, or list your external plugin in `docs/plugins.md` via PR. Listing does not mean endorsement, and maintainers may remove plugins that violate the Responsible Use Policy.
