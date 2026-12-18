//! Write [BugRaiser](https://github.com/mohi2006august/Vulnerabilities-issuer)
//! scanner plugins in Rust.
//!
//! BugRaiser runs a plugin with `bugraiser scan plugin MANIFEST PATH`: it writes
//! one [`Request`] to the plugin's standard input and reads findings from its
//! standard output, one JSON object per line. [`run`] handles both ends and the
//! exit codes, so a plugin only scans:
//!
//! ```no_run
//! // src/main.rs of a plugin
//! use bugraiser_plugin::{Finding, Kind, Location, run};
//!
//! run(|request, output| {
//!     let settings = request.target.path.join("settings.py");
//!     if std::fs::read_to_string(&settings)?.contains("DEBUG = True") {
//!         output.emit(&Finding {
//!             title: "Debug mode enabled in production settings".to_owned(),
//!             kind: Some(Kind::Hardening),
//!             location: Some(Location { file: "settings.py".to_owned(), line: None }),
//!             severity: Some("low".to_owned()),
//!             confidence: Some(0.9),
//!             ..Finding::default()
//!         })?;
//!     }
//!     Ok(())
//! })
//! ```
//!
//! Every finding BugRaiser reads still goes through redaction, limits, and human
//! review. See `docs/PLUGIN_GUIDE.md` in the BugRaiser repository for the
//! manifest and the rules plugins must follow.

use std::{
    error::Error,
    fmt,
    io::{self, Read, Write},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};

/// The protocol version this crate speaks.
pub const PROTOCOL: u32 = 1;

/// What BugRaiser asks a plugin to scan.
#[derive(Debug, Deserialize)]
pub struct Request {
    /// The protocol version; [`run`] refuses any other than [`PROTOCOL`].
    pub protocol: u32,
    /// What to scan.
    pub target: Target,
    /// Limits BugRaiser enforces on the plugin.
    pub limits: Limits,
}

/// The scan target.
#[derive(Debug, Deserialize)]
pub struct Target {
    /// `repo` for a local directory, the only kind today.
    pub kind: String,
    /// The absolute path to scan. The plugin runs in a separate working directory.
    pub path: PathBuf,
}

/// Limits BugRaiser enforces: past them the plugin is stopped or its output ignored.
#[derive(Debug, Deserialize)]
pub struct Limits {
    /// The plugin's process tree is stopped after this many seconds.
    pub timeout_seconds: u64,
    /// Findings past this many are ignored; [`Output::emit`] drops them.
    pub max_findings: usize,
}

/// One finding, written as one JSON line. Only `title` is required.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Finding {
    /// A short, specific title.
    pub title: String,
    /// What kind of issue it is; BugRaiser assumes a vulnerability when unset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    /// The affected component, such as a package or module; defaults to the location.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    /// Where the issue is, relative to the target path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
    /// A label such as `critical`, `high`, `medium`, or `low`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// How sure the plugin is, from 0.0 to 1.0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    /// What was found. Report a secret's location and type, never its value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// How to fix it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
    /// Advisory IDs such as CVE, GHSA, or OSV IDs; BugRaiser drops anything else.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

/// The kinds of finding BugRaiser stores.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A security vulnerability, reported privately.
    Vulnerability,
    /// A missing defence that is not exploitable on its own.
    Hardening,
    /// A non-security bug, which may go to a public issue tracker.
    Bug,
}

/// A file, and optionally a line, relative to the target path.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Location {
    /// The file, relative to the target path.
    pub file: String,
    /// The 1-based line, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
}

/// Where findings go: standard output, one JSON object per line, written as they
/// are found so the ones already written are kept if the scan later fails with an
/// ordinary error (exit code 1). BugRaiser treats [`MissingDependency`] (exit code
/// 3) as a setup error and keeps no findings, so check dependencies before emitting.
pub struct Output<'a> {
    writer: &'a mut dyn Write,
    remaining: usize,
}

impl Output<'_> {
    /// Writes one finding. Findings past the request's `max_findings` are dropped,
    /// as BugRaiser would ignore them.
    pub fn emit(&mut self, finding: &Finding) -> io::Result<()> {
        let Some(remaining) = self.remaining.checked_sub(1) else {
            return Ok(());
        };
        self.remaining = remaining;
        serde_json::to_writer(&mut *self.writer, finding)?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()
    }
}

/// Return this from the scan when a tool or file the plugin needs is missing;
/// [`run`] then exits with code 3, which BugRaiser reports as a missing dependency.
#[derive(Debug)]
pub struct MissingDependency(pub String);

impl fmt::Display for MissingDependency {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "missing dependency: {}", self.0)
    }
}

impl Error for MissingDependency {}

/// The result a scan returns; any error fails the scan.
pub type ScanResult = Result<(), Box<dyn Error>>;

/// Reads the request from standard input, runs `scan`, and exits with the
/// protocol's code: 0 when the scan succeeds, 2 for an unreadable or unsupported
/// request, 3 for [`MissingDependency`], and 1 for any other error. Errors are
/// written to standard error.
pub fn run(scan: impl FnOnce(&Request, &mut Output<'_>) -> ScanResult) -> ! {
    let code = run_with(
        io::stdin().lock(),
        &mut io::stdout().lock(),
        &mut io::stderr(),
        scan,
    );
    std::process::exit(code)
}

/// [`run`] over any input and outputs, returning the exit code instead of exiting;
/// use it to test a plugin.
pub fn run_with(
    input: impl Read,
    output: &mut dyn Write,
    errors: &mut dyn Write,
    scan: impl FnOnce(&Request, &mut Output<'_>) -> ScanResult,
) -> i32 {
    // Only the first JSON value is read, so a request without a trailing newline
    // or end of input still parses.
    let request = serde_json::Deserializer::from_reader(input)
        .into_iter::<Request>()
        .next();
    let request = match request {
        Some(Ok(request)) if request.protocol == PROTOCOL => request,
        Some(Ok(request)) => {
            let _ = writeln!(
                errors,
                "unsupported protocol {}; this plugin speaks {PROTOCOL}",
                request.protocol
            );
            return 2;
        }
        Some(Err(error)) => {
            let _ = writeln!(errors, "invalid request: {error}");
            return 2;
        }
        None => {
            let _ = writeln!(errors, "invalid request: no input");
            return 2;
        }
    };
    let mut findings = Output {
        writer: output,
        remaining: request.limits.max_findings,
    };
    match scan(&request, &mut findings) {
        Ok(()) => 0,
        Err(error) => {
            let _ = writeln!(errors, "{error}");
            if error.is::<MissingDependency>() {
                3
            } else {
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: &str = r#"{"protocol":1,"target":{"kind":"repo","path":"/work/project"},"limits":{"timeout_seconds":300,"max_findings":2},"proxy":null}"#;

    fn finding(title: &str) -> Finding {
        Finding {
            title: title.to_owned(),
            ..Finding::default()
        }
    }

    fn run_on(
        input: &str,
        scan: impl FnOnce(&Request, &mut Output<'_>) -> ScanResult,
    ) -> (i32, String, String) {
        let (mut output, mut errors) = (Vec::new(), Vec::new());
        let code = run_with(input.as_bytes(), &mut output, &mut errors, scan);
        (
            code,
            String::from_utf8(output).unwrap(),
            String::from_utf8(errors).unwrap(),
        )
    }

    #[test]
    fn findings_use_the_line_format_bugraiser_reads() {
        let full = Finding {
            title: "Hardcoded password".to_owned(),
            kind: Some(Kind::Vulnerability),
            component: Some("app/config.py".to_owned()),
            location: Some(Location {
                file: "app/config.py".to_owned(),
                line: Some(14),
            }),
            severity: Some("high".to_owned()),
            confidence: Some(0.8),
            description: Some("A password literal is assigned.".to_owned()),
            recommendation: Some("Read it from the environment.".to_owned()),
            references: vec!["CWE-798".to_owned()],
        };
        let (code, output, _) = run_on(REQUEST, |request, output| {
            assert_eq!(request.target.path, PathBuf::from("/work/project"));
            output.emit(&full)?;
            output.emit(&finding("Only a title"))?;
            Ok(())
        });
        assert_eq!(code, 0);
        assert_eq!(
            output,
            concat!(
                r#"{"title":"Hardcoded password","kind":"vulnerability","component":"app/config.py","location":{"file":"app/config.py","line":14},"severity":"high","confidence":0.8,"description":"A password literal is assigned.","recommendation":"Read it from the environment.","references":["CWE-798"]}"#,
                "\n",
                r#"{"title":"Only a title"}"#,
                "\n"
            )
        );
    }

    #[test]
    fn findings_past_the_limit_are_dropped() {
        let (code, output, _) = run_on(REQUEST, |_, output| {
            for title in ["one", "two", "three"] {
                output.emit(&finding(title))?;
            }
            Ok(())
        });
        assert_eq!(code, 0);
        assert_eq!(output.lines().count(), 2);
    }

    #[test]
    fn bad_requests_exit_with_code_2_without_scanning() {
        for input in [
            "",
            "not json",
            &REQUEST.replace("\"protocol\":1", "\"protocol\":2"),
        ] {
            let (code, output, errors) = run_on(input, |_, _| panic!("must not scan"));
            assert_eq!(code, 2, "{input}");
            assert!(output.is_empty() && !errors.is_empty());
        }
    }

    #[test]
    fn failures_keep_emitted_findings_and_set_the_exit_code() {
        let (code, output, errors) = run_on(REQUEST, |_, output| {
            output.emit(&finding("Found before the failure"))?;
            Err("disk read failed".into())
        });
        assert_eq!((code, output.lines().count()), (1, 1));
        assert!(errors.contains("disk read failed"));
        let (code, _, errors) = run_on(REQUEST, |_, _| {
            Err(Box::new(MissingDependency(
                "semgrep is not on PATH".to_owned(),
            )))
        });
        assert_eq!(code, 3);
        assert!(errors.contains("missing dependency: semgrep is not on PATH"));
    }
}
