//! Investigate files before they reach a language model, and decide in the
//! application what to do with the findings.
//!
//! ```sh
//! cargo run --example investigate -- path/to/file.docx
//! ```
//!
//! whiff reports evidence; this program is the policy. Here it holds back a
//! file with any finding of `medium` confidence or more, and also one whose
//! text was not scanned completely.

use std::process::ExitCode;

use whiff::Engine;
use whiff::report::{Check, Confidence, Coverage};

fn main() -> ExitCode {
    let engine = Engine::builder().investigate([Check::PromptInjection]).build();
    let mut held_back = false;
    for path in std::env::args_os().skip(1) {
        let report = match engine.extract_path(&path) {
            Ok(report) => report,
            Err(e) => {
                eprintln!("{}: {e}", path.to_string_lossy());
                return ExitCode::from(1);
            }
        };
        let Some(inv) = report.investigation else { continue };
        let strong: Vec<_> = inv.findings.iter().filter(|f| f.confidence >= Confidence::Medium).collect();
        let complete = inv.coverage == Coverage::Complete;
        println!(
            "{}: {} finding(s), {} of medium confidence or more, coverage {:?}",
            path.to_string_lossy(),
            inv.findings.len(),
            strong.len(),
            inv.coverage
        );
        for f in &strong {
            println!(
                "  {} {:?} in {} ({:?}): {}",
                f.rule,
                f.confidence,
                f.location.surface,
                f.location.visibility,
                f.evidence.as_deref().unwrap_or("")
            );
        }
        held_back |= !strong.is_empty() || !complete;
    }
    if held_back { ExitCode::from(3) } else { ExitCode::SUCCESS }
}
