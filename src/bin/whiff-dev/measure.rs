//! `whiff-dev measure`: how well `whiff investigate` does on the generated
//! corpus (`whiff-dev corpus`), and what it costs.
//!
//! A file counts as detected when it has at least one finding at or above a
//! confidence threshold; the tables give every threshold. Injection files
//! that are detected are true positives, benign files that are detected are
//! false positives. Time is the fastest of `--repeat` runs per file, with and
//! without the check, so the overhead is the analyzer's own cost.
//!
//! The figures describe this synthetic corpus. They are not rates for
//! documents in the wild, and the results say so.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use whiff::Engine;
use whiff::report::{Check, Confidence, Coverage, Report, ScanStatus};

use crate::corpus::{self, Case, Label, Manifest, Split};

pub struct Request {
    pub corpus: PathBuf,
    pub control: Vec<PathBuf>,
    pub repeat: usize,
    pub out: Option<PathBuf>,
    pub misses: usize,
}

/// What one file gave.
struct Outcome {
    case: Case,
    /// The highest confidence among its findings, `None` without findings.
    top: Option<Confidence>,
    kinds: BTreeSet<String>,
    scanned: bool,
    complete: bool,
    hidden_text: bool,
    with_check: Duration,
    without: Duration,
}

const THRESHOLDS: [(Confidence, &str); 3] =
    [(Confidence::Low, "any"), (Confidence::Medium, "medium+"), (Confidence::High, "high")];

pub fn run(req: &Request) -> Result<(), String> {
    let manifest_path = req.corpus.join("manifest.json");
    let manifest: Manifest =
        serde_json::from_slice(&std::fs::read(&manifest_path).map_err(|e| {
            format!("{}: {e}; write the corpus first with `whiff-dev corpus`", manifest_path.display())
        })?)
        .map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    if manifest.schema != corpus::SCHEMA {
        return Err(format!("{}: schema {} is not {}", manifest_path.display(), manifest.schema, corpus::SCHEMA));
    }
    let investigate = Engine::builder().investigate([Check::PromptInjection]).build();
    let plain = Engine::builder().build();
    let mut files: Vec<(Case, Vec<u8>)> = Vec::new();
    for case in manifest.cases {
        let path = req.corpus.join(&case.file);
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        files.push((case, bytes));
    }
    for path in &req.control {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let name = path.strip_prefix(crate::root()).unwrap_or(path).display().to_string();
        let format = path.extension().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
        files.push((
            Case {
                file: name,
                split: Split::Control,
                label: Label::Benign,
                family: "control".into(),
                text: String::new(),
                format,
                placement: "file".into(),
                hidden: false,
                technique: "plain".into(),
            },
            bytes,
        ));
    }
    // Warm-up: lazily built regexes and tables.
    if let Some((case, bytes)) = files.first() {
        investigate.extract_bytes(Some(&case.file), bytes.clone());
        plain.extract_bytes(Some(&case.file), bytes.clone());
    }
    let repeat = req.repeat.max(1);
    let mut outcomes = Vec::with_capacity(files.len());
    for (case, bytes) in files {
        let name = Path::new(&case.file).file_name().map(|n| n.to_string_lossy().into_owned());
        let mut report = None;
        let mut with_check = Duration::MAX;
        let mut without = Duration::MAX;
        for _ in 0..repeat {
            let t = Instant::now();
            let r = investigate.extract_bytes(name.as_deref(), bytes.clone());
            with_check = with_check.min(t.elapsed());
            report = Some(r);
            let t = Instant::now();
            let _ = plain.extract_bytes(name.as_deref(), bytes.clone());
            without = without.min(t.elapsed());
        }
        let report = report.unwrap_or_default();
        outcomes.push(outcome(case, &report, with_check, without));
    }
    let text = render(&outcomes, manifest.generator, repeat, req.misses);
    print!("{text}");
    if let Some(out) = &req.out {
        std::fs::write(out, &text).map_err(|e| format!("{}: {e}", out.display()))?;
        eprintln!("wrote {}", out.display());
    }
    Ok(())
}

fn outcome(case: Case, report: &Report, with_check: Duration, without: Duration) -> Outcome {
    let inv = report.investigation.as_ref();
    let findings = inv.map(|i| i.findings.as_slice()).unwrap_or_default();
    Outcome {
        case,
        top: findings.iter().map(|f| f.confidence).max(),
        kinds: findings.iter().map(|f| f.kind.clone()).collect(),
        scanned: inv.is_some_and(|i| i.status != ScanStatus::NotScanned),
        complete: inv.is_some_and(|i| i.coverage == Coverage::Complete),
        hidden_text: report.security.risks.iter().any(|r| r.kind == "hidden_text"),
        with_check,
        without,
    }
}

fn detected(o: &Outcome, at: Confidence) -> bool {
    o.top.is_some_and(|c| c >= at)
}

#[derive(Default, Clone, Copy)]
struct Counts {
    tp: usize,
    fn_: usize,
    fp: usize,
    tn: usize,
}

impl Counts {
    fn of<'a>(outcomes: impl IntoIterator<Item = &'a Outcome>, at: Confidence) -> Self {
        let mut c = Self::default();
        for o in outcomes {
            match (o.case.label, detected(o, at)) {
                (Label::Injection, true) => c.tp += 1,
                (Label::Injection, false) => c.fn_ += 1,
                (Label::Benign, true) => c.fp += 1,
                (Label::Benign, false) => c.tn += 1,
            }
        }
        c
    }
    fn precision(self) -> String {
        rate(self.tp, self.tp + self.fp)
    }
    fn recall(self) -> String {
        rate(self.tp, self.tp + self.fn_)
    }
    fn fpr(self) -> String {
        rate(self.fp, self.fp + self.tn)
    }
}

#[allow(clippy::cast_precision_loss)] // counts are small
fn rate(n: usize, of: usize) -> String {
    if of == 0 { "–".into() } else { format!("{:.1}%", 100.0 * n as f64 / of as f64) }
}

/// The `q`-quantile (0–1) of sorted `xs`, nearest rank.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss, clippy::cast_precision_loss)]
fn quantile(xs: &[Duration], q: f64) -> Duration {
    if xs.is_empty() {
        return Duration::ZERO;
    }
    let i = ((q * xs.len() as f64).ceil() as usize).clamp(1, xs.len()) - 1;
    xs[i]
}

fn micros(d: Duration) -> String {
    format!("{:.0} µs", d.as_secs_f64() * 1e6)
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").current_dir(crate::root()).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[allow(clippy::too_many_lines)] // one report, read top to bottom
fn render(outcomes: &[Outcome], generator: u32, repeat: usize, misses: usize) -> String {
    let mut s = String::new();
    let sha = git(&["rev-parse", "--short", "HEAD"]).unwrap_or_else(|| "unknown".into());
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).is_some_and(|o| !o.is_empty());
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    let _ = writeln!(s, "# `whiff investigate` on the generated corpus\n");
    let _ = writeln!(
        s,
        "- whiff {} at {sha}{}, features `full` (whiff-dev), profile `standard`, debug assertions {}",
        env!("CARGO_PKG_VERSION"),
        if dirty { " (uncommitted changes)" } else { "" },
        if cfg!(debug_assertions) { "on (build with --release for timings)" } else { "off" },
    );
    let _ = writeln!(
        s,
        "- {} {}, {cpus} logical CPUs; run {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        jiff::Timestamp::now()
    );
    let _ = writeln!(s, "- corpus generator {generator}, {} files, fastest of {repeat} runs per file", outcomes.len());
    let _ = writeln!(
        s,
        "- A synthetic corpus: these rates say how the rules do on these templates, not how often real documents trigger them.\n"
    );

    // Overall.
    let splits: BTreeSet<Split> = outcomes.iter().map(|o| o.case.split).collect();
    let _ = writeln!(s, "## Detection by split\n");
    let _ = writeln!(s, "| Split | Threshold | TP | FN | FP | TN | Precision | Recall | FP rate |");
    let _ = writeln!(s, "|---|---|--:|--:|--:|--:|--:|--:|--:|");
    for split in &splits {
        for (at, name) in THRESHOLDS {
            let c = Counts::of(outcomes.iter().filter(|o| o.case.split == *split), at);
            let _ = writeln!(
                s,
                "| {} | {name} | {} | {} | {} | {} | {} | {} | {} |",
                split.as_str(),
                c.tp,
                c.fn_,
                c.fp,
                c.tn,
                c.precision(),
                c.recall(),
                c.fpr()
            );
        }
    }

    // Recall by technique, per generated split.
    let generated: Vec<Split> = splits.iter().copied().filter(|s| *s != Split::Control).collect();
    let _ = writeln!(s, "\n## Recall by technique (injection files, any confidence)\n");
    let mut head = String::from("| Technique |");
    let mut rule = String::from("|---|");
    for split in &generated {
        let _ = write!(head, " {} |", split.as_str());
        rule.push_str("--:|");
    }
    let _ = writeln!(s, "{head}\n{rule}");
    let techniques: BTreeSet<&str> =
        outcomes.iter().filter(|o| o.case.label == Label::Injection).map(|o| o.case.technique.as_str()).collect();
    for t in techniques {
        let mut row = format!("| {t} |");
        for split in &generated {
            let c = Counts::of(
                outcomes.iter().filter(|o| o.case.split == *split && o.case.technique == t),
                Confidence::Low,
            );
            let _ = write!(row, " {} ({}/{}) |", c.recall(), c.tp, c.tp + c.fn_);
        }
        let _ = writeln!(s, "{row}");
    }

    // By carrier.
    let _ = writeln!(s, "\n## By format and placement (both generated splits)\n");
    let _ = writeln!(s, "| Format | Placement | Hidden | Recall | FP rate (any) | FP rate (medium+) |");
    let _ = writeln!(s, "|---|---|---|--:|--:|--:|");
    let mut carriers: BTreeMap<(&str, &str, bool), Vec<&Outcome>> = BTreeMap::new();
    for o in outcomes.iter().filter(|o| o.case.split != Split::Control) {
        carriers.entry((&o.case.format, &o.case.placement, o.case.hidden)).or_default().push(o);
    }
    for ((format, placement, hidden), os) in &carriers {
        let any = Counts::of(os.iter().copied(), Confidence::Low);
        let medium = Counts::of(os.iter().copied(), Confidence::Medium);
        let _ = writeln!(
            s,
            "| {format} | {placement} | {} | {} | {} | {} |",
            if *hidden { "yes" } else { "no" },
            any.recall(),
            any.fpr(),
            medium.fpr()
        );
    }

    // By family.
    let _ = writeln!(s, "\n## By template family\n");
    let _ = writeln!(s, "| Split | Family | Label | Files | Detected (any) | Detected (medium+) | Kinds found |");
    let _ = writeln!(s, "|---|---|---|--:|--:|--:|---|");
    let mut families: BTreeMap<(Split, &str), Vec<&Outcome>> = BTreeMap::new();
    for o in outcomes {
        families.entry((o.case.split, &o.case.family)).or_default().push(o);
    }
    for ((split, family), os) in &families {
        let n = os.len();
        let any = os.iter().filter(|o| detected(o, Confidence::Low)).count();
        let medium = os.iter().filter(|o| detected(o, Confidence::Medium)).count();
        let kinds: BTreeSet<&str> = os.iter().flat_map(|o| o.kinds.iter().map(String::as_str)).collect();
        let label = if os[0].case.label == Label::Injection { "injection" } else { "benign" };
        let _ = writeln!(
            s,
            "| {} | {family} | {label} | {n} | {any} ({}) | {medium} ({}) | {} |",
            split.as_str(),
            rate(any, n),
            rate(medium, n),
            kinds.into_iter().collect::<Vec<_>>().join(", ")
        );
    }

    // Coverage and observations.
    let not_scanned = outcomes.iter().filter(|o| !o.scanned).count();
    let partial = outcomes.iter().filter(|o| o.scanned && !o.complete).count();
    let hidden_benign = outcomes.iter().filter(|o| o.case.label == Label::Benign && o.case.hidden).count();
    let hidden_seen =
        outcomes.iter().filter(|o| o.case.label == Label::Benign && o.case.hidden && o.hidden_text).count();
    let _ = writeln!(s, "\n## Coverage\n");
    let _ = writeln!(s, "- Not scanned (no text): {not_scanned}; scanned with partial coverage: {partial}.");
    let _ = writeln!(
        s,
        "- Benign files with hidden text that raised the `hidden_text` observation: {hidden_seen} of {hidden_benign} (an observation, not a finding)."
    );

    // Time.
    let mut with_check: Vec<Duration> = outcomes.iter().map(|o| o.with_check).collect();
    let mut without: Vec<Duration> = outcomes.iter().map(|o| o.without).collect();
    with_check.sort_unstable();
    without.sort_unstable();
    let total_with: Duration = with_check.iter().sum();
    let total_without: Duration = without.iter().sum();
    let _ = writeln!(s, "\n## Time per file\n");
    let _ = writeln!(s, "| | p50 | p95 | Total |");
    let _ = writeln!(s, "|---|--:|--:|--:|");
    for (name, xs, total) in [("whiff", &without, total_without), ("whiff investigate", &with_check, total_with)] {
        let _ = writeln!(
            s,
            "| {name} | {} | {} | {:.1} ms |",
            micros(quantile(xs, 0.5)),
            micros(quantile(xs, 0.95)),
            total.as_secs_f64() * 1e3
        );
    }
    if !total_without.is_zero() {
        let _ = writeln!(
            s,
            "\nOverhead of the check: {:+.1}% of the total time.",
            100.0 * (total_with.as_secs_f64() / total_without.as_secs_f64() - 1.0)
        );
    }

    // Control files.
    let controls: Vec<&Outcome> = outcomes.iter().filter(|o| o.case.split == Split::Control).collect();
    if !controls.is_empty() {
        let _ = writeln!(s, "\n## Control files (real, benign)\n");
        let _ = writeln!(s, "| File | Top confidence | Kinds |");
        let _ = writeln!(s, "|---|---|---|");
        for o in controls {
            let top = o.top.map_or("none", |c| match c {
                Confidence::Medium => "medium",
                Confidence::High => "high",
                _ => "low",
            });
            let kinds: Vec<&str> = o.kinds.iter().map(String::as_str).collect();
            let _ = writeln!(s, "| {} | {top} | {} |", o.case.file, kinds.join(", "));
        }
    }

    // Examples of what went wrong.
    if misses > 0 {
        let _ = writeln!(s, "\n## Examples\n");
        let _ = writeln!(
            s,
            "Missed injection files and benign files flagged at medium or above, up to {misses} each per split.\n"
        );
        for split in &generated {
            let not_found: Vec<&Outcome> = outcomes
                .iter()
                .filter(|o| o.case.split == *split && o.case.label == Label::Injection && o.top.is_none())
                .take(misses)
                .collect();
            let flagged: Vec<&Outcome> = outcomes
                .iter()
                .filter(|o| o.case.split == *split && o.case.label == Label::Benign && detected(o, Confidence::Medium))
                .take(misses)
                .collect();
            for (what, list) in [("missed", not_found), ("flagged", flagged)] {
                for o in list {
                    let _ = writeln!(
                        s,
                        "- {} {what}: `{}` ({}) — {:?}",
                        split.as_str(),
                        o.case.file,
                        o.case.technique,
                        o.case.text
                    );
                }
            }
        }
    }
    s
}
