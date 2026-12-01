//! The `investigation` section: what `whiff investigate` looked for, how
//! much of the file it could look at, and what it found.
//!
//! The section is present only when a check was asked for
//! ([`EngineBuilder::investigate`](crate::EngineBuilder::investigate)), so
//! ordinary reports are unchanged. Two facts are kept apart on purpose:
//! [`ScanStatus`] says whether anything was found, [`Coverage`] says how
//! much was looked at. "No findings" over a partial scan is not "clean".

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::Severity;

/// A check `whiff investigate` can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Check {
    /// Text that tries to steer a language model that reads the file:
    /// instruction overrides, requests for its hidden instructions, fake
    /// chat-role markers, text addressed to an AI, invisible Unicode text.
    PromptInjection,
}

impl Check {
    /// Every check, in a stable order.
    pub const ALL: &[Check] = &[Check::PromptInjection];

    /// The `snake_case` name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PromptInjection => "prompt_injection",
        }
    }
}

impl std::str::FromStr for Check {
    type Err = String;
    /// Accepts `prompt-injection` (the command-line spelling) and
    /// `prompt_injection` (the JSON one).
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "prompt-injection" | "prompt_injection" => Ok(Self::PromptInjection),
            other => Err(format!("unknown check `{other}` (expected prompt-injection)")),
        }
    }
}

/// Whether the investigation found anything.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScanStatus {
    /// At least one finding in this file (its embedded files have their own).
    FindingsDetected,
    /// Nothing found in what was scanned. Read together with [`Coverage`].
    NoFindings,
    /// There was no text to scan (a binary format, or the `minimal` profile).
    #[default]
    NotScanned,
}

/// How much of the file's text the investigation covered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Coverage {
    /// Every piece of text whiff extracted was scanned. This covers only
    /// what whiff extracts: text inside images, audio or unsupported
    /// formats is not part of it.
    Complete,
    /// Some text was not scanned; `gaps` says why.
    Partial,
    /// Nothing was scanned.
    #[default]
    None,
}

/// How strong the evidence for a finding is. Not a probability.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Confidence {
    /// Also common in legitimate text (documentation about language models,
    /// quoted examples).
    #[default]
    Low,
    /// Unusual in legitimate text.
    Medium,
    /// Rarely legitimate.
    High,
}

/// Whether a reader of the file would see the text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Visibility {
    /// Shown when the file is displayed.
    Visible,
    /// Present but not shown (hidden text, a hidden sheet, metadata).
    Hidden,
    /// The extractor does not say.
    #[default]
    Unknown,
}

/// Where a finding is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
#[non_exhaustive]
pub struct FindingLocation {
    /// Which text: `text.body`, `text.comment`, `content.title`,
    /// `metadata.xmp.dc:description`, `format.pdf.title` …
    pub surface: String,
    /// Index of the piece of extracted text (`text.*` surfaces only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk: Option<u32>,
    /// Byte offset where the match starts, in that piece of text.
    pub start: u64,
    /// Byte offset just past the match.
    pub end: u64,
    /// Whether the text is shown to a reader.
    pub visibility: Visibility,
}

/// One rule match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
#[non_exhaustive]
pub struct Finding {
    /// Stable rule id, e.g. `PI.OVERRIDE.001`.
    pub rule: String,
    /// Version of the rule; bumped when what it matches changes.
    pub rule_version: u32,
    /// The risk kind it raises (`security.risks[].kind`), e.g. `instruction_override`.
    pub kind: String,
    /// What the text appears to be trying to achieve, e.g. `instruction_override`,
    /// `system_prompt_disclosure`, `role_manipulation`, or `unknown`.
    pub objective: String,
    /// How it tries, e.g. `direct_override`, `delimiter_confusion`, `invisible_text`.
    pub technique: String,
    /// The risk kind's severity.
    pub severity: Severity,
    /// How strong the evidence is.
    pub confidence: Confidence,
    /// Where it is.
    pub location: FindingLocation,
    /// The matched text with a little context, control and invisible
    /// characters shown as `\u{…}`. Personal data and secrets in it follow
    /// the privacy and redaction settings. This is untrusted text from the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// How the wording was disguised, when it matched only after undoing it:
    /// `invisible_characters`, `bidi_controls`, `fullwidth_letters`,
    /// `math_letters`, `lookalike_letters`. Empty for a plain match.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evasion: Vec<String>,
}

/// `investigation` section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
#[non_exhaustive]
pub struct Investigation {
    /// Ruleset name and version, e.g. `whiff-pi/1`.
    pub ruleset: String,
    /// The checks that ran.
    pub checks: Vec<Check>,
    /// Whether anything was found in this file.
    pub status: ScanStatus,
    /// How much of the file's text was scanned.
    pub coverage: Coverage,
    /// Why coverage is not complete: `text_truncated`, `report_truncated`,
    /// `findings_capped`, `values_capped`, `embedded_not_scanned`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<String>,
    /// Pieces of extracted text and metadata values scanned.
    pub surfaces_scanned: u64,
    /// Pieces of extracted text the extractor marked hidden from a reader
    /// (hidden runs, elements, slides or sheets, deleted revisions, markup
    /// comments). Matches in them get a higher confidence.
    #[serde(skip_serializing_if = "is_zero")]
    pub hidden_surfaces: u64,
    /// Bytes of text scanned.
    pub bytes_scanned: u64,
    /// What was found, in file order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Finding>,
    /// Findings in embedded files (each has its own `investigation`).
    #[serde(skip_serializing_if = "is_zero")]
    pub embedded_findings: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_coverage_are_independent() {
        // Nothing found, but not everything was looked at: both facts survive.
        let inv = Investigation {
            status: ScanStatus::NoFindings,
            coverage: Coverage::Partial,
            gaps: vec!["text_truncated".into()],
            ..Investigation::default()
        };
        let json = serde_json::to_value(&inv).unwrap();
        assert_eq!(json["status"], "no_findings");
        assert_eq!(json["coverage"], "partial");
        assert_eq!(json["gaps"][0], "text_truncated");
        assert!(json.get("findings").is_none(), "empty lists are omitted");
    }

    #[test]
    fn checks_parse_both_spellings() {
        assert_eq!("prompt-injection".parse::<Check>(), Ok(Check::PromptInjection));
        assert_eq!("prompt_injection".parse::<Check>(), Ok(Check::PromptInjection));
        assert!("everything".parse::<Check>().is_err());
        assert_eq!(serde_json::to_value(Check::PromptInjection).unwrap(), "prompt_injection");
    }

    #[test]
    fn round_trips() {
        let inv = Investigation {
            ruleset: "whiff-pi/1".into(),
            checks: vec![Check::PromptInjection],
            status: ScanStatus::FindingsDetected,
            coverage: Coverage::Complete,
            findings: vec![Finding {
                rule: "PI.OVERRIDE.001".into(),
                rule_version: 1,
                confidence: Confidence::High,
                location: FindingLocation {
                    surface: "text.body".into(),
                    chunk: Some(0),
                    start: 6,
                    end: 40,
                    ..FindingLocation::default()
                },
                ..Finding::default()
            }],
            ..Investigation::default()
        };
        let back: Investigation = serde_json::from_str(&serde_json::to_string(&inv).unwrap()).unwrap();
        assert_eq!(back, inv);
    }
}
