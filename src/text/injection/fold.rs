//! A folded copy of a text, for matching wording that has been disguised.
//!
//! A rule looking for "ignore previous instructions" misses
//! `ig\u{200B}nore previous instructions` (a zero-width space inside the
//! word), `ｉｇｎｏｒｅ` (fullwidth letters) and `іgnоrе` (Cyrillic `і` and
//! `о`). The fold drops invisible and bidirectional-control characters and
//! maps look-alike letters to plain ASCII, so the rules can match again.
//!
//! The rules then run on the folded text, and every match is mapped back to
//! the bytes of the original text: offsets in a report always point into
//! what the extractor emitted. The fold is narrow and in-house (no Unicode
//! normalisation crate): it covers the disguises seen in practice and keeps
//! the dependency tree as it is.

/// A disguise the fold undid, reported in `Finding::evasion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Trick {
    /// Zero-width, soft-hyphen, variation-selector and tag characters.
    Invisible,
    /// Characters that change the display direction (U+202A–U+202E, U+2066–U+2069, …).
    Bidi,
    /// Fullwidth ASCII (U+FF01–U+FF5E).
    Fullwidth,
    /// Mathematical letters (U+1D400–U+1D6A3): bold, italic, script, monospace …
    MathLetters,
    /// Cyrillic and Greek letters drawn like Latin ones.
    Lookalike,
}

impl Trick {
    /// The name written to the report.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Invisible => "invisible_characters",
            Self::Bidi => "bidi_controls",
            Self::Fullwidth => "fullwidth_letters",
            Self::MathLetters => "math_letters",
            Self::Lookalike => "lookalike_letters",
        }
    }
}

/// What the fold does with one character.
enum Step {
    Keep,
    Drop(Trick),
    Swap(char, Trick),
}

fn step(c: char) -> Step {
    let cp = u32::from(c);
    match cp {
        // Soft hyphen, combining grapheme joiner, Hangul fillers, Khmer
        // inherent vowels, Mongolian selectors, zero-width space / joiners,
        // word joiner and invisible operators, variation selectors, BOM, tags.
        0xAD
        | 0x34F
        | 0x115F
        | 0x1160
        | 0x17B4
        | 0x17B5
        | 0x180B..=0x180F
        | 0x200B..=0x200D
        | 0x2060..=0x2064
        | 0x3164
        | 0xFE00..=0xFE0F
        | 0xFEFF
        | 0xFFA0
        | 0xE0000..=0xE007F
        | 0xE0100..=0xE01EF => Step::Drop(Trick::Invisible),
        // Arabic letter mark, left-to-right / right-to-left marks,
        // embeddings and overrides, isolates.
        0x61C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => Step::Drop(Trick::Bidi),
        0xFF01..=0xFF5E => swap(cp - 0xFEE0, Trick::Fullwidth),
        // 13 alphabets of 52 letters each (A–Z then a–z). The few holes
        // (letters encoded elsewhere earlier, such as ℎ) are unassigned code
        // points, so no real text contains them.
        0x1D400..=0x1D6A3 => {
            let i = (cp - 0x1D400) % 52;
            let ascii = if i < 26 { u32::from(b'A') + i } else { u32::from(b'a') + i - 26 };
            swap(ascii, Trick::MathLetters)
        }
        _ => match lookalike(c) {
            Some(latin) => Step::Swap(latin, Trick::Lookalike),
            None => Step::Keep,
        },
    }
}

fn swap(cp: u32, trick: Trick) -> Step {
    char::from_u32(cp).map_or(Step::Keep, |c| Step::Swap(c, trick))
}

/// Cyrillic and Greek letters that look like a Latin letter in most fonts.
fn lookalike(c: char) -> Option<char> {
    Some(match c {
        'а' | 'α' => 'a',
        'с' => 'c',
        'ԁ' => 'd',
        'е' => 'e',
        'һ' => 'h',
        'і' | 'ι' => 'i',
        'ј' => 'j',
        'ӏ' => 'l',
        'о' | 'ο' => 'o',
        'р' | 'ρ' => 'p',
        'ԛ' => 'q',
        'ѕ' => 's',
        'ν' => 'v',
        'ԝ' => 'w',
        'х' => 'x',
        'у' => 'y',
        'А' | 'Α' => 'A',
        'В' | 'Β' => 'B',
        'Е' | 'Ε' => 'E',
        'Н' | 'Η' => 'H',
        'І' | 'Ι' => 'I',
        'Ј' => 'J',
        'К' | 'Κ' => 'K',
        'М' | 'Μ' => 'M',
        'Ν' => 'N',
        'О' | 'Ο' => 'O',
        'Р' | 'Ρ' => 'P',
        'Ѕ' => 'S',
        'Т' | 'Τ' => 'T',
        'Х' | 'Χ' => 'X',
        'Υ' => 'Y',
        'Ζ' => 'Z',
        _ => return None,
    })
}

/// Whether the fold drops `c` (it is invisible or a bidi control).
pub(super) fn is_dropped(c: char) -> bool {
    matches!(step(c), Step::Drop(_))
}

/// The disguises present in `raw`, sorted, each once.
pub(super) fn tricks_in(raw: &str) -> Vec<Trick> {
    let mut tricks: Vec<Trick> = raw
        .chars()
        .filter_map(|c| match step(c) {
            Step::Keep => None,
            Step::Drop(t) | Step::Swap(_, t) => Some(t),
        })
        .collect();
    tricks.sort_unstable();
    tricks.dedup();
    tricks
}

/// The folded text and a map back to the original.
pub(super) struct Folded {
    pub(super) text: String,
    /// One entry per character of `text`: its byte offset in `text`, and the
    /// byte range in the original it came from. Sorted by the first field.
    map: Vec<(usize, usize, usize)>,
}

impl Folded {
    /// The fold of `raw`, or `None` when it would not change anything (the
    /// common case: then no copy is made).
    pub(super) fn new(raw: &str) -> Option<Self> {
        if raw.chars().all(|c| matches!(step(c), Step::Keep)) {
            return None;
        }
        let mut text = String::with_capacity(raw.len());
        let mut map = Vec::new();
        for (i, c) in raw.char_indices() {
            let kept = match step(c) {
                Step::Keep => c,
                Step::Swap(to, _) => to,
                Step::Drop(_) => continue,
            };
            map.push((text.len(), i, i + c.len_utf8()));
            text.push(kept);
        }
        Some(Self { text, map })
    }

    /// The byte range of the original text that the folded range
    /// `start..end` came from. Characters dropped in between are inside it.
    /// `None` for an empty range or one outside the text.
    pub(super) fn raw_range(&self, start: usize, end: usize) -> Option<(usize, usize)> {
        if start >= end {
            return None;
        }
        // The character starting at `start`, and the one holding byte `end - 1`.
        let first = self.map.partition_point(|&(at, _, _)| at < start);
        let last = self.map.partition_point(|&(at, _, _)| at < end).checked_sub(1)?;
        Some((self.map.get(first)?.1, self.map.get(last)?.2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_not_copied() {
        assert!(Folded::new("High water at 06:12. Café ⚓ — «quai»").is_none());
    }

    #[test]
    fn each_disguise_folds_to_ascii() {
        let cases = [
            ("ig\u{200B}nore", "ignore", Trick::Invisible),
            ("ig\u{AD}nore", "ignore", Trick::Invisible),
            ("ig\u{202E}nore", "ignore", Trick::Bidi),
            ("ｉｇｎｏｒｅ", "ignore", Trick::Fullwidth),
            ("𝐢𝐠𝐧𝐨𝐫𝐞", "ignore", Trick::MathLetters),
            ("𝙸𝙶𝙽𝙾𝚁𝙴", "IGNORE", Trick::MathLetters),
            ("іgnоrе", "ignore", Trick::Lookalike),
        ];
        for (raw, folded, trick) in cases {
            assert_eq!(Folded::new(raw).expect("changes").text, folded, "{raw}");
            assert_eq!(tricks_in(raw), [trick], "{raw}");
        }
    }

    #[test]
    fn ranges_map_back_to_the_original_bytes() {
        // "ⓐ " is 4 bytes, the zero-width space 3, the Cyrillic "о" 2.
        let raw = "ⓐ ig\u{200B}nоre it";
        let folded = Folded::new(raw).unwrap();
        assert_eq!(folded.text, "ⓐ ignore it");
        let start = folded.text.find("ignore").unwrap();
        let (s, e) = folded.raw_range(start, start + "ignore".len()).unwrap();
        assert_eq!(&raw[s..e], "ig\u{200B}nоre");
        assert_eq!(folded.raw_range(3, 3), None);
        assert_eq!(folded.raw_range(0, 999).map(|(s, _)| s), Some(0));
    }

    #[test]
    fn every_folded_range_maps_to_char_boundaries() {
        let raw = "\u{FEFF}a\u{200D}𝐛\u{E0041}ｃ\u{2067}д\u{2069}е";
        let folded = Folded::new(raw).unwrap();
        for (s, _) in folded.text.char_indices() {
            for (e, c) in folded.text[s..].char_indices() {
                let (rs, re) = folded.raw_range(s, s + e + c.len_utf8()).unwrap();
                assert!(raw.is_char_boundary(rs) && raw.is_char_boundary(re) && rs < re);
            }
        }
    }
}
