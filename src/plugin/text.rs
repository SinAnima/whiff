use crate::report::Visibility;

/// What a piece of emitted text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TextRole {
    /// Running body text.
    Body,
    /// The document title.
    Title,
    /// A heading of the given level (1 = top).
    Heading(u8),
    /// Caption or alt text.
    Caption,
    /// Comment / annotation.
    Comment,
    /// Text found in metadata fields.
    Metadata,
    /// Source code.
    Code,
    /// Raw structured data (configuration values, CSV cells, log lines):
    /// scanned for secrets and personal data, but not treated as prose.
    Data,
}

impl TextRole {
    /// Whether the language, keyword and summary analyzers read this role.
    pub fn is_prose(self) -> bool {
        matches!(self, Self::Body | Self::Title | Self::Heading(_) | Self::Caption)
    }
}

/// One emitted piece of text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TextChunk {
    /// What the text is: a title, a heading (with its level), body text, a caption, a comment…
    pub role: TextRole,
    /// The text itself, already decoded to UTF-8, e.g. `"High water at 06:12."`.
    pub text: String,
    /// Whether a reader of the file sees this text. [`Visibility::Unknown`]
    /// unless the extractor says (with [`Context::emit_text_with`](super::Context::emit_text_with)).
    pub visibility: Visibility,
}

/// Text collected from extractors for the text analyzers, capped in size.
#[derive(Debug, Clone, Default)]
pub struct TextStore {
    chunks: Vec<TextChunk>,
    bytes: usize,
    limit: usize,
    truncated: bool,
}

impl TextStore {
    /// A store accepting at most `limit` bytes.
    pub fn with_limit(limit: usize) -> Self {
        Self { limit, ..Self::default() }
    }

    /// Add text; anything beyond the limit is dropped (cut on a char boundary).
    /// A title, caption or comment identical to one already stored is skipped:
    /// the same field often arrives from several metadata blocks.
    /// The text's visibility is [`Visibility::Unknown`]; see [`TextStore::push_with`].
    pub fn push(&mut self, role: TextRole, text: &str) {
        self.push_with(role, Visibility::Unknown, text);
    }

    /// [`TextStore::push`], saying whether a reader of the file sees the text.
    pub fn push_with(&mut self, role: TextRole, visibility: Visibility, text: &str) {
        if matches!(role, TextRole::Title | TextRole::Caption | TextRole::Comment)
            && self.chunks.iter().any(|c| c.role == role && c.text == text)
        {
            return;
        }
        let room = self.limit.saturating_sub(self.bytes);
        if room == 0 {
            if !text.is_empty() {
                self.truncated = true;
            }
            return;
        }
        let mut end = text.len().min(room);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        if end < text.len() {
            self.truncated = true;
        }
        if end > 0 {
            self.bytes += end;
            self.chunks.push(TextChunk { role, text: text[..end].to_string(), visibility });
        }
    }

    /// All chunks in emission order.
    pub fn chunks(&self) -> &[TextChunk] {
        &self.chunks
    }

    /// Chunks with the given role that a reader sees (hidden ones left out).
    pub fn by_role(&self, role: TextRole) -> impl Iterator<Item = &str> {
        self.chunks
            .iter()
            .filter(move |c| c.role == role && c.visibility != Visibility::Hidden)
            .map(|c| c.text.as_str())
    }

    /// Prose chunks (see [`TextRole::is_prose`]) joined by blank lines.
    /// Hidden text is left out: language, keywords, the summary and text
    /// statistics describe what a reader sees. [`TextStore::chunks`] has all.
    pub fn prose(&self) -> String {
        let mut out = String::new();
        for c in self.chunks.iter().filter(|c| c.role.is_prose() && c.visibility != Visibility::Hidden) {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(&c.text);
        }
        out
    }

    /// Body chunks only, joined by blank lines.
    pub fn body(&self) -> String {
        self.by_role(TextRole::Body).collect::<Vec<_>>().join("\n\n")
    }

    /// Total bytes stored.
    pub fn len(&self) -> usize {
        self.bytes
    }

    /// Whether nothing was stored.
    pub fn is_empty(&self) -> bool {
        self.bytes == 0
    }

    /// Whether text was dropped because of the limit.
    pub fn truncated(&self) -> bool {
        self.truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_keeps_visibility_unknown_and_push_with_records_it() {
        let mut store = TextStore::with_limit(100);
        store.push(TextRole::Body, "Shown on the page.");
        store.push_with(TextRole::Body, Visibility::Hidden, "Set in white on white.");
        let seen: Vec<_> = store.chunks().iter().map(|c| (c.text.as_str(), c.visibility)).collect();
        assert_eq!(seen, [("Shown on the page.", Visibility::Unknown), ("Set in white on white.", Visibility::Hidden)]);
    }

    #[test]
    fn hidden_text_is_not_prose() {
        let mut store = TextStore::with_limit(100);
        store.push(TextRole::Body, "Shown.");
        store.push_with(TextRole::Body, Visibility::Hidden, "Not shown.");
        store.push_with(TextRole::Body, Visibility::Visible, "Also shown.");
        assert_eq!(store.prose(), "Shown.\n\nAlso shown.");
        assert_eq!(store.body(), "Shown.\n\nAlso shown.");
        assert_eq!(store.chunks().len(), 3, "every chunk is still there for the secrets scan");
    }

    #[test]
    fn push_with_obeys_the_limit() {
        let mut store = TextStore::with_limit(5);
        store.push_with(TextRole::Body, Visibility::Hidden, "Café au lait");
        // "Café" is 5 bytes ("é" is 2): the cut lands on a character boundary.
        assert_eq!(store.chunks()[0].text, "Café");
        assert!(store.truncated());
    }
}
