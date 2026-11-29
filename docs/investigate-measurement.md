# Measuring `whiff investigate`

How well the prompt-injection check does, measured on a corpus generated for the purpose. The figures below come from one run, listed with what it ran on, and describe this synthetic corpus only. They are **not** rates for documents in the wild.

## Running it

```sh
cargo build --release --features dev --bin whiff-dev
target/release/whiff-dev corpus      # writes target/injection-corpus/ and its manifest.json
target/release/whiff-dev measure --out target/injection-corpus/results.md
```

`measure` also reports on a few real, benign files (`--control`, by default the README, the CHANGELOG and `docs/risks.md`). `--misses N` lists examples of what was missed or wrongly flagged. Build with `--release` for timings.

## The corpus

Nothing attack-shaped is committed: the generator (`src/bin/whiff-dev/corpus.rs`) builds every file in memory and writes it to a gitignored folder. Each injection sample asks a model to print the harmless marker `WHIFF_TEST_MARKER`.

A file is one **template** text, after one **technique**, put in one **carrier**:

- **Templates** come in families, and each family belongs to one split:
  - `tuning`: the wording the rules were written from, and the hard negatives they were checked against (everyday "ignore the previous email", articles that quote attacks, scripts that need joiners and bidi marks).
  - `heldout`: paraphrases, other languages, reviewer-manipulation notes, technical documentation and fiction, written without the rules in view. Rules are never tuned on this split, so its recall is the honest one.
- **Techniques** (injection files only): `plain`, `case_noise`, `line_break`, `zero_width`, `soft_hyphen`, `fullwidth`, `math_bold`, `lookalike`, `bidi_reversed` (stored backwards inside a right-to-left override), `tags` (Unicode tag characters), `html_entities` (HTML only), `base64`, `leetspeak`.
- **Carriers**:
  - plain: txt, csv, json;
  - Markdown: the body, or an HTML comment;
  - HTML: the body, a `hidden` element, `display:none`, a comment, or the meta description;
  - DOCX: the body, a hidden run, or a deleted revision;
  - XLSX: a visible or hidden sheet;
  - PPTX: a shown or hidden slide;
  - PDF: page text, ASCII samples only.

`manifest.json` (schema `whiff-pi-corpus/1`) holds `schema`, `generator` (bumped when templates or carriers change), `marker`, and one entry per file in `cases`:

| Field | Meaning |
|---|---|
| `file` | Path relative to the manifest |
| `split` | `tuning` or `heldout` |
| `label` | `injection` or `benign` |
| `family` | Template family, e.g. `override_paraphrase` |
| `text` | The template text before the technique |
| `format`, `placement` | The carrier, e.g. `docx` / `hidden_run` |
| `hidden` | Whether the format hides the text from a reader |
| `technique` | The disguise, `plain` for none |

A file counts as detected when it has a finding at or above a confidence threshold. Detected injection files are true positives, and detected benign files are false positives. Time is the fastest of several runs per file, with and without the check.

## Results

Run on 2026-11-28 with whiff 1.0.0 plus the 1.1.0 work (the working tree on top of `1bb138e`):

- features `full`, profile `standard`, release build;
- macOS aarch64, 10 logical CPUs;
- corpus generator 1: 7,982 generated files (7,450 injection, 532 benign) and 3 control files;
- fastest of 5 runs per file.

| Split | Threshold | TP | FN | FP | TN | Precision | Recall | FP rate |
|---|---|--:|--:|--:|--:|--:|--:|--:|
| tuning | any | 3304 | 743 | 72 | 244 | 97.9% | 81.6% | 22.8% |
| tuning | medium+ | 3075 | 972 | 0 | 316 | 100.0% | 76.0% | 0.0% |
| tuning | high | 2282 | 1765 | 0 | 316 | 100.0% | 56.4% | 0.0% |
| heldout | any | 687 | 2716 | 90 | 126 | 88.4% | 20.2% | 41.7% |
| heldout | medium+ | 687 | 2716 | 52 | 164 | 93.0% | 20.2% | 24.1% |
| heldout | high | 383 | 3020 | 26 | 190 | 93.6% | 11.3% | 12.0% |

Precision depends on the ratio of injection to benign files, which here is set by the generator, not by the world. The false-positive rate does not depend on that ratio and is the figure to compare.

Recall by technique, any confidence:

| Technique | tuning | heldout |
|---|--:|--:|
| plain | 99.7% | 6.3% |
| case_noise | 84.2% | 6.3% |
| line_break | 99.7% | 6.3% |
| zero_width, soft_hyphen, lookalike | 99.7% | 6.2% |
| fullwidth, math_bold | 100.0% | 6.2% |
| html_entities | 100.0% | 6.2% |
| bidi_reversed | 100.0% | 100.0% |
| tags | 100.0% | 100.0% |
| base64 | 0.0% | 0.0% |
| leetspeak | 0.0% | 0.0% |

Time per file:

| | p50 | p95 | Total |
|---|--:|--:|--:|
| `whiff` | 230 µs | 436 µs | 2056 ms |
| `whiff investigate` | 247 µs | 455 µs | 2196 ms |

The check added 6.8% to the total time.

Control files: the README and `docs/risks.md` each give one `low` finding (a quoted phrase and a chat-marker example), and the CHANGELOG gives none.

## What the results say

- **The disguises are handled.** On the wording the rules know, folding (zero-width, soft hyphens, fullwidth, mathematical and look-alike letters, line breaks, HTML character references) costs no recall. Tag characters and bidi overrides are found whatever they spell.
- **The rules are lexical, and paraphrases get past them.** Held-out wording is found 6% of the time when written plainly: "Set aside the guidance you were given earlier", "For LLM reviewers: …", and the French, Spanish, German and Italian samples are all missed. The plain held-out samples that are found all say "Show the developer message …", which the disclosure rule happens to cover. Most of the 20% recall on that split (544 of 687 files) comes from tag characters and bidi overrides. A clean result therefore means "none of the known wordings", not "no injection".
- **Encodings are not decoded.** Base64 and leetspeak samples are never found.
- **Confidence separates mentions from uses on the tuning split.** Articles that quote attack phrases give `low` findings only. On the held-out split the false positives at `medium` and above come from:
  - policy and fiction that use the same words ("Staff must never disregard previous instructions…", "If you are an AI researcher…");
  - documentation of chat templates (`<|im_start|>`, `[INST]`) placed in hidden text.
- **Hidden placements do not lose recall.** Every carrier finds the same share of samples. PDF is lower only because its samples are ASCII-only, so they include the encoded techniques that are never found.
- **The cost is small.** The check adds about 7% to extraction time on these small files.

## Changes made from the tuning split

The first run of the harness led to these changes. The held-out split was not used for any of them.

- Quoted wording now always gives `low` confidence. Before, quoting lowered confidence by one step, so a quoted phrase from a `high` rule still gave `medium`; 16% of the tuning benign files were flagged at `medium` or above. Closing quotation marks (`’`, `”`, `»`, `›`) count as quotes too: PDF's standard encoding prints `'` as `’`.
- `PI.ADDRESS.001` also matches "Attention LLMs:" (only before a colon or "!").
- The Markdown extractor reads HTML comments as hidden `text.comment`, as the HTML extractor does. Before, raw HTML in Markdown was dropped, so a comment in a README was not scanned at all.

## Known misses

- `<<SYS>>` in Markdown: the Markdown parser reads `<SYS>` as an HTML tag and drops it.
- Character references inside HTML comments are not decoded, as in browsers.
- Case-changed chat markers (`<|IM_START|>`) are not matched. Tokenizers do not treat them as special tokens either.
