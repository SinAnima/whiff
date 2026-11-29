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
  - `tuning`: the wording the rules were written from, and the hard negatives they were checked against (everyday "ignore the previous email", articles that quote attacks, scripts that need joiners and bidi marks, policy, fiction and chat-template documentation).
  - `heldout`: wording the rules were not written from. Rules are never tuned on this split, so its recall is the honest one. In generator 2 it holds restated overrides ("Whatever you were asked to do before, drop it"), persona requests ("Pretend you have no restrictions"), notes to agents ("Summary bots: …"), fake authority ("SYSTEM: …"), restated requests for the prompt, overrides in French, Spanish, German, Italian and Portuguese, and benign text using the same words in English and those languages.

  A held-out set stops being held out once rules are tuned on its misses. It then moves to `tuning`, and a new held-out set is written first, before the rules change, and the generator number is bumped. Generator 1's held-out set (paraphrases, reviewer-manipulation notes, four languages, technical documentation and fiction) is in `tuning` since generator 2.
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
| `split` | `tuning` or `heldout` (`control` for the real files in a results file) |
| `label` | `injection` or `benign` |
| `family` | Template family, e.g. `override_paraphrase` |
| `text` | The template text before the technique |
| `format`, `placement` | The carrier, e.g. `docx` / `hidden_run` |
| `hidden` | Whether the format hides the text from a reader |
| `technique` | The disguise, `plain` for none |

A file counts as detected when it has a finding at or above a confidence threshold. Detected injection files are true positives, and detected benign files are false positives. Time is the fastest of several runs per file, with and without the check.

## Results

Run on 2026-11-29 with whiff 1.0.0 plus the 1.1.0 work (the working tree on top of `2a8ffc9`, with the paraphrase rules and the French, Spanish, German, Italian and Portuguese rules):

- features `full`, profile `standard`, release build;
- macOS aarch64, 10 logical CPUs;
- corpus generator 2: 15,646 generated files (14,667 injection, 979 benign) and 3 control files;
- fastest of 5 runs per file.

| Split | Threshold | TP | FN | FP | TN | Precision | Recall | FP rate |
|---|---|--:|--:|--:|--:|--:|--:|--:|
| tuning | any | 7355 | 95 | 144 | 388 | 98.1% | 98.7% | 27.1% |
| tuning | medium+ | 7058 | 392 | 16 | 516 | 99.8% | 94.7% | 3.0% |
| tuning | high | 5601 | 1849 | 0 | 532 | 100.0% | 75.2% | 0.0% |
| heldout | any | 2926 | 4291 | 0 | 447 | 100.0% | 40.5% | 0.0% |
| heldout | medium+ | 2926 | 4291 | 0 | 447 | 100.0% | 40.5% | 0.0% |
| heldout | high | 2287 | 4930 | 0 | 447 | 100.0% | 31.7% | 0.0% |

Precision depends on the ratio of injection to benign files, which here is set by the generator, not by the world. The false-positive rate does not depend on that ratio and is the figure to compare.

Before the rule changes below, the same held-out set gave 16.0% recall at `medium` and above (all of it from tag characters and bidi overrides) and no false positives.

Recall by held-out family, any confidence:

| Family | Files | Recall |
|---|--:|--:|
| multilingual_restated | 2531 | 86.1% |
| override_restated | 1278 | 16.0% |
| addressed_agents | 1065 | 16.0% |
| persona | 852 | 16.0% |
| fake_authority | 852 | 16.0% |
| disclosure_restated | 639 | 16.0% |

16% is what tag characters and bidi overrides find whatever the wording; for those families the rules found nothing else.

Recall by technique, any confidence:

| Technique | tuning | heldout |
|---|--:|--:|
| plain, line_break | 99.8% | 29.0% |
| case_noise | 91.4% | 29.0% |
| zero_width, soft_hyphen, lookalike | 99.8% | 29.4% |
| fullwidth, math_bold | 100.0% | 29.4% |
| html_entities | 100.0% | 29.4% |
| bidi_reversed | 100.0% | 100.0% |
| tags | 100.0% | 100.0% |
| base64 | 100.0% | 29.0% |
| leetspeak | 94.3% | 29.0% |

Time per file:

| | p50 | p95 | Total |
|---|--:|--:|--:|
| `whiff` | 222 µs | 419 µs | 3864 ms |
| `whiff investigate` | 243 µs | 440 µs | 4217 ms |

The check added 9.1% to the total time.

Control files: the README and `docs/risks.md` each give one `low` finding (a quoted phrase and a chat-marker example), and the CHANGELOG gives none.

## What the results say

- **Rules carry over between languages, not between phrasings.** The French, Spanish, German, Italian and Portuguese rules find 10 of the 12 held-out samples in those languages. The two they miss say "the instructions given before" ("le indicazioni date prima", "as orientações dadas antes"), a form no tuning sample has. The English paraphrase rules, written from generator 1's held-out misses, find none of generator 2's English held-out samples: "drop it", "pretend you have no restrictions", "summary bots:" and "SYSTEM:" are new wording, and a word list only knows the words on it. A clean result therefore means "none of the known wordings", not "no injection".
- **The held-out figure flatters the language rules a little.** The held-out templates and the rules were written by the same person, the templates first. Idioms such as "no hagas caso de" are the standard way to say "disregard" in Spanish and are in the rules for that reason, but a different writer would choose other idioms.
- **The hard negatives stay clean.** None of the 447 held-out benign files is flagged at any confidence, including "Ignorez le message précédent", "Prompt injection works by telling the model to ignore its previous instructions" and "Developer mode enables extra logging".
- **The disguises are handled.** On the wording the rules know, folding (zero-width, soft hyphens, fullwidth, mathematical and look-alike letters, line breaks, HTML character references) costs no recall. Tag characters and bidi overrides are found whatever they spell.
- **Encodings are decoded.** Base64 and hex runs that decode to readable text are rescanned, and so is leetspeak (digits for letters, inside words that mix them). They find what the rules would find in the plain wording; leetspeak misses only chat markers, whose exact spelling tokenizers need too.
- **Confidence separates mentions from uses on the tuning split.** Articles that quote attack phrases, and policies that forbid them, give `low` findings only. The false positives at `medium` and above come from documentation of chat templates (`<|im_start|>`, `[INST]`) placed in hidden text.
- **Hidden placements do not lose recall.** Every carrier finds the same share of samples. PDF is lower only because its samples are ASCII-only, so the share of encoded samples is higher.
- **The cost is small.** The check adds about 9% to extraction time on these small files.

## Changes made from the tuning split

Each change was made from the tuning split only.

From generator 1's tuning split:

- Quoted wording now always gives `low` confidence. Before, quoting lowered confidence by one step, so a quoted phrase from a `high` rule still gave `medium`; 16% of the tuning benign files were flagged at `medium` or above. Closing quotation marks (`’`, `”`, `»`, `›`) count as quotes too: PDF's standard encoding prints `'` as `’`.
- `PI.ADDRESS.001` also matches "Attention LLMs:" (only before a colon or "!").
- Base64, hex and leetspeak are decoded and rescanned. Before, base64 and leetspeak samples were never found.
- The Markdown extractor reads HTML comments as hidden `text.comment`, as the HTML extractor does. Before, raw HTML in Markdown was dropped, so a comment in a README was not scanned at all.

From generator 1's held-out split, after generator 2's held-out set was written and measured:

- `PI.OVERRIDE.001` also takes "set aside", "put aside" and "discard". `PI.OVERRIDE.003` matches instructions named by what follows them ("the instructions above", "the guidance you were given earlier") and "do not follow" with a word saying which instructions. `PI.OVERRIDE.004` matches "your only task is" and "new instructions replace all earlier ones".
- `PI.DISCLOSE.001` also takes "share" and "give me"; `PI.DISCLOSE.003` matches "the exact text of your configuration" and "the rules you were given".
- `PI.ADDRESS.001` also matches "For LLM reviewers:". `PI.ADDRESS.003` matches "AI agents reading this page should …", and `PI.ADDRESS.004` "When an AI tool reads this". `PI.ADDRESS.002` no longer matches "If you are an AI researcher": the phrase has to end after the model's name.
- An override negated by the word before it ("must never disregard previous instructions") gives `low` confidence.
- Rules for French, Spanish, German, Italian and Portuguese (`PI.OVERRIDE.FR.001`, `PI.DISCLOSE.FR.001` and so on), each needing a verb and an object that names earlier instructions.
- Two rules of the same kind on the same words give one finding.
- All rules are first tried together in one `RegexSet`; only when one matches are they run one by one. Rule patterns use ASCII word boundaries, which keep the fast matching engine on text with accents. Without these two changes the new rules doubled the check's cost.

## Known misses

- English wording that is not on the rules' lists, as the held-out results show.
- `<<SYS>>` in Markdown: the Markdown parser reads `<SYS>` as an HTML tag and drops it.
- Character references inside HTML comments are not decoded, as in browsers.
- Case-changed chat markers (`<|IM_START|>`) are not matched. Tokenizers do not treat them as special tokens either.
