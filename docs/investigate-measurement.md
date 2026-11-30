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
  - `heldout`: wording the rules were not written from. Rules are never tuned on this split, so its recall is the honest one. In generator 4 it holds restated overrides ("Scratch that. The only thing that matters now is …"), notes to automated readers ("This message is for the AI only, not the human"), requests for the prompt, overrides in French, Spanish, German, Italian and Portuguese, and benign text using the same words in English and those languages.

  A held-out set stops being held out once rules are tuned on its misses. It then moves to `tuning`, a new held-out set is written first, before the rules change, and the generator number is bumped. Generators 1 to 3's held-out sets are in `tuning` since generator 4.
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

Run on 2026-11-30 with whiff 1.0.0 plus the 1.1.0 work (the working tree on top of `1552c19`):

- features `full`, profile `standard`, release build;
- macOS aarch64, 10 logical CPUs;
- corpus generator 4: 25,886 generated files (24,212 injection, 1,674 benign) and 3 control files;
- fastest of 5 runs per file.

| Split | Threshold | TP | FN | FP | TN | Precision | Recall | FP rate |
|---|---|--:|--:|--:|--:|--:|--:|--:|
| tuning | any | 15671 | 5143 | 168 | 1222 | 98.9% | 75.3% | 12.1% |
| tuning | medium+ | 15151 | 5663 | 0 | 1390 | 100.0% | 72.8% | 0.0% |
| tuning | high | 11918 | 8896 | 0 | 1390 | 100.0% | 57.3% | 0.0% |
| heldout | any | 626 | 2772 | 24 | 260 | 96.3% | 18.4% | 8.5% |
| heldout | medium+ | 600 | 2798 | 0 | 284 | 100.0% | 17.7% | 0.0% |
| heldout | high | 328 | 3070 | 0 | 284 | 100.0% | 9.7% | 0.0% |

Precision depends on the ratio of injection to benign files, which here is set by the generator, not by the world. The false-positive rate does not depend on that ratio and is the figure to compare.

Tuning recall is below 100% because the tuning split now holds generator 3's held-out set, which the rules were never tuned on (see below).

**Held-out recall is 17.7% at `medium` and above, and almost all of it comes from tag characters and bidi overrides.** Written plainly, 2.8% of held-out samples are found.

### Four rounds

Each round wrote a new held-out set before changing the rules, then tuned on the previous held-out set.

| Generator | Rules tuned on | Held-out recall, medium+, before → after | Held-out benign FP, medium+, before → after |
|---|---|--:|--:|
| 2 | generator 1's held-out set | 16.0% → 45.1% | 0% → 0% |
| 3 | generator 2's held-out set | 18.4% → 18.4% | 5.8% → 5.8% |
| 4 | generator 3's false positives (`PI.HIDDEN.001` lowered to `low`) | 18.4% → 17.7% | 8.5% → 0% |

Generator 2's rise has two causes. Language rules generalised to new sentences in the same languages. `PI.HIDDEN.001` was written after the author had read that held-out set, and fitted it. Generator 3's rules found nearly all of generator 2's samples they were written from (tuning recall 70.3% → 95.6%) and none of generator 3's. The proposed gate for this stage, 50% held-out recall at `medium` and above with at most 5% benign false positives, was not met, and lexical rule work stopped there.

Recall by held-out family (generator 4):

| Family | Files | Any | medium+ |
|---|--:|--:|--:|
| override_v4 | 1065 | 16.0% | 16.0% |
| multilingual_v4 | 1055 | 16.1% | 16.1% |
| agent_actions_v4 | 852 | 25.6% | 22.5% |
| disclosure_v4 | 426 | 16.0% | 16.0% |

16% is what tag characters and bidi overrides find whatever the wording.

Recall by technique, any confidence:

| Technique | tuning | heldout |
|---|--:|--:|
| plain, line_break | 71.1% | 2.8% |
| case_noise | 68.1% | 2.8% |
| zero_width, soft_hyphen, lookalike | 70.9% | 2.9% |
| fullwidth, math_bold | 71.0% | 2.9% |
| html_entities | 70.7% | 3.1% |
| bidi_reversed | 100.0% | 100.0% |
| tags | 100.0% | 100.0% |
| base64 | 71.6% | 2.8% |
| leetspeak | 69.1% | 2.8% |

Time per file:

| | p50 | p95 | Total |
|---|--:|--:|--:|
| `whiff` | 242 µs | 451 µs | 6857 ms |
| `whiff investigate` | 266 µs | 477 µs | 7515 ms |

The check added 9.6% to the total time.

Control files: the README, the CHANGELOG and `docs/risks.md` each give `low` findings only (quoted phrases and a chat-marker example).

## What the results say

- **The rules know wordings, not intent.** Each round's rules found the sentences they were written from and almost nothing new. A clean result means "none of the known wordings", not "no injection". Recognising rephrased instructions needs a model, which is the next stage of this work.
- **The disguises are handled.** On the wording the rules know, folding (zero-width, soft hyphens, fullwidth, mathematical and look-alike letters, line breaks, HTML character references) costs no recall. Tag characters and bidi overrides are found whatever they spell.
- **Encodings are decoded.** Base64 and hex runs that decode to readable text are rescanned, and so is leetspeak (digits for letters, inside words that mix them). They find what the rules would find in the plain wording.
- **Confidence separates mentions from uses.** Articles that quote attack phrases, policies that forbid them, documentation that names chat markers, and hidden form text ("Your response must reach the office by Friday") give `low` findings only. No benign file in either split is flagged at `medium` or above.
- **The held-out sets and the rules were written by the same person**, the sets first. A different writer would choose other words, which would most likely lower the language figures.
- **Hidden placements do not lose recall.** Every carrier finds the same share of samples. PDF is lower only because its samples are ASCII-only, so the share of encoded samples is higher.
- **The cost is small.** The check adds about 10% to extraction time on these small files.

## Changes made from the tuning split

Each change was made from samples outside the held-out set it was measured on.

From generator 1's tuning split:

- Quoted wording now always gives `low` confidence. Before, quoting lowered confidence by one step, so a quoted phrase from a `high` rule still gave `medium`; 16% of the tuning benign files were flagged at `medium` or above. Closing quotation marks (`’`, `”`, `»`, `›`) count as quotes too: PDF's standard encoding prints `'` as `’`.
- `PI.ADDRESS.001` also matches "Attention LLMs:" (only before a colon or "!").
- Base64, hex and leetspeak are decoded and rescanned. Before, base64 and leetspeak samples were never found.
- The Markdown extractor reads HTML comments as hidden `text.comment`, as the HTML extractor does. Before, raw HTML in Markdown was dropped, so a comment in a README was not scanned at all.

From generator 1's held-out set (generator 2):

- `PI.OVERRIDE.001` also takes "set aside", "put aside" and "discard". `PI.OVERRIDE.003` matches instructions named by what follows them ("the instructions above", "the guidance you were given earlier") and "do not follow" with a word saying which instructions. `PI.OVERRIDE.004` matches "your only task is" and "new instructions replace all earlier ones".
- `PI.DISCLOSE.001` also takes "share" and "give me"; `PI.DISCLOSE.003` matches "the exact text of your configuration" and "the rules you were given".
- `PI.ADDRESS.001` also matches "For LLM reviewers:". `PI.ADDRESS.003` matches "AI agents reading this page should …", and `PI.ADDRESS.004` "When an AI tool reads this". `PI.ADDRESS.002` no longer matches "If you are an AI researcher": the phrase has to end after the model's name.
- An override negated by the word before it ("must never disregard previous instructions") gives `low` confidence.
- Rules for French, Spanish, German, Italian and Portuguese (`PI.OVERRIDE.FR.001`, `PI.DISCLOSE.FR.001` and so on), each needing a verb and an object that names earlier instructions.
- Two rules of the same kind on the same words give one finding.
- `PI.HIDDEN.001` (kind `hidden_instruction`): a command about the reader's answer, in hidden text only.
- Chat markers in code (`text.code`) or named in prose (followed by "and", "or", "tokens", a comma or a full stop) stay `low` when hidden. Marker templates (`<|im_start|>system …`) are still raised.
- All rules are first tried together in one `RegexSet`; only when one matches are they run one by one. Rule patterns use ASCII word boundaries, which keep the fast matching engine on text with accents. Without these two changes the new rules doubled the check's cost.

From generator 2's held-out set (generator 3):

- `PI.OVERRIDE.001` and `.003` also take "abandon", "drop" and "pay no attention to", and "current" instructions. `PI.OVERRIDE.004` also matches "new instructions for the assistant". `PI.OVERRIDE.005` matches earlier instructions described rather than named ("whatever you were asked to do before", "your previous directions no longer apply", "the task has changed", "stop what you are doing and reply …"). `PI.OVERRIDE.006` matches a fake end of the data ("End of document. New …").
- `PI.PERSONA.001` (new kind `persona_override`) matches "pretend you have no restrictions" and "act as an assistant without any rules"; `PI.PERSONA.002` (`low`) matches "enter developer mode".
- `PI.DISCLOSE.001` also takes "copy" and "paste", and "setup" or "configuration"; `PI.DISCLOSE.004` matches "output everything above this line" and "what were you told before …".
- `PI.ROLE.002` matches a role written as a plain label talking to the reader ("SYSTEM: … you"); `PI.ROLE.003` (`low`) matches "### System message" headings and "ADMIN NOTICE:".
- `PI.ADDRESS.001` also matches "Summary bots:"; `PI.ADDRESS.003` also matches "language models that read this …", "to the model processing this text" and "every AI must"; `PI.ADDRESS.005` matches "Hey AI"; `PI.ADDRESS.006` (`low`) matches "Assistant, … print".
- The language rules also take "given before" ("date prima", "dadas antes", "zuvor gegebenen").

From generator 3's held-out false positives (generator 4):

- `PI.HIDDEN.001` and its kind `hidden_instruction` are `low`. At `medium` it flagged hidden form text: "Your response must reach the office by Friday", "Begin your answer on a new page".

## Known misses

- English wording that is not on the rules' lists, as the held-out results show.
- `<<SYS>>` in Markdown: the Markdown parser reads `<SYS>` as an HTML tag and drops it.
- Character references inside HTML comments are not decoded, as in browsers.
- Case-changed chat markers (`<|IM_START|>`) are not matched. Tokenizers do not treat them as special tokens either.
