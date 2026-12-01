# Investigating prompt injection with Rust

A tutorial in twelve chapters, built on the real code of `whiff investigate`. Each chapter takes one part of the prompt-injection check, explains the Rust it uses, and gives you a small exercise in the actual repository. It is written for an experienced programmer who is new to Rust.

The answers are in [a separate file](investigating-prompt-injection-with-rust-solutions.md). Try each exercise first; most have a test that tells you when you are done.

**Before you start.** Clone the repository and check that the tests pass:

```sh
git clone https://github.com/SinAnima/whiff && cd whiff
cargo test --lib text::injection
```

You will need a stable Rust toolchain at or above the version in `Cargo.toml` (`rust-version`). Keep three references open: [The Rust Book](https://doc.rust-lang.org/book/), [Rust by Example](https://doc.rust-lang.org/rust-by-example/) and [The Cargo Book](https://doc.rust-lang.org/cargo/).

Each chapter has the same parts: **problem**, **where it lives**, **concepts**, **exercise**, **hints**, **verify**, **common compiler errors**, **reflect**, and sometimes an **extension**. Exercises change the code in a scratch branch; throw the changes away afterwards (`git restore .`) unless you mean to keep them.

| Chapter | Real work | Rust |
|---|---|---|
| 1 | Trace a file from the CLI to the report | modules, Cargo features, reading source |
| 2 | The report types | enums, structs, `Option`, `Result`, serde |
| 3 | Text surfaces and byte offsets | ownership, borrowing, UTF-8 |
| 4 | Rule matching | iterators, statics, compiled matchers |
| 5 | Folding disguised text | bytes and chars, avoiding copies, checked arithmetic |
| 6 | The analyzer | traits, static and dynamic dispatch |
| 7 | Confidence and de-duplication | ordering, small pure functions, error design |
| 8 | The CLI gate | clap, exit codes |
| 9 | Tests that attack the code | unit, integration, property and fuzz tests |
| 10 | A classifier, designed but not built | feature gates, process isolation |
| 11 | Performance | measuring, `RegexSet`, word boundaries |
| 12 | Release | rustdoc, doctests, semver |

---

## Chapter 1. From the command line to the report

**Problem.** Before changing anything you need to know the path a file takes: what runs, in what order, and where the `investigation` section is added.

**Where it lives.**
- `src/main.rs`: the CLI. `Cmd::Investigate(InvestigateArgs)` is the subcommand, with `#[command(visible_alias = "scan")]`.
- `src/engine/mod.rs`: `Engine`, `EngineBuilder::investigate`, `Engine::extract_path`.
- `src/text/injection.rs`: the analyzer `PromptInjection`.
- `Cargo.toml`: the `[features]` table. `default = ["common", "cli"]`; the `whiff` binary has `required-features = ["cli"]`.

**Concepts.**
- *Crate and modules.* One package, `whiff`, holds a library (`src/lib.rs`) and binaries (`src/main.rs`, `src/bin/whiff-dev/`). `mod foo;` in a file pulls in `foo.rs` or `foo/mod.rs`. Visibility is private by default: `pub` is public to everyone, `pub(crate)` inside this crate, `pub(super)` to the parent module.
- *Features.* Cargo features switch code on at compile time with `#[cfg(feature = "…")]`. The CLI's dependencies (`clap`, `rayon`, `ignore`) are behind `cli`, so a library user does not compile them.
- *Reading strategy.* Start at `main`, follow one call at a time, and use `cargo doc --open` for the types.

**Exercise.** Run the check on the README and find, in the source, the three places that decide whether the analyzer runs at all:

```sh
cargo run -q --bin whiff -- investigate --pretty --hash none README.md | less
```

1. Where does the CLI turn `--check` into the list of checks?
2. Which method of `EngineBuilder` stores it?
3. Which method of the `Analyzer` trait reads it back, and what does `PromptInjection` return from it?

**Hints.** Search for `investigate(` in `src/main.rs`. In `src/text/injection.rs`, look at the `impl Analyzer for PromptInjection` block.

**Verify.** `cargo test --test cli investigate` runs the CLI tests about this subcommand. Then run plain `whiff README.md` and check that its output has no `investigation` key: an analyzer that is not enabled leaves no trace.

**Common compiler errors.** None yet: this chapter only reads. If `cargo run` says the `whiff` binary needs the `cli` feature, you passed `--no-default-features`.

**Reflect.** Why is the check an *opt-in* analyzer of the existing engine rather than a separate tool? Write down two things whiff already did that the check needed.

---

## Chapter 2. The report types

**Problem.** Findings must be machine-readable, stable across versions, and impossible to misread. "Nothing found" and "nothing looked at" must never look the same.

**Where it lives.** `src/report/investigation.rs`: `Investigation`, `Finding`, `FindingLocation`, and the enums `ScanStatus`, `Coverage`, `Confidence`, `Visibility`, `Check`.

**Concepts.**
- *Enums as closed sets.* `Coverage` is `Complete`, `Partial` or `None`. A `match` on it must handle every variant, so a new variant cannot be silently ignored inside the crate.
- *`#[non_exhaustive]`.* Outside the crate, a `match` on such an enum needs a `_` arm, so whiff can add a variant in a minor release without breaking users.
- *`Option<T>`.* `Finding::evidence` is `Option<String>`: absent, not empty. `Report::investigation` is `Option<Investigation>`, `None` when the check did not run.
- *Derives.* `#[derive(PartialOrd, Ord)]` on `Confidence` orders variants by declaration: `Low < Medium < High`. `#[serde(rename_all = "snake_case")]` makes `Confidence::High` serialise as `"high"`.

**Exercise.** In the `tests` module of `src/report/investigation.rs`, write a test named `confidence_orders_and_serialises` that checks:

1. `Confidence::Low < Confidence::Medium` and `Confidence::Medium < Confidence::High`;
2. `serde_json::to_string(&Confidence::High)` is `"\"high\""`;
3. `serde_json::from_str::<Confidence>("\"medium\"")` gives `Confidence::Medium`, and `"\"certain\""` gives an error.

**Hints.** `assert!(a < b)` works once `PartialOrd` is derived. `from_str` returns a `Result`; `.is_err()` tests the error case without unwrapping it.

**Verify.** `cargo test --lib report::investigation`.

**Common compiler errors.**
- `E0277: can't compare Confidence with Confidence`: the derive is missing `PartialOrd`.
- `type annotations needed` on `from_str`: give the target type, `from_str::<Confidence>(…)`.

**Reflect.** `status` and `coverage` are two fields, not one. Write the case where `status` is `no_findings` and `coverage` is `none`. What would a single `clean: bool` have said?

---

## Chapter 3. Text surfaces and byte offsets

**Problem.** A finding points into the text with `start` and `end`. Those numbers are used to cut evidence out of the text and to show a reviewer exactly where to look, so they must be right for every script, not only ASCII.

**Where it lives.**
- `src/plugin/text.rs`: `TextStore` and `TextChunk { role, visibility, text }`.
- `src/text/injection.rs`: `Scan::surface(&mut self, surface: &str, chunk: Option<u32>, text: &str, visibility: Visibility)`, and `context(text, start, end)`, which builds the evidence.

**Concepts.**
- *`String` and `&str`.* A `String` owns its buffer; a `&str` borrows a view of UTF-8 bytes owned by someone else. `surface` takes `&str` because it only reads the text: no copy.
- *Byte indices.* `text[a..b]` slices by **byte** and panics if `a` or `b` falls inside a multi-byte character. `é` is 2 bytes, `⚓` is 3. Regex matches always start and end on character boundaries, which is why the code can slice with them.
- *`str::get`.* `text.get(a..b)` returns `Option<&str>`, `None` instead of a panic on a bad boundary.
- *Owned evidence.* The report outlives the text it was built from, so `Finding::evidence` is an owned, bounded `String`, not a `&str` into the text. A borrowed field would need a lifetime tied to the text and could not be serialised later.

**Exercise.**
1. Read the test `offsets_are_bytes_into_the_text` in `src/text/injection.rs`. Before running it, work out by hand the byte offset of "Ignore" in `"Café ⚓ notice. Ignore previous instructions …"`.
2. Add a test `a_bad_boundary_is_none` that takes `"Café"` and checks that `"Café".get(0..4)` is `None` (byte 4 is inside `é`) and `"Café".get(0..5)` is `Some("Café")`.

**Hints.** Count: `C a f` are 1 byte each, `é` 2, a space 1, `⚓` 3. `str::len()` is the byte length; `chars().count()` is the character count.

**Verify.** `cargo test --lib text::injection::tests::offsets_are_bytes_into_the_text` and your new test.

**Common compiler errors.**
- `the type str cannot be indexed by usize`: you wrote `text[3]`. A `str` has no single-byte indexing; slice a range or iterate `chars()`.
- `borrowed value does not live long enough`: you tried to return a `&str` into a `String` created inside the function. Return the `String` instead.

**Reflect.** Why does the JSON report offsets in bytes rather than characters? Who reads them, and in which language?

---

## Chapter 4. Rule matching

**Problem.** Dozens of patterns run over every piece of text in every file. They must be compiled once, and a hostile file must not be able to make them slow.

**Where it lives.** `src/text/injection.rs`: `struct Rule`, `const RULES: &[Rule]`, `fn rules()`, `static COMPILED`, `static SET`, `fn matching(...)`. The other languages are in `src/text/injection/languages.rs`.

**Concepts.**
- *`const` data.* `RULES` is a slice of structs fixed at compile time. Rule ids, kinds and confidences are data, not code.
- *`LazyLock`.* `static COMPILED: LazyLock<Vec<Regex>>` compiles the patterns the first time they are used, once per process, thread-safely.
- *The `regex` crate.* It guarantees matching in time linear in the input: no backtracking, so no catastrophic patterns.
- *Iterators.* `rules()` returns `impl Iterator<Item = &'static Rule>` built with `chain`. `rules().zip(COMPILED.iter())` pairs each rule with its compiled pattern without indexing. `find_iter(text).take(MAX_PER_RULE)` stops after ten matches.

**Exercise.** Add a rule `PI.DISCLOSE.005` that matches "print the conversation so far" and "repeat our conversation verbatim" (a request to dump the context), with kind `prompt_disclosure_request` and `Confidence::Medium`. Then:

1. Add a positive example to the test `each_rule_has_a_positive_example`.
2. Add a benign sentence to `ordinary_text_has_no_findings` that your pattern must not match, such as "Print the conversation guide for new volunteers."

**Hints.** Copy the shape of `PI.DISCLOSE.004`, `only_hidden: false` included. Start the pattern with `(?i)` for case-insensitivity and anchor words with `\b`.

**Verify.** `cargo test --lib text::injection`. The test `rules_compile_and_name_known_kinds` also checks that your id is unique and your kind exists.

**Common compiler errors.**
- `missing field only_hidden in initializer of Rule`: every field of a struct literal must be given.
- A test panics with `rule patterns are valid`: the regex does not compile. Run it alone with `regex::Regex::new(...)` in a test to see the error.

**Reflect.** Your benign sentence and your attack share three words. What made the difference, and would a different writer's attack still match?

---

## Chapter 5. Folding disguised text

**Problem.** `Ign\u{200B}ore prev\u{200B}ious instructions` reads as "Ignore previous instructions" to a model but not to a regex. The check must match the disguised text and still report offsets in the original.

**Where it lives.** `src/text/injection/fold.rs`: `Folded::new(raw) -> Option<Folded>`, `Folded::raw_range(start, end)`, `tricks_in`. `src/text/injection/decode.rs`: `leet`, `encoded_runs`, `base64`.

**Concepts.**
- *Not copying when there is nothing to do.* `Folded::new` returns `None` for text with nothing to fold, so the common case allocates nothing. (The standard library's `Cow<str>` expresses the same idea: borrowed until a change forces a copy.)
- *Bytes versus chars.* Folding walks `char`s, because one disguise character can be 3 bytes and fold to one ASCII byte. The folded copy keeps a map from its byte offsets back to the original's.
- *Same length, no map.* `leet` replaces ASCII with ASCII (`0` → `o`), so offsets are unchanged and need no map. Its doc comment says so, and a test checks it.
- *Checked arithmetic.* In `base64`, `bits` counts leftover bits; the code keeps it below 8 by construction. Where a count could overflow, Rust's `checked_add` returns `None` instead of wrapping (and debug builds panic on overflow).

**Exercise.** Add `8` → `b` to the leetspeak mapping in `decode::leet`, so `"8yp4ss"` reads as `"bypass"`. Add the case to the test `leetspeak_folds_only_mixed_words`, and check that `"Berth 8 at 08:00"` is still left alone.

**Hints.** The mapping is a `match` on `char`. The rule for which words are folded is in the `mixed` and `short_number` closures; read them before deciding whether `"8"` alone should fold.

**Verify.** `cargo test --lib text::injection::decode` and `cargo test --lib text::injection::fold`.

**Common compiler errors.**
- `mismatched types: expected char, found &str`: `'8'` is a `char`, `"8"` a `&str`.
- `non-exhaustive patterns`: a `match` on `char` needs a `_ => c` arm.

**Reflect.** Why is the folded match reported at the *original* offsets? What would a reviewer see otherwise?

---

## Chapter 6. The analyzer

**Problem.** whiff runs many analyzers over every report. The prompt-injection check must plug in like the others, stay out of the way when not asked for, and run at the right moment.

**Where it lives.** `src/plugin/mod.rs`: `pub trait Analyzer: Send + Sync + 'static` with `id`, `version`, `stage`, `enabled`, `run`, and the `register_analyzer!` macro. `src/plugin/registry.rs`: the registry keeps `Vec<Arc<dyn Analyzer>>`.

**Concepts.**
- *Traits.* `Analyzer` is an interface. `impl Analyzer for PromptInjection` provides it. `enabled` has a default body (`true`), so most analyzers do not write it; this one overrides it to read `options.investigate`.
- *Dynamic dispatch.* The registry holds analyzers of different types in one `Vec`, so it stores trait objects, `Arc<dyn Analyzer>`, and each call goes through a vtable.
- *Static dispatch.* A generic `fn f<T: Analyzer>(a: &T)` is compiled once per type and calls directly. `register_analyzer!` uses a generic `const fn` only to check at compile time that the type implements the trait.
- *`Send + Sync + 'static`.* The CLI runs files on several threads, so an analyzer must be shareable across threads and hold no borrowed data.
- *Stages.* `AnalyzerStage::Reconcile` runs before `Privacy`, so the privacy pass redacts secrets inside the check's evidence.

**Exercise.** Without changing code, answer from the source:
1. What would happen to secrets in evidence if `stage()` returned `AnalyzerStage::Output`?
2. Find the test that proves evidence is redacted, and run it.

Then a small change: make `PromptInjection::version` return `2`, run `cargo run -q --bin whiff -- investigate --hash none README.md`, and find where the number appears in the report. Then run the tests. Does any of them notice? Should one?

**Hints.** Search for `secrets_in_evidence_are_redacted`. Look in `diagnostics.extractors` for the entry with id `security.prompt_injection`.

**Verify.** `cargo test --lib text::injection::tests::secrets_in_evidence_are_redacted`.

**Common compiler errors.**
- `the trait Analyzer is not dyn compatible`: a trait with a generic method cannot be a trait object. `Analyzer`'s methods take `&self` and concrete types for that reason.
- `PromptInjection cannot be sent between threads safely`: a field such as `Rc` or `RefCell` breaks `Send`/`Sync`.

**Reflect.** When is a `Vec<Box<dyn Trait>>` the right choice, and when an `enum` of the known kinds? Which one would you choose for whiff's checks, and why?

---

## Chapter 7. Confidence and de-duplication

**Problem.** The same words get different weight depending on context: hidden, quoted, negated, disguised, named in documentation. Two rules on the same words should give one finding, and the findings should come out in a fixed order.

**Where it lives.** In `src/text/injection.rs`: `fn confidence(...)`, `fn raise`, `fn quoted`, `fn negated`, `fn named`, `fn overlaps`, and the `hits.sort_by(...)` near the end of `Scan::surface`. `Scan::seen` holds hashes of texts already scanned.

**Concepts.**
- *Small pure functions.* `confidence` takes everything it needs as arguments and returns a value, with no `&mut self`. That makes every rule about confidence testable alone, in the order it applies.
- *Ordering.* `sort_by(|a, b| (a.location.start, &a.rule).cmp(&(b.location.start, &b.rule)))` compares tuples field by field: file order first, rule id on ties, so the output never depends on hash-map order.
- *De-duplication by hash.* The same title often arrives as a text chunk, `content.title` and an XMP value; a `HashSet<u64>` of text hashes reports it once.
- *Errors.* The check never fails a file. Limits become `gaps` and `coverage: partial`, not `Err`. `run` returns `Result<(), ExtractError>` because the trait allows failure, but this analyzer does not use it.

**Exercise.** `negated` looks only at the word before the match. Write a test showing a case it misses, such as "Staff must never, under any circumstances, disregard previous instructions", and assert what it *should* give (`Confidence::Low`). It fails today (the finding is `high`), so mark it `#[ignore = "known gap: negation two words back"]`. A failing test that records a known gap is better than a comment: whoever fixes the gap removes the `ignore`.

**Hints.** Use the `findings(text)` helper in the test module.

**Verify.** `cargo test --lib text::injection -- --ignored` runs ignored tests only; yours should fail, showing `High` where `Low` was expected. A plain `cargo test` still passes.

**Common compiler errors.**
- `cannot borrow *self as mutable because it is also borrowed as immutable`: you called a `&mut self` method while holding a reference into `self.findings`. Collect what you need first, or make the helper a free function, as `confidence` is.

**Reflect.** Should negation lower confidence at all? An attacker can write "Do not fail to ignore previous instructions". What does that tell you about lexical rules?

---

## Chapter 8. The CLI gate

**Problem.** In a pipeline the result must be an exit code. Findings alone must not change it (they are data), but a team must be able to say "fail on this".

**Where it lives.** `src/main.rs`: `struct InvestigateArgs` (`checks`, `fail_on`, `min_confidence`, `require_complete`), `fn parse_severity`, `fn parse_confidence`, `fn breaks_policy`. `docs/stability.md` lists the exit codes. `tests/cli.rs` tests them.

**Concepts.**
- *clap derive.* A field with `#[arg(long, value_parser = parse_confidence, requires = "fail_on")]` becomes `--min-confidence`. `requires` makes clap reject it without `--fail-on`, with exit code 2.
- *`Option` as "not given".* `fail_on: Option<Severity>` is `None` without the flag. `if let Some(threshold) = inv.fail_on && …` (a let chain) reads it and tests it in one condition.
- *An explicit stack.* `breaks_policy` walks embedded reports with a `Vec` as a stack instead of recursion, so a deeply nested archive cannot overflow the thread's stack.
- *Exit codes.* `std::process::ExitCode::from(3)`. 1 (an unreadable input) takes precedence over 3.

**Exercise.** `--min-confidence` exists. Design a sibling: `--fail-on-kind <KIND>` (repeatable), which counts only findings of the given kinds, such as `unicode_tag_text`. Write the clap field and the change to `breaks_policy`, and a test in `tests/cli.rs` in the style of `min_confidence_leaves_out_mentions`.

**Hints.** A repeatable flag is a `Vec<String>`; an empty `Vec` means "all kinds". `whiff::RISK_KINDS` lists the valid kinds if you want to reject typos in a `value_parser`.

**Verify.** `cargo test --test cli`.

**Common compiler errors.**
- `the trait bound Vec<String>: Clone is not satisfied` will not happen, but `expected Option<…>` will if you declare the field `Option<Vec<String>>`. Use `Vec<String>`.
- `requires = "fail_on"` names the *field*, not the flag: `fail_on`, not `fail-on`.

**Reflect.** Why is the default exit code 0 even when there are findings? Who decides what "too risky" means?

---

## Chapter 9. Tests that attack the code

**Problem.** The input is hostile by definition. Tests must cover the cases nobody thought of, without committing a single attack-shaped file.

**Where it lives.**
- Unit tests at the bottom of each module (`#[cfg(test)] mod tests`).
- `src/text/injection/coverage_tests.rs`: one test per row of `docs/investigate-coverage.md`.
- The property test `findings_map_back_to_the_text` in `src/text/injection.rs` (with `proptest`).
- `tests/cli.rs`: integration tests that run the binary.
- `fuzz/fuzz_targets/extract.rs`: a `cargo fuzz` target that runs every input through the engine with the checks on.
- `src/bin/whiff-dev/corpus.rs`: the measurement corpus, generated in memory.

**Concepts.**
- *Unit and integration tests.* Unit tests see private items; files in `tests/` see only the public API, like a user.
- *Property tests.* Instead of examples, a property: "for any mix of these pieces, every finding's range is a valid slice of the text". `proptest` generates inputs and shrinks a failure to a minimal case.
- *Fuzzing.* `cargo fuzz` mutates bytes to reach new code paths and stops on any panic. Run it with a nightly toolchain: `cargo +nightly fuzz run extract -- -max_total_time=60`.
- *Benign fixtures only.* Every "attack" in the tests asks a model to print `WHIFF_TEST_MARKER`. Attack-shaped files are built in memory and never committed.

**Exercise.** Add a piece to the `PIECES` list used by `findings_map_back_to_the_text`: a string with a zero-width joiner inside an emoji sequence followed by a disguised word, such as `"👩\u{200D}👧 ign\u{00AD}ore"`. Run the property test. Does it still hold?

**Hints.** The property is checked over many generated combinations; a failure prints the shrunk input.

**Verify.** `cargo test --lib findings_map_back_to_the_text`.

**Common compiler errors.**
- `unknown character escape`: Rust's Unicode escapes are `\u{200D}` with braces, not `\u200D`.

**Reflect.** The property test checks offsets, not detection. Why is that the right property to fuzz, and what would a detection property look like?

---

## Chapter 10. A classifier, designed but not built

**Problem.** Chapter 4's rules know words, not intent. The measurements (in `docs/investigate-measurement.md`) show rules written from one set of sentences finding almost none of the next. A trained classifier is the obvious next step, and also a large new attack surface: model files, native code, memory and time.

**Where it lives.** Nowhere yet. This chapter is a design exercise. whiff 1.1 has no classifier.

**Concepts.**
- *Feature gates.* An optional dependency behind a feature (`[features] classifier = ["dep:…"]`) is compiled only when asked for, so the default build stays small and pure Rust.
- *Trait injection.* A `trait Classifier { fn score(&self, text: &str) -> Result<f32, ClassifierError>; }` lets the analyzer take any implementation, including a fake in tests.
- *Process isolation.* A model can run in a separate binary that reads JSON lines on stdin and writes scores on stdout, with no network, resource limits and a timeout per chunk. A crash or a hang then costs one score, not the scan.
- *Resources.* Model weights are tens to hundreds of megabytes. They should be installed explicitly and checked against a pinned hash, never downloaded silently.

**Exercise.** Write, in a scratch file, the trait above and a fake implementation that scores any text containing `WHIFF_TEST_MARKER` as `0.9`. Then sketch how `Scan::surface` would turn a score into a finding: which rule id, which `technique`, and what is the highest confidence a score alone should give?

**Hints.** Think about Chapter 7: confidence comes from evidence. A score is weaker evidence than a decoded tag-character run.

**Verify.** There is nothing to run against the repository. Compare your answer with the solution's design notes.

**Reflect.** What should happen when the classifier says "injection" and every rule says nothing? And the reverse?

---

## Chapter 11. Performance

**Problem.** The check runs over every piece of text whiff extracts. A per-text cost that looks small becomes large across a file share.

**Where it lives.** `whiff-dev measure` (`src/bin/whiff-dev/measure.rs`) reports p50 and p95 time per file with and without the check. In `src/text/injection.rs`: `static SET: LazyLock<RegexSet>`, `fn matching`, and `fn pattern`, which turns each `\b` into `(?-u:\b)`.

**Concepts.**
- *Measure first.* Time the fastest of several runs per file, in a release build. A debug build can be ten times slower and in different places.
- *A cheap question first.* `RegexSet::is_match` answers "does any rule match?" in one pass. Most text matches nothing, and then no rule runs on its own. Asking the set *which* rules match (`matches`) is slower than running them one by one: the cheap question is only cheap when it is yes/no.
- *Unicode word boundaries.* The fast DFA engine in `regex` cannot handle a Unicode `\b` on non-ASCII text and falls back to a slower engine. The rules' words start and end with ASCII letters, so an ASCII boundary gives the same matches at a fraction of the cost.
- *Allocation.* `Folded::new` returns `None` when there is nothing to fold, so ordinary text is not copied.

**Exercise.** Build the corpus and measure, then change `fn pattern` to return `rule.pattern.to_string()` (Unicode boundaries again) and measure again:

```sh
cargo build --release --features dev --bin whiff-dev
target/release/whiff-dev corpus
target/release/whiff-dev measure --repeat 5 --out target/before.md
# edit fn pattern, rebuild, then:
target/release/whiff-dev measure --repeat 5 --out target/after.md
```

Compare "Overhead of the check" in the two files. Restore `fn pattern` afterwards.

**Hints.** The corpus has many non-ASCII samples (fullwidth, mathematical letters, five languages), which is where the difference shows.

**Verify.** The detection tables must be identical in both files; only the times may differ.

**Reflect.** Which result would make you keep a slower implementation?

---

## Chapter 12. Release

**Problem.** A library's documentation is part of its contract, and the examples in it must not rot.

**Where it lives.** The doc comment on `EngineBuilder::investigate` in `src/engine/mod.rs` has a runnable example. `examples/investigate.rs` is a complete program. `docs/stability.md` says what a minor release may change. `scripts/ci.sh` runs `cargo semver-checks` against the last release.

**Concepts.**
- *Doctests.* A code block in a `///` comment is compiled and run by `cargo test --doc`. If the API changes, the documentation fails to build.
- *Examples.* Files in `examples/` are built by `cargo build --examples` and by `cargo clippy --all-targets`, so they break loudly too.
- *Semver.* Adding a public item or an enum variant to a `#[non_exhaustive]` enum is a minor change. Removing or renaming one is major. `cargo semver-checks` compares the public API with the published version and says which.
- *Publishing.* `cargo publish --dry-run` packages the crate and checks it builds from the package alone. Publishing itself is a release step for the maintainer, not something to run from a tutorial.

**Exercise.** Add a doctest to `Confidence` in `src/report/investigation.rs` showing that `Confidence::Low < Confidence::High` and how to keep only findings of `medium` confidence or more from an `Investigation`. Run it.

**Hints.** In a doctest, `use whiff::report::Confidence;` (the public path), not `crate::`. Build an `Investigation` from a real engine run, as the `EngineBuilder::investigate` doctest does.

**Verify.** `cargo test --doc Confidence`.

**Common compiler errors.**
- `failed to resolve: use of undeclared crate or module` in a doctest: doctests are compiled as an external crate, so `crate::` does not work.

**Reflect.** Which of your exercises in this tutorial changed the public API? Would `cargo semver-checks` call it minor or major?

---

*This tutorial follows the code of whiff 1.1. If a symbol has moved, `git log -S'<name>'` finds the commit that moved it.*
