# Changelog

All notable changes to whiff are recorded here. The report format is
versioned separately (`whiff.schema`, currently `whiff/1`); additive changes
keep the schema version.

## Unreleased

## 1.1.0 — 2026-12-01

`whiff investigate` (alias `whiff scan`): a check for prompt injection in everything whiff extracts, including text a reader does not see. No breaking changes: plain `whiff` output is unchanged, and exit codes 0, 1 and 2 keep their meaning.

### Added

- `whiff investigate`, with `whiff scan` as an alias: everything `whiff` reports, plus a check for prompt injection, text written to steer a language model that later reads the file. Twenty-one rules look for instruction overrides (paraphrases such as "set aside the guidance you were given" included), requests to take on a persona without rules, requests for the system prompt, chat-template and plain-text role markers, and text addressed to an AI; ten more look for overrides and system-prompt requests in French, Spanish, German, Italian and Portuguese. Another decodes text hidden in invisible Unicode tag characters (emoji flags excepted), and another flags bidi override characters. An override that is quoted or negated ("staff must never disregard previous instructions") gives a `low` finding. A command about the reader's own answer ("your summary must …", "respond with …") is flagged as a `low` `hidden_instruction` when it is in text a reader does not see. Chat markers in code, or named in prose, give `low` findings even when hidden. Wording disguised with zero-width or bidi characters, soft hyphens, fullwidth, mathematical or Cyrillic and Greek look-alike letters is matched on a folded copy of the text and mapped back to the original bytes; so is leetspeak, and base64 and hex runs that decode to readable text are decoded and scanned. The finding lists the disguise in `evasion`. Persian, Hebrew, Arabic, Russian and Greek text and emoji sequences are not flagged. All extracted text, metadata values and embedded files are scanned.
- Hidden text, per format: HTML elements hidden by the `hidden` attribute or an inline style, and HTML comments; HTML comments in Markdown; Word hidden runs (`w:vanish`) and deleted revisions; text used only on hidden Excel sheets; hidden PowerPoint slides and their notes. Findings in it are marked `visibility: hidden` and get one step more confidence; hidden text alone raises the low risk `hidden_text` and is counted in `investigation.hidden_surfaces`. [docs/investigate-coverage.md](https://github.com/SinAnima/whiff/blob/main/docs/investigate-coverage.md) lists what is and is not covered, each row backed by a test.
- `format.docx.hidden_runs`: the number of hidden runs.
- `whiff-dev corpus` and `whiff-dev measure` (contributor tooling): generate a corpus of injection and benign files in memory, in 18 places across 9 formats with 13 disguises, and measure detection and cost on it. Its held-out templates are never used to tune the rules; once they have been, they move to the tuning split and new held-out templates are written first. On the generated corpus the rules find 17.7% of held-out samples at `medium` or above, nearly all through tag characters and bidi overrides, with no benign file flagged: they recognise known wordings, not rephrased ones. [docs/investigate-measurement.md](https://github.com/SinAnima/whiff/blob/main/docs/investigate-measurement.md) has the method and the results, including what the rules miss.
- `examples/investigate.rs`, a program that investigates files and applies its own policy, and a tutorial in twelve chapters, [docs/tutorials/investigating-prompt-injection-with-rust.md](https://github.com/SinAnima/whiff/blob/main/docs/tutorials/investigating-prompt-injection-with-rust.md), with its solutions in a separate file.
- The `investigation` report section (present only under `whiff investigate`): `status` and `coverage` kept apart, `gaps` explaining a partial scan, and findings with rule id and version, objective, technique, severity, confidence, byte offsets, visibility (metadata counts as hidden), any `evasion` and a bounded excerpt that follows `--privacy` and `--redaction`.
- Risk category `prompt_injection`, with kinds `instruction_override`, `prompt_disclosure_request`, `chat_role_marker`, `addressed_to_ai`, `hidden_instruction`, `persona_override`, `unicode_tag_text`, `bidi_override` and `hidden_text`.
- `--check`, `--fail-on <severity>` (with `--min-confidence <confidence>` to leave out low-confidence findings) and `--require-complete`, and exit code 3 when `--fail-on` or `--require-complete` is met. Exit codes 0, 1 and 2 keep their meaning.
- Library: `EngineBuilder::investigate`, `Options::investigate`, the `report::{Investigation, Finding, FindingLocation, Check, ScanStatus, Coverage, Confidence, Visibility}` types, and `Analyzer::enabled` (default `true`), so an analyzer can stay out of a run and out of `diagnostics.extractors`. Extractors can say whether text is shown to a reader: `Context::emit_text_with`, `TextStore::push_with`, `TextChunk::visibility` and `plugin::Visibility` (`Unknown` from the existing `emit_text` and `push`).

### Changed

- Markdown: HTML comments are read, as hidden `text.comment`; before, raw HTML in Markdown was dropped.
- Text a reader does not see is no longer part of the language, keywords, summary and excerpt: hidden Word runs and hidden PowerPoint slides (and their notes) used to count. The secrets and personal-data scan still reads it, and now also reads hidden HTML text and comments, Word deleted revisions and text only on hidden Excel sheets.
- The fuzz target runs the `whiff investigate` checks on every input.
- A file named `investigate` or `scan` in the current folder now needs `./scan` or `whiff -- scan`, as `formats` and `schema` already did.

### Fixed

- HTML: the text after an element with the `hidden` attribute was lost, from there to the end of the page.

## 1.0.0 — 2026-11-21

The first stable release. The command line, the `whiff/1` report and the library API now follow semantic versioning, and [docs/stability.md](https://github.com/SinAnima/whiff/blob/main/docs/stability.md) says what each version number promises. There are no breaking changes since 0.9.0: code and scripts that work with 0.9.0 work with 1.0.0.

### Added

- `docs/stability.md`: what 1.x promises for the command line (flags, defaults that hide private data, output, exit codes), the report (`whiff/1` only grows; format ids and risk kinds are only added), the library API and Cargo features, and the MSRV policy (raised only in a minor release, to at most the stable Rust two versions behind the newest).
- CI checks the public API against the latest release with `cargo-semver-checks`, and runs the tests under `cargo careful` (a standard library with debug assertions). `scripts/ci.sh` runs semver-checks when installed, and cargo careful with `CAREFUL=1`.

### Changed

- `docs/schema/whiff-1-baseline.schema.json` is now the 1.0.0 schema. It has the same fields and enum values as the baseline frozen at 0.8.0, with the descriptions as of 0.9.0.
- `scripts/ci.sh` checks each feature with a plain `cargo check` loop when `cargo-hack` is not installed, instead of skipping.
- README: the library example uses `version = "1"`, and the README and format catalogue count 279 extractors (286 also counted the 7 text analyzers).

### Fixed

Five bugs found by the nightly fuzzer, each now with a regression test. One was a panic; whiff contains a panicking extractor and reports it under `diagnostics`, so it could not crash the program, but that file lost the extractor's details. The other four were integer overflows: they panic in debug builds, and in release builds they wrapped silently and could give a wrong value.

- Archives: a modification time with a multi-byte character in its first 19 bytes.
- EULUMDAT (`.ldt`): a huge lamp-set count overflowed a line index.
- Mednafen save states: a huge preview size overflowed the offset of the first section.
- Nintendo 3DS `.cia`: section sizes near 2^64 overflowed when aligned.
- SCP-ECG: a lead running to sample `u32::MAX` overflowed its sample count.

## 0.9.0 — 2026-11-20

Documentation and API cleanup from the 0.8.0 review, and a second privacy
switch. One breaking change in the library: `whiff::engine` is private.

### Breaking

- **`whiff::engine` is no longer public.** Its types were already
  re-exported at the crate root and still are: use `whiff::Engine`,
  `whiff::Options`, `whiff::Privacy` and so on instead of
  `whiff::engine::…`.

### Added

- **`--redaction on|off`** (library: `Options::redaction`,
  `EngineBuilder::redaction`, enum `Redaction`, default `On`). `off` leaves
  secrets (keys, tokens, passwords, credentials in URLs, `.env` values,
  values under keys named like secrets) as found. They are still counted in
  `security.secrets` and still raise the `embedded_secret` risk.
- **`Context::redact_secrets`, `Context::redact_sensitive` and
  `Context::redaction_on`** for extractors: they follow `--redaction` and
  `--privacy`. The free functions `plugin::redact_secrets` and
  `plugin::redact_sensitive`, which always redact, are deprecated.
- `plugin::testing::report_unredacted`: a report with both switches off.
- Rustdoc examples that run, for `Engine::extract_path`, `extract_bytes`,
  `extract_reader`, `Report::llm_view`, `Source::read_at`,
  `read_exact_at`, `read_vec`, `slice`, `Budget::check_deadline`,
  `Context::emit_child`, `Context::decompress`, `Extractor`, `Privacy`,
  `Redaction`, `Profile::limits` and `enabled_features`.

### Changed

- **`--privacy off` gives the full details everywhere.** Personal data is
  now kept in the excerpt, summary, keywords and tags too, and sample values
  (CSV rows, schema examples, Parquet and HDF5 attributes and the like) are
  no longer masked. Personal data is still counted in
  `security.personal_data`. The default, `strict`, is unchanged.
- The `Privacy` and `Redaction` rustdoc, the CLI help, the README and
  `docs/metadata-extracted.md` give the four combinations in one table.

### Documentation

- Comments that described behaviour the code does not have now match it:
  the `embedded` section is omitted when empty; `integrity.phash` and
  `security.acl` are reserved and never set; `Cost::Scan` runs under
  `llm` too; `Probe::new` takes the extension from its caller;
  `ExtractError` is recorded as `status: "error"` with `error_kind`;
  `EngineBuilder::profile` and `Options::limits`; `EntropyScope::Head`;
  `AnalyzerStage::Output` (unused); `enabled_features` lists format
  collections only; which `Context` writes are first-write-wins;
  `Context::decompress` and `ByteReader::tag` errors; `Profile::Llm` and
  `Profile::Minimal`.
- `Profile::limits` has the table of limits per profile; `--hash` says
  the default is SHA-256 and BLAKE3.
- Short field comments in `report` and `plugin` give the JSON path and a
  typical value (the JSON Schema descriptions change with them).
- `docs/known-gaps.md` no longer says "not read" for formats 0.8.0 reads.
- `docs/metadata-extracted.md`: the 2026-10-15 library survey is marked as
  such, and its Library columns name only crates whiff depends on
  (`in-house` otherwise); Livebook has its own row; no perceptual hash or
  ACL is promised. `CONTRIBUTING.md` no longer points at that column to
  choose a crate.
- README: every option with its default, the `minimal` profile's real
  scope, `games` released, and the privacy table. `File_FORMATS.md` drops
  the "unreleased" sentence when no format is unreleased.

## 0.8.2 — 2026-11-19

Safety and correctness fixes from the 0.8.0 review. No API change. The
report gains warnings, one risk kind and a few keys, and some values are
corrected.

### Added

- **Risk `duplicate_entry_names`** (obfuscation, medium): two entries of a
  ZIP archive share a name, so unpacking tools disagree on which one they
  extract. Raised for ZIP archives, Office and OpenDocument files, EPUB,
  JAR, APK and IPA packages.
- **LevelDB tables** are read past the magic: `metaindex_handle`,
  `index_handle`, `data_blocks`, `first_key`, `last_key`, and `entries`
  when the data blocks fit `max_parse_bytes`. Keys go through
  `redact_sensitive` under strict privacy.
- **SQLite**: `cells_skipped` counts damaged cells that were skipped.
- **`available_with_feature`** is also set when nothing in the build
  recognises a binary file but its extension belongs to a format of a
  feature the build leaves out (a `.nes` ROM without `games`). Before, only formats the
  `file-format` database knew got the hint.

### Fixed

- **Secrets are redacted everywhere in the report**: extended attributes
  (a "Where from" URL with a password in it), rights, authors, warnings,
  extractor errors and embedded reports, not only `metadata`, `format` and
  the content fields. A private key is redacted from its `BEGIN` line
  through its `END` line; before, only the `BEGIN` line was.
- **Extended attributes** are read into a 4 KiB buffer on Linux and macOS.
  A larger value is reported as `{"bytes": n, "skipped": "too_large"}`
  instead of being read whole. The Windows `Zone.Identifier` stream is
  read up to 4 KiB.
- **The file watchdog never re-runs detection.** When an extraction
  overruns `file_timeout`, the report reuses what the worker had detected.
  If the worker was still detecting, only the built-in `empty` / `text` /
  `binary` fallbacks are used. Before, every sniffer ran again on the
  caller's thread with no deadline. At most 8 abandoned workers may run at
  once; past that, files get a detection-free report with
  `limits_hit: ["timeout"]` until one ends. The grace period after the
  deadline is now a quarter of `file_timeout` (between 50 ms and 2 s)
  instead of 2 s plus 1 s per 100 MiB.
- **Hashing** reads through the file handle the extractors used, in 1 MiB
  chunks, and stops at the file deadline with `integrity.skipped:
  "timeout"`. Before, it opened the file a second time and ran unbounded.
- **Sniffers**: a sniffer that panics is reported in
  `diagnostics.warnings` instead of being skipped silently. A sniffer that
  takes over 50 ms is reported and skipped for the rest of the input,
  embedded files included.
- **Read and decompression budgets** commit a charge only when it fits, so
  a refused charge no longer counts and a huge charge cannot wrap the
  counter. File reads are charged for the bytes actually read.
- **`Context::inflate`** no longer records `decompressed_bytes` in
  `limits_hit` when the caller's own cap was the limit (that error is
  `inflate_limit`). **`Context::inflate_prefix`** returns what decoded
  when a cap is reached instead of an error. Both decode in 1 MiB steps
  and stop at the deadline.
- **PDF incremental updates**: an object deleted by a newer section (a
  free entry in a table, type 0 in a cross-reference stream) is no longer
  read from an older one. Before, a deleted script, attachment or metadata
  stream was still reported. A hybrid file's table may still mark objects
  free that its `/XRefStm` places.
- **PDF cross-reference tables** that the 64 KiB read window splits between
  two rows are read instead of being rebuilt by the repair scan, which
  reads only `max_parse_bytes` from the start. A subsection numbered near
  `i64::MAX` is skipped instead of overflowing.
- **PDF AES strings** lose their padding only when every padding byte holds
  the pad length (PKCS#7), not on the last byte alone.
- **ZIP entries with the same name**: the last one is read, as an update
  appends the new member after the old. Before, a Word, ODF or EPUB file
  updated in place showed its old text and properties.
- **ZIP times**: the NTFS time is used only when there is no Unix
  extended timestamp, and only between 1980 and 2100 (a zero NTFS time is
  1601).
- **ZIP AES strength** 0 or above 3 is reported as `AES (unknown
  strength)`, not AES-256. In the library, `ZipEntry::aes` gives 0 bits
  for it.
- **ZIP symbolic-link targets** hide the user's profile folder and
  personal data under strict privacy.
- **Virtual disks**: a block offset that overflows fails the read instead
  of wrapping onto another part of the image. A compressed block that does
  not decode fully (the decompression budget, a cut stream) fails the read
  instead of reading as zeros, and is not cached.
- **SQLite**: a page whose usable size is below 480 bytes (page size less
  reserved bytes) is reported as malformed, as SQLite does, instead of
  being read with a larger usable size. A damaged cell loses that row,
  not every row after it.
- **Format redirects** (a ZIP found to be a DOCX …) merge the container's
  keys into what the real format already has instead of replacing it.
- Extractor error messages are capped at 300 characters: they can quote
  names from the file.
- **`physical.text.bom`** is found when the input arrives in pieces
  shorter than the byte-order mark. Found by a new property test.
- **Livebook**: dependencies are read from a `Mix.install` call spread over
  several lines, the way Livebook saves it. Before, none were listed.
- **Figma**: a raw `fig-kiwi` canvas reports `schema_bytes` (the length of
  its first chunk) instead of `canvas_bytes`, which was the file size. A
  ZIP export keeps `canvas_bytes`, the size of its `canvas.fig` entry.
- Four extractor panics found by the nightly fuzzer. The engine contained
  each one and reported the extractor as `internal`, so the rest of the
  report was still produced.
  - A LUKS header cut short by the end of the input.
  - A VHD whose footer copy at the start of the file is shorter than 512
    bytes. Also guarded: VDI headers shorter than 440 bytes and a VHDX
    metadata table running past its region.
  - A LilyPond `\key` whose note name starts with a non-ASCII letter.
  - A MIDI file whose SMPTE division byte is -128.
- The `whiff::plugin::testing` helpers `report_for` and
  `report_without_privacy` now panic when an extractor reports an
  `internal` status, as the fuzz target does. Before, a test of a
  panicking extractor could still pass.

### Tests

- **Property tests** (`proptest`, a dev-dependency) for `ByteReader`
  (random reads, seeks and skips against a slicing model; every truncation
  of every fixed-size read), `Budget` (charges are monotonic, never pass
  the limit and never wrap) and `WcCounter` (GNU `wc` counts computed
  independently, on text fed in random pieces).
- **Conformance** checks every fixture report against the `whiff/1` JSON
  Schema, with a small in-house validator for the keywords the schema uses.
  Under a 4 KiB read budget, a report that differs from the unlimited one
  must name the limit.
- **Snapshots** for the formats that had none: F3, GeoPackage, MBTiles,
  AV1 OBU, Unity packages, ESE and registry hives.
- Tests that a wrong parser could pass now check values: IPTC datasets read
  from a JPEG, an XMP depth cut, Type 1 `eexec` on FontForge's ciphertext,
  the HTML depth scan on hostile input. A second Livebook fixture in
  Livebook's saved layout.
- `wasm32-unknown-unknown`, where there is no clock: a budget with a
  timeout neither panics nor times out (checked on every target).

## 0.8.1 — 2026-11-13

The repository moved to [SinAnima/whiff](https://github.com/SinAnima/whiff)
and the asdf plugin to
[SinAnima/asdf-whiff](https://github.com/SinAnima/asdf-whiff); GitHub
redirects the old addresses. No change to the library, the command line or
the report.

Crate metadata (`repository`, `homepage`), the README, the install script,
the `setup-whiff` GitHub Action, the Homebrew formula, the Scoop manifest
and the asdf and mise instructions point to the new homes.

## 0.8.0 — 2026-11-11

Games and the long tail: every one of the 1008 formats in the catalogue
now has an extractor (279 extractors, 1233 format ids with every feature
on). The library API is narrowed ahead of 1.0 and the report schema is
frozen as the 1.0 baseline. What was deliberately set aside is listed in
[`docs/known-gaps.md`](docs/known-gaps.md).

**Breaking changes to the library API, ahead of 1.0** (the JSON report and
the command line are unchanged):

- `whiff::container`, `whiff::detect`, `whiff::meta`, `whiff::text` and
  `whiff::formats` are no longer public. `whiff::plugin` no longer
  re-exports the container readers and text helpers (`Zip`, `Cfb`,
  `xmlwalk`, `der`, `truncate_chars`, …); built-in extractors still use
  them. The stable API is the crate root, `report`, `plugin` and `io`.
- Report structs, `Options`, `Limits`, `Hashes`, `Probe`, `TextChunk`, the
  conformance results and the enums that can grow (`Profile`, `Privacy`,
  `Severity`, `RiskCategory`, `RunStatus`, `DateField`, `TextRole`,
  `Cost`, `Error`, `ExtractError`, …) are `#[non_exhaustive]`: build
  `Options` / `Limits` from their defaults (new `Limits` setters for every
  limit) and match with a wildcard arm. `Probe::new` builds a probe;
  `plugin::Decompressed` names what `Context::decompress` returns.
- The report schema is frozen at 1.0 as
  `docs/schema/whiff-1-baseline.schema.json`; a test checks that
  `whiff/1` only grows from it. The keys under `format.<id>` and
  `metadata.<standard>` are each extractor's own and may change in a minor
  release (versioned by `diagnostics.extractors[].version`);
  CONTRIBUTING.md has the naming convention for new keys and
  `scripts/format_keys.py` reports the keys in use.

Games (Stage 8, part 1) and the long tail (parts 2 to 4, and the
archives, executables and documents of part 6): every tier 1 and tier 2
catalogue format now has an extractor, and so does every programming
language, package manifest, image, metadata, archive, executable and
document format in the catalogue.

- **Games** (feature `games`, which now includes `common`), all in-house;
  read from headers, directories and indexes (nothing is extracted, run
  or decrypted):
  - cartridge ROMs: NES (iNES, NES 2.0: mapper, submapper, PRG / CHR
    sizes, mirroring, battery, timing), Super NES (LoROM, HiROM, ExHiROM,
    copier headers: title, map mode, chipset, sizes, region, maker and game
    codes, checksum verified), Game Boy and Game Boy Color (title,
    cartridge type, sizes, CGB / SGB flags, header and global checksums
    verified), Game Boy Advance (title, game and maker codes, header
    complement verified), Nintendo 64 in all three byte orders (title, game
    code, region, CRCs, libultra version), Mega Drive / Genesis / 32X
    (titles, serial, devices, regions, checksum verified);
  - console packages: Switch NSP (files, title IDs) and XCI (card size,
    partitions), 3DS CIA (title ID and kind, version, and the SMDH titles
    and publisher);
  - chiptunes: NSF and NSFe, SPC (ID666 text and binary, `xid6`), VGM and
    VGZ (chips and clocks, length, GD3 tags), PSID / RSID (clock, SID
    models, extra SIDs), GBS: titles, authors, copyrights, songs;
  - game archives and levels: Doom WAD (maps, namespaces, notable lumps),
    Quake / Half-Life WAD2 / WAD3, Quake PAK, BSP maps (Quake, Half-Life,
    BSP2, Quake II, Quake III, Source: entities, worldspawn title, counts),
    Valve VPK, Bethesda BSA and BA2, RPG Maker RGSSAD / RGSS3A (the index
    descrambled), Ren'Py RPA (the index pickle walked, never loaded), Godot
    PCK, Unreal Engine `.pak` (versions to 11, with the full directory
    index);
  - engine files: Unity asset bundles (UnityFS: Unity version, blocks,
    files) and serialized files (version, platform, objects by class),
    Unreal packages (`.uasset`, `.umap`: UE4 / UE5 versions, names,
    exports, imports, the engine that saved them), GameMaker projects,
    Godot projects, Paradox mod descriptors;
  - Minecraft: region files (chunks, coordinates, save times, data
    version), Sponge (v1–v3), Litematica and MCEdit schematics (name,
    author, size, palette, regions), `level.dat` (Java and Bedrock: world
    name, version, game mode, difficulty, last played, spawn);
  - Tiled maps and tilesets (TMX, TSX, TMJ, TSJ), Aseprite sprites
    (frames, layers, tags, slices, tilesets, user data), Steam `KeyValues`
    (app manifests, library folders, `shortcuts.vdf`, `appinfo.vdf`;
    account names counted, never shown);
  - interactive fiction: Twee 1 and 3 (title, IFID, story format,
    passages, links), Ink sources and compiled Ink JSON, Z-code and Glulx
    story files (release, serial, checksum verified, IFID), Blorb (the
    story inside, resources, the iFiction record);
  - emulator saves: RetroArch states (`RASTATE`, RZIP), Mednafen states,
    battery saves (`.srm`).
- **Lightweight markup** (`common`, new `text.lightmarkup`, in-house, line
  by line): reStructuredText (title and subtitle, bibliographic fields,
  directives, `meta`), AsciiDoc (header, author and revision lines,
  attributes, admonitions, delimited blocks), Org (keywords, TODO states
  with custom sequences, priorities, tags, planning lines, timestamps,
  drawers, checkboxes), Textile, MediaWiki (templates, categories, language
  links, references, redirects, magic words; the page name is the title),
  Perl POD (`NAME`, `VERSION`, `AUTHOR`), roff man pages (`man`, `mdoc`,
  `ms`, `me`: name, section, date, source, manual, `NAME` description;
  numbered extensions such as `.1` or `.3p` sniffed), Texinfo (title,
  nodes, `@set` flags, directory category), Creole, DokuWiki, Djot and
  Gemtext: outline, links and hosts, images, code blocks by language,
  tables, included files, and the prose.
- **Configuration files** (`common`, new `code.config`): Terraform / HCL
  (blocks, resources and data sources by type, providers with sources and
  versions, modules, backend, required version, variables and outputs,
  `.tfvars`), ignore files (`.gitignore`, `.dockerignore`, `.helmignore`
  …), crontabs (system and user, `@reboot`, every-minute jobs, commands),
  `ssh_config` / `sshd_config` (security settings; host names only with
  privacy off), nginx, Apache and `.htaccess` (server blocks, names,
  ports, TLS, proxies, rewrites, modules), Procfiles, Justfiles,
  Vagrantfiles, Caddyfiles and HAProxy configurations.
- **Plain-text files with a layout** (`common`, new `text.special`): NFO,
  DIZ and ANSI art (code page 437, the SAUCE record: title, author, group,
  date, size, font), hosts files (entries, blocked names), `CODEOWNERS`
  (rules, owners by kind; teams listed, people counted), Vim swap files
  (the file being edited, unsaved changes; user and host only with privacy
  off), Kindle `My Clippings.txt` and GNU info files. Extensionless
  `README`, `LICENSE`, `COPYING`, `AUTHORS`, `CHANGELOG`, `NEWS` …
  files are recognised by name and get `document_kind`; change logs also
  their versions and dates.
- **Web files** (`common`, new `web.swf` and `web.misc`): Shockwave Flash
  (`FWS`, `CWS`, `ZWS`: version, stage size, frame rate and count, file
  attributes, background, XMP, compiler and compile time, main class,
  symbols, exports, imports, scenes, ActionScript blocks), `robots.txt`
  (groups, rules, sitemaps, crawl delay, which AI crawlers are blocked),
  `security.txt` and `humans.txt`, proxy auto-config files, Metalink 3 and
  4, Adblock filter lists, Netscape cookie jars (counted, never the
  values), browser bookmarks (Netscape HTML, Chrome, Firefox), `.netrc`,
  `.curlrc` and `.wgetrc` (passwords flagged as `embedded_secret`, never
  copied), and WARC archives.
- **AutoCAD DWG** (`cad`, in `cad.drawing`): the file header (release,
  maintenance version, code page, thumbnail, summary information, R2004+
  security flags and VBA project).
- **MATLAB / Octave** `.m` scripts (functions, classes, imports); `.m`
  files that read as Objective-C stay Objective-C.
- **Programming languages** (`common`, `code.source`): 90 more, read by
  the same table-driven line classifier (lines of code, comments and
  blanks, imports, top-level symbols, package, module documentation,
  licence, TODO counts): Astro, Nim, Crystal, D, V, Odin, Fortran, COBOL
  (fixed-form comments in column 7 too), Pascal / Delphi, Ada, Common Lisp
  and Emacs Lisp, Scheme / Racket, Prolog, Elm, PureScript, ReScript /
  ReasonML, CoffeeScript, Haxe, Tcl, AWK, sed, Solidity, Move, Cairo,
  Vyper, Verilog / SystemVerilog, VHDL, OpenCL, GLSL, HLSL, WGSL, Metal,
  Apex, ABAP, Smalltalk, Raku, Starlark / Bazel, Meson, Ninja, AutoHotkey,
  AutoIt, Gleam, Roc, Unison, Mojo, Q#, OpenQASM, Arduino, LLVM IR,
  WebAssembly text, ANTLR, PEG, Yacc / Bison, Lex / Flex, Puppet, PL/SQL /
  T-SQL, Go templates, Handlebars / Mustache, Pug, Vim script, Nushell,
  Elvish, Rego, Bicep, Lean, Coq / Rocq, Agda, Idris, Isabelle, TLA+,
  Alloy, Ballerina, Pony, Janet, Fennel, Hy, Forth, APL, J, GDScript, Unity
  ShaderLab, IEC 61131-3 Structured Text, Max and Pure Data patches, YARA
  rules, Smithy, Avro IDL and AppleScript; `.ipy` and shell profiles too.
  Extensions several languages share are told apart from the first lines:
  `.v` (Verilog, Coq, V), `.cl` (Lisp, OpenCL), `.pp` (Pascal, Puppet),
  `.st` (Smalltalk, Structured Text), `.cls` (Apex, LaTeX class, VB class
  module), and text `.pls`, `.pck`, `.res`, `.qs` and `.vhd` files, whose
  extensions binary formats own. Binary forced through as source has its
  lines counted but skips the import and symbol patterns.
- **SPIR-V** (`common`, new `code.spirv`): both byte orders; version,
  generator, ID bound, capabilities, extensions, instruction-set imports,
  addressing and memory model, entry points with their workgroup size,
  source language, function and instruction counts (debug strings, which
  hold source paths, are counted, never listed).
- **Package manifests and lockfiles** (`common`, `code.manifest`, now a
  module per ecosystem): Pipfile and Pipfile.lock, poetry.lock, uv.lock,
  `setup.py` and `setup.cfg`; Gradle (Groovy and Kotlin DSL, settings
  files), MSBuild projects (`.csproj`, `.fsproj`, `.vbproj`, `.vcxproj`,
  `Directory.*.props`), NuGet `packages.config`, Visual Studio solutions;
  Gemfile and Gemfile.lock, Podfile and Podfile.lock, `Package.swift` and
  `Package.resolved`, Homebrew formulae, casks and Brewfiles; Composer,
  pub, Mix (`mix.exs`, `mix.lock`), Cabal and Stack, R `DESCRIPTION`,
  Conan, vcpkg, Deno, Julia, Elm, Gleam, `build.zig.zon`, opam, CPAN
  `META.json`, rebar3, Nix flakes and `flake.lock`, `MODULE.bazel`,
  Terraform dependency locks, Snapcraft and Flatpak manifests,
  `CITATION.cff`; Debian `control`, `changelog` and `copyright`, Arch
  `PKGBUILD` and RPM `.spec` files; SPDX (tag-value and JSON) and
  CycloneDX (JSON and XML) bills of materials (tools, components by
  type, licences, ecosystems from package URLs, relationships,
  vulnerabilities). Build scripts are read as text, never run. Install
  hooks are flagged as `install_script` (`setup.py` `cmdclass`, Podfile
  `post_install`, RPM scriptlets, PKGBUILD `install=`), and package
  sources other than the default registry as `custom_package_index`
  (Pipfile, Gemfile, Podfile, Gradle, Composer). People are reported by
  name, never by e-mail address.
- **dbt models** (`common`, `data.sql`): `ref()` models, `source()`
  tables, macros called and the `config()` materialisation.
- **Legacy and minor raster images** (`common`, new `image.retro`):
  Amiga IFF ILBM / PBM and ANIM (size, planes, masking, compression,
  aspect, palette, HAM / EHB display modes, the `NAME`, `AUTH`, `(c) ` and
  `ANNO` chunks), MacPaint (bare or MacBinary), CompuServe and Utah RLE,
  Sun Raster, SGI (with its image name), XBM, XPM, WBMP, farbfeld, Apple
  PICT (versions 1, 2 and extended 2 with resolution), DCX multi-page PCX,
  Apple ICNS (every icon element with its size and encoding) and Windows
  animated cursors (frames, steps, rate, title, artist).
- **Film, grading and astronomy images** (`common`, new `image.film`):
  Kodak Cineon and SMPTE DPX (creation time, creator, project, copyright,
  original file name, image elements, input device, the film header:
  format, frame, frame rate, slate, and the TV header: SMPTE time code,
  frame rate), `.cube` and `.3dl` colour look-up tables (title, kind,
  size, domain, bit depths) and PixInsight XISF (images, FITS keywords such
  as the object and telescope, XISF properties).
- **Photoshop presets** (`common`, new `image.assets`): actions (sets,
  actions and their commands), brushes, `.aco` and Adobe Swatch Exchange
  swatches (colour names, groups, models), gradients and patterns (names,
  sizes, modes); Photoshop action descriptors are walked for the names.
- **Image codecs** (`common`): FLIF and BPG (size, depth, channels,
  animation, and their EXIF / ICC / XMP metadata), JPEG XR / HD Photo
  (pixel format, resolution, descriptive tags, XMP / ICC / IPTC blocks),
  JPEG-LS (a format of its own in the JPEG reader), Kodak Photo CD image
  packs (orientation, highest resolution, scan time, film medium, scanner,
  photofinisher), FlashPix (in the OLE reader: size, resolutions, summary
  information) and HEIF with H.264 (AVCI) or JPEG 2000 (HEJ2) images.
- **GPU textures** (`common`, new `image.textures`): ASTC, Basis
  Universal, PowerVR (versions 2 and 3, metadata keys) and Valve VTF
  (formats of both images, flags, reflectivity, resources); Unreal Engine
  1–3 packages (`.utx`, `.upk`: versions, flags, table sizes) in the
  Unreal reader (`games`).
- **Camera raw** (`common`, `image.raw`): Kodak DCR and KDC, Epson ERF,
  Mamiya MEF, Leaf MOS, Phase One IIQ, GoPro GPR (TIFF based), Minolta MRW
  (picture dimensions, CFA, ISO, the EXIF block) and Sigma X3F (camera
  properties, images, capture time; the serial number is counted, never
  shown).
- **Diagrams and vector drawings** (`common`, new `image.diagram`): CGM
  (binary and clear text: description, fonts, pictures, VDC extent, text),
  CorelDRAW (RIFF and zip: version, pages, thumbnail), draw.io (pages,
  vertices, edges, labels, compressed pages inflated), FreeHand (version),
  Mermaid and PlantUML (diagram type, title, nodes or participants, edges,
  labels), Visio 2003 XML (document properties, pages, masters, shapes,
  connections, text), Xfig (settings, objects, text) and Graphviz DOT
  (kind, name, nodes, edges with strict graphs deduplicated, subgraphs,
  labels); PostScript-based Adobe Illustrator files in the PostScript
  reader (Illustrator version and file format).
- **Layered documents** (`common`, new `image.layered`): Krita and
  OpenRaster (canvas, resolution, colour space, the layer tree with
  kinds and visibility; Krita's document information), Paint Shop Pro
  (attributes, layers, the creator block), Paint.NET, Procreate (canvas,
  DPI, layers, tracked time, from the keyed archive), Sketch (pages,
  artboards, fonts), Figma (raw canvas or the zip export) and Affinity
  files (by extension, as the format is undocumented: the embedded
  thumbnail).
- **Metadata files** (`common`, new `image.sidecar`): XMP sidecars (with
  the Camera Raw develop settings counted), ICC profiles, exiv2 `.exv`
  containers, raw EXIF dumps, VRA Core 4 records (every work, image and
  collection with its element sets, into `metadata.vra`) and RawTherapee
  `.pp3` profiles, all through the shared `whiff::meta` decoders.
- **Other formats:** DjVu documents (`common`, new `doc.djvu`: kind, pages,
  size, resolution, text and annotation layers, `ANTa` metadata), Windows
  thumbcache databases (`forensics`: Windows version, size class, entries
  and their image types) and whole-slide microscopy images (`common`, new
  `image.slide`: Aperio SVS, Hamamatsu NDPI and VMS, Leica SCN:
  magnification, microns per pixel, scanner, pyramid levels, label and
  macro images).
- **Older and less common archives** (`common`, batch 4 part 1, in-house,
  no new crates), each listed as the other archive formats are and with
  stored entries handed on:
  - `archive.dos`: ARC (and PAK-method entries), Zoo 2 (long names and
    folders, deleted entries), ACE 1 / 2 (version, host, solid,
    multivolume, locked, recovery record), ZPAQ journaling archives
    (transactions and their dates, deduplicated size and fragment count,
    from the uncompressed `c` and `h` blocks; the compressed index is not
    read) and KGB Archiver (file list and level);
  - `archive.mac`: StuffIt 1.5–4.5 (folders, Finder type and creator,
    methods, resource forks), BinHex 4.0 (decoded; name, type, creator,
    fork sizes, CRCs) and MacBinary I–III, each with the resource fork's
    types listed and the data fork handed on;
  - `archive.encoded`: uuencode (and `begin-base64`), yEnc (size and CRC-32
    checked) and bare base64 files, decoded and handed on; shell archives
    (each member's name, size, mode and time, from GNU sharutils and plain
    here-document shars) and Makeself installers (label, startup script,
    checksums, compression, and the payload handed on);
  - `archive.wim`: WIM, split SWM and solid ESD (version, compression,
    GUID, parts, and per image the name, description, counts, size, times
    and the Windows edition, architecture, build and languages);
  - `archive.bundles`: Python zip applications and PEX files (interpreter,
    entry point, pex version, requirements), Java modules (sections;
    `module-info.class` handed on), Android OBB expansion files (package
    and version from the name and the `obbtool` footer) and split archive
    volumes (`.7z.002`, `.z01`, `.r00`, `.part2.rar`: set and number);
  - `archive.backups`: Apple Archive (`AA01` entries listed; the `pbz*`
    compressed form summarised), Android backups (version, compression,
    encryption and PBKDF2 rounds; an unencrypted backup's tar handed on),
    `dump` tapes (dates, level, label, file system, device; the host only
    without strict privacy) and Borg repository `config` / `README` files;
  - `archive.alzip`: ALZip (stored and deflated entries handed on).
  Self-extracting archives and Windows installers are credited to the PE
  reader, which already hands on the archive in the overlay; for NSIS it
  now also reports the installer / uninstaller flag and the sizes from the
  first header.
- **Executables and related images** (`common`, batch 4 part 2, in-house,
  no new crates):
  - `exec.debug`: Microsoft PDB files (version, signature, age and GUID,
    machine, toolchain, type count, and the modules with their object
    files; home folders shortened as elsewhere) and split DWARF (`.dwo`:
    per unit the DWARF version, DWO id, producer, language and source
    name; `.dwp`: the unit index);
  - `exec.misc`: Linux kernel images (x86 boot protocol, release, build
    number, flags and date from the version string, payload compression;
    arm64 size, page size, byte order, EFI stub and the version banner;
    the builder's `user@host` only without strict privacy), Android OAT /
    ODEX (version, compiler filter), VDEX (version, sections, DEX count)
    and ART images (version), AIX XCOFF (kind, sections, symbols, time),
    device tree blobs and overlays (model, compatible, nodes, properties,
    fragments, memory reservations) and sources, and Xilinx bitstreams
    (design, user id, tool version, part, date and time);
  - `exec.scripting`: HTML applications, Windows Script Files and
    scriptlets (the HTA settings, jobs, COM registration and members,
    script languages, external scripts and COM objects created, flagged
    as active content, external references and shell actions; nothing is
    run), compiled AppleScript (version) and Rust `rlib` / `rmeta` files
    (crate, rustc version, metadata version, codegen units).
  Windows minidumps, security catalogs and Go build information were
  already read and are now credited to their rows. Kernels, device trees
  and the like inside U-Boot, FIT and Android boot images are now
  identified instead of being reported as binary data.
- **Writing and older office files** (`common`, batch 4 part 3, in-house,
  no new crates):
  - `doc.writing`: RIS, EndNote and MEDLINE citations (entries, types,
    years, DOIs, distinct authors, titles) and CSL styles; Typst, LyX and
    Scribus documents (title, authors, outline, imports, pages and
    frames); Evernote exports (notes, tags, dates) and Obsidian canvases
    (nodes, edges, linked files); Fountain, Final Draft and Scrivener
    (title page, scenes, characters, binder); AbiWord and Gnumeric files;
    Marp slide decks (slides and their titles);
  - OpenOffice.org 1.x / StarOffice 6–7 packages (`.sxw`, `.sxc`, `.sxi`,
    `.sxd`), read by the OpenDocument reader;
  - iBooks Author books (read as EPUB 3), and Open eBook / EPUB package
    files and DAISY NCX files on their own;
  - Outlook templates (`.oft`) go to the `.msg` reader.
- **Document packages and older binary documents** (`common`, batch 4
  part 4, in-house, no new crates; with it every document row has an
  extractor):
  - `doc.packages`: XPS and OpenXPS (documents, pages, fonts, core
    properties, glyph text), Word 2003 XML and Flat OPC, Apple Pages,
    Numbers and Keynote (document properties and the versions that saved
    them; IWA content not decoded), Hancom HWPX (application, title,
    creator, sections, text), InDesign IDML (DOM version, spreads,
    stories, fonts, text) and `.indd` headers, FrameMaker files and MIF,
    Notion and Confluence exports (page tree), Kindle KFX containers
    (version, DRM wrapper);
  - `doc.legacy`: WordPerfect (product, file type, version, encryption),
    Lotus 1-2-3 WKS to WK4 and Quattro WQ1 (version, cells by kind, label
    text), ClarisWorks / AppleWorks, Microsoft Write and Ami Pro (text),
    CHM (language, file directory, topics, and the `#SYSTEM` title,
    compiler and default topic), WinHelp (version, title, copyright,
    internal files, macros flagged), OneNote (kind, file id, writing
    versions), PJL / PCL print jobs (job name, language, copies, paper,
    resolution, pages; user names only without strict privacy) and Windows
    spool files (`.spl` document and port; `.shd` job, document, printer,
    driver, data type);
  - the PDF reader flags Illustrator's PDF-compatible files (the
    `/Illustrator` page piece, `/AIPrivateData` streams).
- **Data and configuration files** (`common`, batch 5 parts a and b,
  in-house, no new crates):
  - new `data.records`: LCOV traces (lines, functions and branches found /
    hit), TAP output, Prometheus / OpenMetrics expositions, bank
    statements (OFX / QFX, QIF, MT940, CAMT.052 / .053: institution,
    account type, the last four characters of the account, currency,
    transactions, date range), Ledger / hledger / Beancount journals, EDI
    X12 and EDIFACT interchanges (message types; party ids only without
    strict privacy), GEDCOM (counts, the program, the range of years; no
    names), GTFS feeds, fortune files and `strfile` indexes, LDIF (entries,
    object classes, attribute names; no values), Mathematica and Livebook
    notebooks;
  - known schemas in JSON and YAML: Terraform state (resources, providers,
    outputs; no attribute values), Frictionless data packages and CSVW,
    dbt artifacts, ESLint / Prettier / Babel configs, Google Takeout
    location history (counts, date range; a bounding box rounded to 0.1°
    only without strict privacy), Google Drive shortcuts, Scratch
    projects, VS Code launch / tasks / snippets, Kustomize, Serverless,
    Dependabot, Renovate, pre-commit, AsyncAPI, JSCalendar, JSContact
    (which properties are filled, not their values) and Zeppelin notes;
  - `code.source`: ERB, JSP, ASP / ASP.NET / Razor, EJS, PRQL and Cypher
    (server pages are claimed from the HTML reader by their directive or
    extension).
  Seventeen more rows are credited to readers that already handle them
  (keyed archives, provisioning profiles, detached signatures, BSON
  dumps, NetCDF geodata, Unreal / Unity scenes, Office add-ins, GIFV,
  SolidWorks, memory dumps, encrypted volumes, Maildir and Usenet
  messages, format-patch mails, MSU, bottles, AAX).
- **The last catalogue rows** (batch 5 part f, in-house, no new crates):
  every one of the 1008 catalogue rows now has an extractor.
  - `data.csv` reads fixed-width text tables (`.fwf`, and `.prn` print
    files laid out as a table): column spans found the way pandas'
    `read_fwf` infers them, then the same column profile as CSV;
  - new `data.xdr` (`common`): XDR data (RFC 4506), which has no schema:
    words and alignment, the strings it holds, a census of the other
    words, ONC RPC calls and replies with or without record marking, and
    base64 text decoded first;
  - new `forensic.etw` (`forensics`): Windows ETW trace logs (`.etl`):
    session and log file names (the user name hidden under strict
    privacy), Windows version, processors, CPU speed, clock, time zone,
    boot, start and end times, buffers and events lost, the logging mode,
    then every buffer's records by header kind, providers (GUID, the
    TraceLogging name or a well-known one, events, event IDs), kernel
    event groups and processes; compressed buffers are counted;
  - new `science.statapps` (`science`): JMP data tables (JMP version and
    build, save time, character set, rows, columns, column names, hidden
    columns, compression) and Minitab worksheets, projects and portable
    worksheets (release range from the text or compound-file signature,
    streams, document properties); `doc.ole` hands Minitab 14+ compound
    files on;
  - new `audio.session` (`common`): Pro Tools sessions (`.ptx`, `.ptf`,
    `.pts`; the XOR obfuscation undone: version, byte order, sample rate,
    audio files, audio and MIDI tracks, regions, plug-in entries) and
    GarageBand / Logic Pro `ProjectData` (format version, chunks by kind);
    `apple.plist` reads GarageBand's `MetaData.plist` (tempo, key, time
    signature, tracks, sample rate, files used) and
    `ProjectInformation.plist` (the version that saved it);
  - new `cad.fusion` (`cad`): Autodesk Fusion designs (`.f3d`: manifest,
    display name, description, document ID, offline save or cloud lineage,
    part or assembly design, asset folders and types, B-rep streams and
    their encoding, meshes, T-spline forms, configuration tables,
    previews, referenced documents) and archives (`.f3z`: root member,
    design description, design objects).
- **Packages, bytecode, keys, big data and wrappers long tail** (batch 5
  part e4, in-house, no new crates):
  - new `bytecode.longtail` (`common`): Hermes bytecode (version, form,
    source hash, function, string and identifier counts, tables, debug
    information, function names), Smalltalk images (format, word size,
    Spur / Sista, byte order, heap, window, VM parameters) and change logs
    (system, chunks, method categories, classes; author stamps only with
    `--privacy off`), ActionScript bytecode (ABC version, constant pool,
    methods, metadata, classes with super classes and packages, scripts,
    method bodies); SWF files now list the classes of their `DoABC` tags;
  - new `crypto.tpm` (`common`): TPM 2.0 key files (`TSS2 PRIVATE KEY`,
    PEM or DER: kind, empty auth, policies, parent, description, the
    public area's algorithm, size or curve, scheme, attributes and TPM
    name), TPM 1.2 key blobs (recognised), `tpm2-tools` context files;
  - new `columnar.hadoop` (`data`): Hadoop SequenceFile (classes,
    compression and codec, metadata, records, blocks, sync markers) and
    Hive RCFile (both forms: columns, codec, row groups, rows);
    `columnar.table` reads Apache Hudi `hoodie.properties` and timeline
    commits;
  - `package.tarball` reads Unity asset packages (assets, paths, kinds,
    folders); OCI image layouts, indexes and manifests (ORAS artifacts
    among them) are recognised as known JSON schemas;
  - partial downloads and backup copies (`report.pdf.crdownload`,
    `notes.txt.bak`, `notes.txt~`) are detected by the extension
    underneath and named in the new `identification.wrapper`; unrecognised
    ones go to the new `binary.wrapper` (text handed on); `binary.unknown`
    reports zero ratios, empty 4 KiB blocks and trailing zeros, and
    `system.sparse` says when a file has fewer bytes allocated than its
    size.
- **Databases, logs and caches long tail** (batch 5 part e3, in-house,
  no new crates):
  - new `db.stores` (`common`): Realm and Firebird / InterBase headers,
    SQL Server backups (Microsoft Tape Format: media, software, backup
    sets; the user only with `--privacy off`), Kafka log segments
    (batches, records, offset and timestamp ranges, compression) and
    indexes, Prometheus TSDB index and chunk files, and Anki decks (media,
    with the collection handed on to the SQLite reader); a TSDB block's
    `meta.json` is recognised as a known JSON schema;
  - new `forensic.longtail` (`forensics`): macOS unified log (`tracev3`)
    and ASL files, nfdump and IPFIX captures, Firefox `cache2` and Chrome
    cache files (URLs as their host unless `--privacy off`).
- **Science and medical long tail** (`science`, `geo`, batch 5 part e2,
  in-house, no new crates):
  - new `science.longtail`: HDF4 / HDF-EOS 2 (library version,
    descriptors by tag, data sets, dimensions, global attributes,
    swaths / grids / points), Maple and Mathcad worksheets, SCP-ECG
    (sections, acquisition date, device, leads, sampling rate, duration)
    and HL7 aECG (time range, leads, sampling rate, device); patient,
    subject and author details only with `--privacy off`;
  - new `geo.mrsid`: MrSID rasters identified by their signature.
- **3D and CAD long tail** (`cad`, batch 5 part e1, in-house, no new
  crates):
  - new `cad.models`: Alembic (Ogawa / HDF5: version, application,
    schemas), PCD / PTS / XYZ point clouds (points, fields, bounds), Maya
    ASCII (version, requires, units, node types), SketchUp (version,
    thumbnail), MikuMikuDance PMX / PMD, Valve MDL / SMD, Gaussian splats
    (`.splat`, SPZ), MaterialX and Substance Designer packages;
  - new `cad.exchange`: Parasolid and ACIS headers, Revit
    (`BasicFileInfo`, PartAtom; the user and full save path only with
    `--privacy off`), JT, PRC, U3D and DWF / DWFx.
- **Detection:** a file that starts with a UTF-16 byte-order mark is
  text only if what follows decodes to text; binary formats that begin
  with `FF FE` (SketchUp models) no longer get text statistics.
- **Audio and video long tail** (`common`, batch 5 part d, in-house, no
  new crates):
  - new `audio.raw`: AC-3 / E-AC-3 sync frames (rate, layout, LFE, frames
    walked), DTS core frames, TrueHD / MLP access units, GSM 06.10,
    Dialogic VOX (assumed 8 kHz), Shorten (with its verbatim WAV header),
    QCP, OpenMG ATRAC (`.oma`) and TwinVQ, with their tags;
  - standalone RealAudio (`.ra` v3 – v5) and RealAudio metafiles (`.ram`)
    in `video.realmedia`;
  - new `audio.instrument`: SoundFont 2 / 3 (presets, instruments,
    samples, INFO), DLS, SFZ and Logic EXS24;
  - new `audio.project`: Audacity, Ableton Live, FL Studio and REAPER
    projects (tracks, tempo, time signature, clips, plug-ins, sample
    files by name; full paths and FL Studio's registered user only with
    `--privacy off`);
  - new `video.broadcast`: DV (system, aspect, recording date, audio),
    MXF (partition pack, operational pattern, essence containers,
    Identification set, picture / sound descriptors, timecode, duration),
    AMV, FLIC, Bink, Smacker and NSV headers, R3D and ARRIRAW frames;
  - new `video.edit`: CMX 3600 EDLs, OpenTimelineIO, FCPXML, Kdenlive /
    MLT, Premiere projects (media by name; full paths only with
    `--privacy off`) and asciinema casts (never their keystrokes or
    output);
  - `.insv` / `.osv` (Insta360) are read as MP4.
- **XML vocabularies, mail stores and the web** (`common`, batch 5
  part c, in-house, no new crates):
  - new `text.dialects`: DTDs (declarations, external entities flagged),
    Qt Linguist translations, SAML metadata / assertions and XML
    Signature (entity ids, endpoints, certificate subjects and validity,
    algorithms; the subject's name id and attribute values only with
    `--privacy off`), ONIX for Books, METS / MODS / EAD, Dublin Core and
    OAI-PMH, Apple Health exports (record types, workouts, date range;
    source names and the owner's characteristics only with
    `--privacy off`), Android manifests in text form, ClickOnce and
    Windows application manifests, OpenDRIVE and OpenSCENARIO;
  - new `email.tnef`: `winmail.dat` message class, subject, sender,
    dates and body, with its attachments handed on as children;
  - new `email.stores`: Outlook PST / OST / PAB, Lotus Notes and Outlook
    Express DBX headers, Outlook for Mac OLM archives (folders, messages,
    date range) and Mork address books and mail summaries (rows and
    columns; values only with `--privacy off`);
  - new `web.bundle` (Web Bundles and signed exchanges) and
    `apple.watchface` (face type, complications, customisations).
  An AAR's `AndroidManifest.xml` is now read as an Android manifest.
- **`--privacy off` gives full details** for the batch 5 readers. Bank
  statements give whole account numbers, balances and transactions
  (date, amount, payee or details); GEDCOM gives each individual's name
  and birth / death years; LDIF gives each entry's values; JSContact gives
  the card; Terraform state gives resource attributes and output values
  (sensitive or secret-like ones stay hidden); a location history gives
  its exact bounding box. The default stays strict, and under strict the
  JSON / YAML schema summary of these files now leaves out its example
  values, which had shown what the schema reader keeps back.
- **Detection:** `.csproj`, `.fsproj` and `.vbproj` files moved from the
  generic XML reader to the manifest reader; `build.gradle` is a Gradle
  manifest, not Groovy source. A VCD header now needs a `$end` (Smithy
  models also start with `$version`), and the ROOT signature is `root`
  plus a zero byte (`settings.gradle.kts` starts with `rootProject`).
  A GDSII stream must start with HEADER and BGNLIB (Photoshop 6.2 brushes
  start with the same four bytes), Aseprite declares its `0xA5E0` magic (so
  `.ase` swatch files are not offered as sprites), and VRA Core records
  moved from the generic XML reader to `vra`. PostScript DSC values with
  several parts (`(5/1/24) (7:42 PM)`) are joined.
- **Catalogue:** `data/coverage.tsv` credits rows that another family's
  extractor handles (SVG, LaTeX, MHTML, sitemaps, `.tar.*`, torrents,
  known JSON and YAML schemas, Snort rules, dbt models …); an unknown row
  or format there is an error. 606 → 674 → 767 → 824 → 842 → 855 → 870 → 887 → 934 → 951 → 967 → 978 → 982 → 991 of 1008 formats
  have an extractor.
- **Shared code:** the Unity class-ID names (from the Unity YAML reader)
  and the strings of the pickle walker are reused by the games readers.
  The code page 437 decoder moved from the ZIP reader to
  the text decoders and is part of the plugin API (`decode_cp437`).
- **Developer tools:** `scripts/fixtures/games.sh` makes the games
  fixtures in a podman container (cc65, Inform 6, Tiled, omgifol, vgio,
  vpk, nbtlib, vdf; the rest written from their specifications);
  `games_oracle.py` compares the reports over a generated corpus with
  libmagic, libgme (through ffprobe), omgifol, vgio, vpk, nbtlib, pytmx,
  vdf, UnityPy and unrpa.
  `scripts/fixtures/longtail.sh` makes the long-tail
  fixtures in a podman container (makeinfo, Vim, ffmpeg, warcio, Python's
  `http.cookiejar`; the rest written by hand or from the specifications);
  `longtail_oracle.py` compares the reports over the fixtures and a
  generated corpus with pandoc, asciidoctor, docutils, lexgrog, Perl's
  `Pod::Simple`, makeinfo, python-hcl2, libmagic, ffprobe, warcio,
  `http.cookiejar` and `urllib.robotparser`.
  `scripts/fixtures/code.sh` makes the language, SPIR-V and manifest
  fixtures in a podman container (glslang for SPIR-V; the sources and
  manifests written by hand); `code_oracle.py` compares the reports with
  Pygments (language, code / comment / blank lines), spirv-dis, rpmspec,
  dpkg-parsechangelog, python-debian, bash, Bundler, Erlang, spdx-tools,
  cyclonedx-python-lib, cffconvert, python-hcl2 and the TOML, JSON5 and
  YAML parsers.
  `scripts/fixtures/media.sh` makes the image fixtures in a podman
  container (netpbm, ImageMagick, ffmpeg, exiftool, jxrlib, djvulibre,
  Pillow; the rest written from the specifications); `media_oracle.py`
  compares the reports with exiftool, ImageMagick, Pillow, olefile,
  ffprobe, djvudump, Graphviz `gc`, fig2dev, psd-tools, libmagic and the
  Python standard library.
  `scripts/fixtures/legacy.sh` makes the batch 4 fixtures in a podman
  container (arc, kgb, zpaq, macutils, sharutils, Makeself, wimlib, pex,
  the JDK, dump, Borg, clang, lld, GCC, llvm-dwp, dtc, bibutils,
  AbiWord, Gnumeric, pandoc, chmcmd, Ghostscript, under faketime
  where they record the time; on the host `aa`, `osacompile` and rustc;
  the rest written from the specifications);
  `legacy_oracle.py` compares the reports with nomarch, lsar, acefile,
  `zpaq l`, hexbin, uudecode, the shar scripts run in a scratch folder,
  Makeself's `--info`, `wimlib-imagex info`, `jmod list`, `restore -t`,
  llvm-pdbutil, llvm-dwarfdump, llvm-objdump, fdtget, bibutils, libwps
  `wks2csv`, chmlib `enum_chmLib`, ofxparse, mt-940, python-gedcom, tap.py,
  prometheus_client, beancount, tnef, cbor2, kafka-python, ffprobe, sf2utils, OpenTimelineIO,
  libmagic and the Python standard library.
- **Speed:** detection no longer guesses the character set of every
  file several times. The text sniffers (playlists, cue sheets, subtitles,
  text scores) read UTF-8 and binary heads directly and run the guess only
  for text in a legacy encoding, and the last guess is reused while the
  input is the same. With the `minimal` profile, one core describes about
  2,700 test fixtures a second, up from 1,300 (the plan's target is 2,000).
- **Worker thread:** with a file deadline, each calling thread now keeps
  one extraction worker and reuses it from file to file, instead of starting
  a thread per file. A worker that overruns its deadline is abandoned and the
  next file gets a new one. With the `minimal` profile, one core describes
  about 3,000 fixtures a second (from 2,800), eight threads about 2,500 a
  second per core (from 2,100).
- **Benchmarks:** `cargo bench --features full --bench families` times
  extraction per format family over the test fixtures in memory, for the
  `minimal` and `standard` profiles (criterion, a development dependency
  only). `whiff-dev throughput [PATHS] --profile minimal --threads N
  --min 2000` reports files per second per core over a corpus on disk and
  the slowest formats.
- **Miri:** `scripts/miri.sh` runs the unit tests of the container, codec,
  metadata, text and detection layers under Miri (nightly), which checks the
  unsafe and SIMD code of the dependencies they reach. A new CI job runs it.
  Six tests that take minutes under Miri (they compile the secret patterns
  or expand to a limit) are skipped there. Miri found no
  undefined behaviour.
- **Nightly fuzzing:** a scheduled workflow fuzzes every extractor each
  night in eight shards of about 30 (`whiff-dev fuzz --shard I/N`, seeded
  from their fixtures, 20 minutes each), keeping each shard's corpus between
  nights and uploading any crash. `whiff-dev fuzz` reports an input that
  runs over 60 s as a hang, and takes `--target` for cargo-fuzz.
- **Conformance:** the deadlines are four times longer in coverage builds,
  where instrumented code runs over 25 times slower.

## 0.7.0 — 2026-11-03

Fonts, columnar data and machine-learning models, scientific and medical
files, geodata, 3D and CAD: Stage 7 is complete. What was deliberately set
aside is listed in [`docs/known-gaps.md`](docs/known-gaps.md).

- **Fonts** (`common`), all in-house (WOFF2 through the existing Brotli
  decoder; no read-fonts / skrifa / allsorts):
  - TrueType and OpenType fonts, collections (`.ttc`, `.otc`), WOFF,
    WOFF2 (collections too), Embedded OpenType (header, root URLs, the
    font inside when it is not MicroType Express compressed) and Mac
    `dfont` resource files, each described from its sfnt tables: family,
    subfamily, typographic names, full and PostScript names, version,
    unique ID, manufacturer, designer, URLs, copyright, licence and
    licence URL (SIL OFL recognised), revision, units per em, creation
    and modification dates, glyph count, vendor ID, weight and width
    class, italic / bold / oblique, monospace, italic angle, x-height and
    cap height, the `fsType` embedding permission (into
    `rights.embedding`), Unicode coverage (code points and their scripts),
    variable axes and named instances, colour and bitmap glyph formats
    (COLR, CPAL palettes, SVG, sbix, CBDT), OpenType features and scripts,
    hinting and digital signatures; collections list their members. Fonts
    larger than the parse limit are read table by table;
  - PostScript Type 1 (PFB, PFA): the font dictionary and, from the
    decrypted `eexec` part, the glyph and subroutine counts; AFM metrics;
    PFM (Windows printer metrics);
  - bitmap fonts: BDF and PCF (XLFD name and properties, glyph and
    encoded character counts), Windows FNT and FON libraries (every
    face's size, weight and character set), PC Screen Font 1 and 2 (glyph
    count, cell size, Unicode table);
  - font sources: FontForge `.sfd`, Glyphs 2 and 3, UFO `fontinfo.plist`
    and Metafont `.mf` (names, version, designer, licence, embedding,
    dates, masters, instances, axes, glyph count, features).
- **Columnar data and models** (feature `data`, which now includes
  `common`), all in-house (no parquet / arrow / orc-rust / apache-avro
  crates); files are read from their footers and headers through the
  source, never loaded whole:
  - Apache Parquet (a Thrift compact reader): writer, rows, row groups, the
    schema as a type tree, codecs, encodings, sizes, column statistics
    (min, max and nulls across row groups; strings redacted like other
    sample values), key-value metadata (pandas index, Spark, Arrow) and
    encrypted footers; GeoParquet files also give their geometry columns
    (encoding, geometry types, CRS, bounding box);
  - Apache Arrow IPC files (Feather 2) and streams, Feather 1: schema,
    dictionaries, record batches, rows, body compression; ORC: version,
    writer, compression (zlib, Snappy, LZ4, Zstandard footers), stripes,
    rows, schema, column statistics, user metadata; Lance v2 data files
    (schema, rows), Vortex (version), F3 (version, checksums, Arrow schema,
    rows, row groups, embedded WebAssembly decoders);
  - Delta Lake commits (operation, engine, protocol, schema, partitions,
    files and rows added) and Iceberg table metadata (schema, partitioning,
    properties, snapshots); TFRecord (records, `tf.train.Example`
    features); R `fst` tables (columns, types, rows) and `qs` / `qs2`
    headers; pandas DataFrame pickles;
  - models, never their weights: safetensors (tensors, dtypes, parameters,
    metadata), GGUF (architecture, name, licence, context length,
    quantisation, hyper-parameters, vocabulary, tensor types), ONNX
    (producer, opsets, operator histogram, inputs and outputs, parameters;
    walked through the source, so inline weights are skipped), PyTorch
    checkpoints (ZIP and legacy: storages, storage types, TorchScript, the
    pickle's globals with `unsafe_deserialization` as for pickles), Keras
    archives, TensorFlow Lite (operators, tensors, signatures, runtime
    version), SavedModel (tags, TensorFlow version, signatures, graph ops)
    and Core ML (model type, typed inputs and outputs, author, licence,
    layers).
- **Scientific files** (feature `science`, which now includes `common`),
  all in-house (no hdf5 / netcdf / fitsrs / noodles / dicom crates);
  large files are read through the source, raw data is never decoded:
  - HDF5 (superblocks 0–3, v1 and v2 object headers, symbol-table,
    compact and dense groups, datasets with their shapes, types, layouts,
    chunks and filters, attributes) and the layouts built on it:
    NetCDF-4, AnnData `.h5ad`, Loom, MATLAB 7.3, Keras, HDF-EOS5 and
    NeXus; NetCDF classic (CDF-1, CDF-2, CDF-5) with dimensions,
    variables and CF attributes; FITS (every HDU, observation keywords,
    WCS, `CHECKSUM` / `DATASUM` verified); ASDF (tree, ndarrays, blocks);
    Zarr v2 and v3 metadata; GRIB 1 and 2 (messages, centres, parameters,
    reference times); ROOT (version, compression, keys and classes);
  - arrays and statistics: NumPy NPY and NPZ, MATLAB MAT v4 (both byte
    orders, sparse sizes) and v5 (compressed variables, structs, function
    workspaces); SPSS SAV / ZSAV (long variable names) and portable POR,
    Stata DTA (formats 113–119), SAS XPORT v5 and v8, SAS7BDAT (rows,
    columns, names, dates, host), R RDS and RData (XDR, ASCII and native
    streams; data frames, vectors, lists, S4 objects, environments,
    closures and byte code, ALTREP sequences and wrappers);
  - genomics: FASTA, FASTQ, SAM, BAM, CRAM, VCF (`vcf_variants`), BCF,
    BED and GFF / GTF; chemistry: PDB, mmCIF, MDL MOL and SDF, Tripos
    MOL2, XYZ; instruments: mzML and mzXML mass spectrometry, EDF / EDF+,
    BDF / BDF+, BrainVision headers, NI TDMS (both byte orders), VCD
    waveforms, sigrok sessions, OME-TIFF microscopy images;
  - tool outputs and electronics: Gaussian and ORCA outputs, SPICE
    netlists, LTspice schematics, Touchstone, IBIS, Liberty, LEF, DEF,
    ENVI raster headers.
- **Medical files** (feature `science`): DICOM (meta header, transfer
  syntax, SOP class, modality, equipment, study and series, image
  geometry; deflated, big-endian and mislabelled implicit-VR datasets),
  NIfTI-1 and NIfTI-2 (single file and pairs), Analyze 7.5, NRRD,
  MetaImage, HL7 v2 messages and FHIR JSON. Patient-identifying DICOM
  attributes are listed by name, their values withheld unless privacy is
  off; HL7 patient segments and FHIR personal resources are counted,
  never shown.
- **Geodata** (feature `geo`, which now includes `common`), all in-house
  (no gdal / geo / shapefile / las / proj crates); every format gives its
  bounds and CRS where it has them, and the extent in WGS84 (geographic
  CRSs, Web Mercator and UTM are reprojected in-house):
  - vector data: GeoJSON (and the 2008 `crs` member), GeoJSON text
    sequences, TopoJSON, KML and KMZ (linked documents followed), GPX,
    GML 2 / 3 and CityGML (EPSG axis order for URN and URL references),
    GeoRSS, Geocaching LOC, OpenStreetMap XML, PBF and change files,
    shapefiles and their indexes, File Geodatabase tables, FlatGeobuf,
    MapInfo TAB / MIF, WKT / EWKT, WKB / EWKB, CSV with latitude /
    longitude or WKT columns, S-57 charts (ISO 8211; object classes,
    scale, agency, bounds); GeoPackage and MBTiles now have their own
    format IDs (sniffed from the SQLite application ID) and give their
    extent;
  - tracks: Garmin FIT (sessions, records), Garmin TCX, IGC flight logs,
    NMEA 0183 logs: fixes, distance, elevation and time span; device
    serial numbers and pilots' names only with privacy off;
  - rasters: GeoTIFF and Cloud Optimized GeoTIFF (GeoKeys, geotransform,
    overviews, masks, GDAL no-data and metadata, the COG layout checked
    as GDAL's validator does), Esri ASCII grids, world files, `.prj`
    files, DTED; TIFFs with GeoTIFF tags anywhere are redirected to it;
  - point clouds: LAS 1.0–1.4, LAZ, COPC (the info record), E57 (scans,
    points, bounds; sensor serial numbers only with privacy off), Entwine
    `ept.json`;
  - tiles: PMTiles v3 (header and metadata), Mapbox vector tiles, 3D Tiles
    tilesets and `b3dm` / `i3dm` / `pnts` / `cmpt` payloads;
  - map documents: Mapbox / MapLibre styles, OGC SLD, ArcGIS layer files,
    QGIS projects (`.qgs`, `.qgz`), CZML.
- **3D and CAD** (feature `cad`, which now includes `common`), all
  in-house (no gltf / tobj / stl_io / fbxcel / dxf / step crates):
  - meshes: Wavefront OBJ and MTL, STL (ASCII and binary), PLY (ASCII and
    binary), OFF, AMF, 3MF, COLLADA, X3D, VRML, Draco: vertices,
    triangles, objects, materials, metadata and bounds;
  - scenes and assets: glTF and GLB (asset, counts, vertices, triangles,
    bounds, embedded and external resources, extensions), VRM avatars
    (title, authors, licence and usage permissions into `rights`), FBX
    (binary and ASCII: creator, applications, axes, objects), Blender
    (plain, gzip, zstd; data blocks), USD (USDA, USDC, USDZ), 3DS,
    MagicaVoxel, OpenVDB, LDraw;
  - capture and lighting: BVH and C3D motion capture, IES LM-63 and
    EULUMDAT photometry;
  - manufacturing: 3D-printing G-code (slicer, settings, print time,
    layers, temperatures) and CNC programs (tools, spindle, feeds,
    extents);
  - CAD: DXF (ASCII and binary: release, units, extents, layers, blocks,
    entities; its text into the text pipeline), DGN v7, STEP (header,
    application protocol, entities, products), IFC and IFC-ZIP (project,
    site, building, storeys, application), IGES (global section,
    entities);
  - electronics: Gerber X2, Excellon, KiCad boards and schematics, GDSII,
    OASIS; OpenSCAD sources.
- **Report:** `content.extent`, the WGS84 box a file covers (additive; the
  schema stays `whiff/1`).
- **Reclassified fixtures:** the GeoPackage and MBTiles files formerly
  under `sqlite`, and the GeoJSON and TopoJSON files formerly under
  `json`, are now identified as `geopackage`, `mbtiles`, `geojson` and
  `topojson`.
- **Plugin API:** `plugin::flatbuf` (FlatBuffers tables without a schema)
  and `plugin::protowire` (protobuf fields without a schema), shared by the
  columnar readers and the `.bfbs` extractor; `plugin::xmlwalk`, the XML
  event walker the geo and CAD extractors share; raw Snappy and LZ4 block
  codecs (`Codec::SnappyBlock`, `Codec::Lz4Block`).
- **Licences:** the SIL Open Font License (1.0 and 1.1) and the Ubuntu
  Font Licence are recognised in licence texts.
- **Developer tools:** `scripts/fixtures/fonts.sh` makes the font fixtures
  in a podman container (fontTools FontBuilder, ufoLib2 and glyphsLib,
  FontForge, bdftopcf, bdf2psf, mkeot); `font_oracle.py` compares the
  reports with fontTools, pcf2bdf, psfgettable, wrestool and FontForge
  over macOS system and application fonts and Debian font packages.
  `scripts/fixtures/columnar.sh` makes the columnar and model fixtures
  with each format's own library (pyarrow, geopandas, pylance,
  vortex-data, deltalake, pyiceberg, tfrecord, safetensors, gguf, onnx,
  torch, Keras / TensorFlow, coremltools; R fst, qs and qs2), and
  `columnar_oracle.py` compares reports with those libraries over
  generated files and the models found in /Applications and Homebrew.
  `scripts/fixtures/f3.sh` builds F3's reference writer for its fixtures.
  `scripts/fixtures/science.sh` makes the science and medical fixtures
  with each format's own tools (h5py, netCDF4, astropy, asdf, zarr,
  samtools, bcftools, eccodes, NumPy, SciPy, pyreadstat, uproot, gemmi,
  RDKit, pyEDFlib, npTDMS, pyvcd, sigrok-cli, scikit-rf, tifffile,
  pydicom, nibabel, pynrrd, fhir.resources; R and haven);
  `science_oracle.py`, `science2_oracle.py` and `science_oracle.R` compare
  the reports with those libraries and with R over generated files and
  the test data the libraries ship. `scripts/fixtures/geo.sh` makes the
  geo fixtures with GDAL / OGR, osmium, laspy, PDAL, pye57, fit-tool,
  aerofiles, pynmea2, topojson, czml3 and py3dtiles (two S-57 cells are
  public-domain NOAA charts); `geo_oracle.py` compares the reports with
  OGR, gdalinfo and GDAL's COG validator, osmium, laspy, pye57,
  fit-tool, aerofiles and shapely over a generated corpus.
  `scripts/fixtures/cad.sh` makes the 3D and CAD fixtures with trimesh,
  assimp, Blender, usd-core, PrusaSlicer, cadquery / OpenCASCADE, ezdxf,
  ifcopenshell, gerber-writer, kiutils, KLayout and others;
  `cad_oracle.py` compares the reports with trimesh, assimp, ezdxf,
  OpenCASCADE, ifcopenshell, usd-core, KLayout, c3d, py-vox-io and
  OpenVDB.

## 0.6.0 — 2026-10-31

Executables, bytecode, crypto, databases, forensic artefacts, Apple formats
and binary serialisations: Stage 6 is complete. What was deliberately set
aside is listed in [`docs/known-gaps.md`](docs/known-gaps.md).

- **Executables** (`common`), all in-house: every binary reports its kind
  (executable, shared library, object, core dump, driver, EFI image),
  architecture, bitness, byte order, entry point and target OS; its
  sections with their entropy, segments, the libraries it links and the
  symbols it imports and exports; `hardening` (PIE / ASLR, NX / DEP,
  RELRO, stack canary, FORTIFY, CFG, SafeSEH, CET, BTI / PAC, hardened
  runtime, library validation, stripped); debug information; and
  `toolchain` from a bounded scan (compilers and linkers, Go build
  information with module, dependencies and build settings, rustc
  version and commit, NSIS / Inno Setup installers, PyInstaller bundles
  with their Python version, UPX):
  - ELF executables, shared objects, relocatable objects and kernel
    modules (interpreter, `SONAME`, `RPATH` / `RUNPATH`, GNU build id, ABI
    tag, GNU properties, FDO package metadata notes, Android API level,
    the DWARF compile unit's producer and language), core dumps (signal,
    process, command line, threads, mapped files) and eBPF objects
    (programs, licence, maps);
  - Windows PE32 / PE32+ images (subsystem, link time unless the build is
    reproducible, linker and OS versions, delay-loaded libraries, exports,
    resources by type, the version information: company, product,
    description, versions, copyright, original file name; the manifest's
    requested execution level; the PDB path, GUID and age; TLS callbacks;
    the Rich header's tool records; the Authenticode signer, digest,
    signing time, timestamp and chain; installers and archives appended to
    the image, handed on), .NET assemblies (CLI runtime and metadata
    versions, IL only, strong name), COFF objects, and the MS-DOS MZ,
    NE and LE / LX headers (target OS, module name, description);
  - Mach-O executables, dylibs, bundles, kernel extensions, objects and
    dSYM files, and universal binaries (the architectures, one slice
    described): file type and flags, install name and versions, run
    paths, UUID, platform and minimum OS / SDK, build tools, source
    version, FairPlay encryption, the code signature (identifier, team,
    hash type, flags, entitlements, the CMS signer and its chain);
  - WebAssembly modules: section counts, imports by module (WASI named),
    exports, memory limits, the start function, module name, `producers`,
    target features, source maps, relocatable objects and dynamic
    libraries.
- **Bytecode** (`common`), all in-house; nothing is run, unmarshalled into
  live objects or decompiled:
  - Java class files: class-file version and Java release (preview
    features), kind (class, interface, enum, record, annotation, module),
    name, superclass, interfaces, access flags, field and method counts
    with the method names, source file, record components, permitted
    subclasses of sealed types, nest and inner classes, annotations (and
    from them Kotlin, Scala or Groovy as the source language), referenced
    packages, debug information, and a module's requires, exports, opens,
    uses, provides and main class;
  - Android DEX: version and minimum Android API level, the verified
    checksum and SHA-1 signature, counts of strings, types, prototypes,
    fields, methods and classes, the classes defined with their packages
    and source files, referenced packages, the D8 / R8 marker (tool,
    version, mode, minimum API) and Kotlin;
  - Python `.pyc` (2.0 to 3.15): the Python version from the magic number
    (development builds too), timestamp or hash-based invalidation with the
    source time, size or hash, and from a bounded `marshal` walk the source
    file, module docstring, imported modules and top-level definitions;
  - .NET assemblies, through the ECMA-335 metadata tables: assembly name,
    version, culture and public-key token, module and MVID, referenced
    assemblies, native modules and P/Invoke imports, counts of types,
    methods, fields, properties, events and resources, namespaces and
    public types, the entry point, the target framework and the assembly
    attributes (title, company, product, copyright, versions,
    `InternalsVisibleTo`), ReadyToRun images, and known obfuscators;
  - Lua 5.1 to 5.4 and LuaJIT (version, source name, stripped, number
    sizes), Erlang BEAM (module, Elixir, exports, imported modules, `vsn`,
    behaviours, compiler version, options and source, debug information),
    Emacs Lisp `.elc` (Emacs version, functions, variables, features),
    mruby (format, compiler, sections, source files), Ruby YARV (Ruby
    version, byte order, word size) and OCaml compiled files (kind and
    OCaml release).
- **Crypto** (`common`), all in-house. Key material is never reported:
  private parts are skipped unread, nothing is decrypted and no signature
  is verified:
  - X.509 certificates, as DER or in PEM bundles: subject, issuer, serial,
    validity and whether it has passed, key algorithm, size and curve,
    signature algorithm, basic constraints, key usage, extended key usage,
    alternative names, SHA-256 and SHA-1 fingerprints; certificate
    requests, revocation lists (issuer, updates, revoked count, CRL
    number), PKCS#7 / CMS signed and enveloped data (signer, digest, times,
    chain; recipients, cipher), Microsoft security catalogs (member
    count), PKCS#12 (MAC, which safes are encrypted and how, bag types,
    the certificates of unencrypted safes) and keys (PKCS#8, encrypted
    PKCS#8 with its PBES2 / PBKDF2 / scrypt parameters, PKCS#1, SEC1,
    `SubjectPublicKeyInfo`, the old `DEK-Info` PEM form): type, size,
    curve and protection;
  - SSH: public keys (one per line and RFC 4716), `authorized_keys`
    (options used), `known_hosts` (hashed and named hosts, markers; host
    names are not listed), OpenSSH certificates (type, key ID, principals,
    validity, options, CA key), OpenSSH private keys (cipher, KDF and
    rounds; the comment when unencrypted) and PuTTY `.ppk` (versions 2 and
    3, Argon2 parameters), with the fingerprint `ssh-keygen -l` prints;
  - OpenPGP, binary or armoured, and GnuPG keyboxes: keys with
    fingerprint, key ID, algorithm, size or curve, creation, expiry and
    usage from the self-signatures, revocation, user IDs and subkeys,
    secret-key protection and GnuPG stubs; messages (recipients' key IDs,
    passphrase encryption, cipher, compression, the literal file name and
    date, inside zlib / ZIP compression too) and signatures (type, issuer,
    hash, time; clear-signed text);
  - key stores: Java JKS / JCEKS (entries with alias, type, date and the
    certificate), Kerberos keytabs (principals, encryption types, key
    versions; user principals hidden by strict privacy), KeePass 2 (KDBX
    3 / 4: cipher, compression, AES-KDF or Argon2 parameters) and KeePass 1
    headers;
  - JSON Web Tokens (JWS / JWE header, registered claims with times and
    expiry, the other claims' names), JSON Web Keys and key sets (type,
    curve, size, use, ID, whether a private part is present), age files
    (recipient types, scrypt work factor), minisign and signify keys and
    signatures (key ID, algorithm, comments, KDF) and TLS key logs (labels
    and session counts only).
- **Databases** (`common`), all in-house; read without a database engine,
  nothing executed, no row data beyond the application summaries:
  - SQLite, through a read-only b-tree reader that loads pages on demand
    within the parse budget: SQLite version, page size and count, text
    encoding, journal mode, auto-vacuum, user version, application ID, free
    pages; tables with their columns (declared type, primary key, NOT NULL,
    foreign keys), WITHOUT ROWID, STRICT and virtual tables, indexes, views
    and triggers; row counts (exact within the budget, estimated from the
    tree's fan-out beyond it); and the application: GeoPackage contents,
    MBTiles metadata, Chromium and Firefox histories (visit counts and
    date range, never URLs), cookie and login stores (counts only), Core
    Data entities, Apple Photos and Messages, Lightroom catalogs, Anki
    collections, iOS backup manifests, SpatiaLite, Fossil and Android app
    databases. Also SQLite write-ahead logs (frames, commits, pages) and
    rollback journals;
  - dBASE / FoxPro / Visual FoxPro tables: variant, last update, record
    count and size, code page, memo file, fields and deleted records;
  - Microsoft Access (Jet 3 to ACE 16): engine and Access version, code
    page, creation date, encoding, and from the `MSysObjects` catalog the
    user tables with row counts and columns, linked tables, queries,
    forms, reports, macros and modules (macros and VBA modules report the
    `macros` risk);
  - from their headers: DuckDB (storage and library version, blocks), LMDB
    (map and page size, entries, depth, transaction), Berkeley DB (access
    method, version, page size, pages), LevelDB and RocksDB tables (format
    and RocksDB's properties: entries, sizes, column family, comparator,
    compression, creation time), Redis RDB snapshots (versions, keys per
    database), PostgreSQL `pg_dump` custom archives (versions, database,
    compression, the table of contents by object type, schemas and
    tables), MySQL / MariaDB `.frm` (engine, server version), InnoDB `.ibd`
    tablespaces, MyISAM / Aria indexes and H2 MVStore files.
- **Forensic artefacts** (feature `forensics`), all in-house; counts, time
  ranges and identifying facts, never the content (user names in paths are
  hidden when privacy is strict):
  - packet captures: pcap (micro- and nanosecond), pcapng (OS, hardware,
    application, interfaces, block counts, comments, decryption secrets)
    and btsnoop: packets, bytes, truncation, time range, and with the
    `full` profile a protocol histogram;
  - Windows event logs: EVTX (version, chunks, dirty / full, record count
    and range, time range, and from each record's binary XML template the
    channels, providers, event IDs, levels and computer count) and EVT;
  - registry hives: version, dirty, last written, embedded file name, key
    and value counts, the hive's kind, and for SOFTWARE / SYSTEM / SAM /
    Amcache the Windows product, build, install date, control set, time
    zone and account or file counts;
  - shell artefacts: shortcuts (target, arguments, working folder, the
    target's times and attributes, volume or share, tracker machine ID and
    droid time, known folder), jump lists and custom destinations, Recycle
    Bin `$I` files, and Prefetch for Windows XP to 11 (LZXPRESS Huffman
    decompression in-house: executable, hash, run count, last run times,
    volumes, files loaded); shortcuts that start a command interpreter with
    arguments report the new `script_shortcut` risk;
  - dumps: minidumps (Windows, Breakpad, Crashpad: system, exception and
    the module it hit, modules, threads, process), Windows kernel crash
    dump headers (bug check), LiME images and hibernation files;
  - `$MFT` files (record counts, deleted records, time ranges, extension
    histogram), Linux utmp / wtmp / btmp, systemd journals, Snort unified2
    alerts, Snort / Suricata rule files, HAR archives (credential-carrying
    requests flagged), Apple `.ips` crash reports, Zeek logs, FSEvents
    pages and ESE database headers.
- **Apple formats** (`common`; property lists through the `plist` crate
  after a bounded first pass, the rest in-house):
  - property lists, XML, binary and old-style: encoding, top-level keys,
    value count, depth and an inferred schema, and what the common kinds
    hold: bundle `Info.plist` (identifier, name, version, build,
    executable, minimum OS, SDK and Xcode, document and exported types, URL
    schemes, privacy usage keys, App Transport Security, `LSEnvironment`),
    launchd jobs (label, program, run conditions), `NSKeyedArchiver`
    archives (objects, root class, class histogram), configuration
    profiles, signed or not (identifier, organisation, scope, removal
    date, payload types, signer; root certificates and embedded passwords
    flagged, never shown), provisioning profiles (team, app ID, platforms,
    dates, distribution kind, device count, entitlements, signer),
    Shortcuts and Automator workflows (actions; script actions flagged)
    and iOS backup `Info.plist` / `Manifest.plist` / `Status.plist`
    (device model, iOS version, backup date, encryption; device name,
    serial number and identifiers only with privacy off);
  - `.strings` (text, UTF-16 or compiled), `.stringsdict` (plural
    categories) and `.xcstrings` string catalogs (source language,
    languages, translation states), with the source text as body text;
  - `.DS_Store` (entry names, record types, view style, cached
    modification dates), bookmark data and Finder alias files (target
    path, name, kind and creation date, volume; the stored user name only
    with privacy off), AppleDouble and AppleSingle files (original name,
    Finder type and creator, dates, resource fork, extended attributes
    with the quarantine agent and download URLs);
  - compiled asset catalogs (`Assets.car`: CoreUI and storage versions,
    build time, authoring tool, platform, key format, asset names,
    appearances, rendition types) and Xcode projects and workspaces
    (targets and product types, configurations, deployment targets, SDKs,
    Swift versions, bundle identifiers, teams, Swift packages, script
    phases).
- **Binary serialisations and data formats** (`common`), all in-house;
  self-describing formats are decoded to a bounded tree for the same
  report JSON gets (top-level type and keys, documents in a stream,
  inferred schema, value count, depth, tags and extension types), and
  string values go to the secret and privacy scan:
  - MessagePack, CBOR (indefinite lengths, tags, dates), BSON documents
    and `mongodump` streams (ObjectId time range), UBJSON, Smile (shared
    names and values), Amazon Ion binary and text (symbol tables,
    annotations), bencode with torrent facts (name, files, size, piece
    length, trackers, private flag, info hash), PHP `serialize()` output,
    Minecraft NBT (Java and Bedrock byte orders);
  - Python pickles by an opcode walk that never unpickles (protocol,
    globals with `STACK_GLOBAL` resolved through the memo, what the
    globals say it holds: pandas, NumPy, scikit-learn, PyTorch …) and Java
    serialization streams by their grammar (classes, objects, arrays,
    strings, enum constants, proxy interfaces); known gadget classes and
    pickle globals that run code report the new `unsafe_deserialization`
    risk, as do PHP gadget-chain classes;
  - Avro containers (writer schema, codec, blocks, records) and schemas,
    protobuf messages without a schema (field numbers and wire types,
    nested messages guessed, length-delimited streams), FlatBuffers binary
    schemas, generic BER / DER (element tree, tags, object identifiers),
    Android binary XML and `resources.arsc` (also inside APKs), Godot
    scenes and resources, Unity YAML assets and `.meta` files;
  - text data formats: RON, KDL, HOCON, EDN, S-expressions, protobuf text
    format; Thrift, Cap'n Proto, FlatBuffers, Dhall, Jsonnet and CUE are
    read as source languages (`.edn` moved from Clojure to the EDN reader).
- **Signatures:** a shared reader for DER (and the BER indefinite lengths
  Apple uses), X.509 certificates (subject, issuer, serial, validity, key
  algorithm, size and curve, signature algorithm, CA and path length, key
  usage, extended key usage, alternative names, SHA-256 and SHA-1
  fingerprints) and CMS `SignedData` (signer,
  digests, signing time, RFC 3161 and legacy countersignature timestamps).
  Signatures are described, not verified; key material is never reported.
- **Risks:** `packed_executable`, `writable_executable_memory`,
  `tls_callbacks`, `weakened_runtime`, `requests_elevation`,
  `obfuscated_code`, `unprotected_key` (a private or secret key stored
  without a passphrase) and `weak_cryptography` (RSA / DSA under 2048
  bits, MD5 or SHA-1 signatures, DES or RC4 Kerberos keys, unsigned
  tokens), `installs_root_certificate` (configuration profiles),
  `shell_action` (Shortcuts and Automator actions that run scripts) and
  `unsafe_deserialization` (pickle globals that run code, Java and PHP
  gadget classes); Mach-O and provisioning-profile `get-task-allow`
  reports `debuggable`. JWTs, TLS key logs and configuration profiles
  holding passwords report `embedded_secret`.
- **Plugin API:** `plugin::proplist` parses property lists with limits on
  depth and on the values shared references expand to (the `plist` crate
  guards against cycles only); `plugin::user_path` (hide the user name in
  profile paths) moved from the forensic group.
- **Fixes:** the DBF reader no longer reads past a header shorter than
  32 bytes or underflows on a dBASE 7 header shorter than 68 bytes (found
  by the fuzz smoke job).
- **Developer tools:** `scripts/fixtures/executables.sh` builds the
  executable fixtures with gcc, clang, mingw-w64, osslsigncode, makensis,
  wat2wasm and gdb (in a podman container) and with the macOS toolchain
  and codesign; `craft_executables.py` writes the MS-DOS, NE, LE and .NET
  headers. `exec_oracle.py` compares the reports with readelf,
  llvm-readobj, osslsigncode, wasm-objdump, lipo, otool and codesign.
  `scripts/fixtures/bytecode.sh` builds the bytecode fixtures with javac,
  d8, CPython 3.8 to 3.14, luac 5.1 to 5.4, LuaJIT, erlc, Emacs, mrbc,
  Ruby, ocamlc and the .NET SDK (in podman containers), and
  `bytecode_oracle.py` compares the reports with javap, CPython's
  `marshal` and `dis`, `beam_lib` and dnfile.
  `scripts/fixtures/crypto.sh` makes the crypto fixtures with openssl,
  ssh-keygen, puttygen, gpg, keytool, keepassxc-cli, age, minisign and
  signify (in a podman container), and `crypto_oracle.py` compares the
  reports with openssl, ssh-keygen, puttygen, gpg, keytool and klist.
  `scripts/fixtures/db.sh` makes the database fixtures with sqlite3, GDAL,
  the Python dbf package, Jackcess, DuckDB, LMDB, Berkeley DB, RocksDB,
  LevelDB, Redis, PostgreSQL, MariaDB and H2 (in a podman container), and
  `db_oracle.py` compares the reports with SQLite itself on 100 generated
  databases and system files, with ogrinfo, mdbtools and each engine's
  own tools.
  `scripts/fixtures/forensic.sh` takes MIT-licensed samples (Eric
  Zimmerman's test sets, rust-minidump's dumps) and makes the rest with
  text2pcap, editcap, hivexregedit, pylnk3, ntfs-3g, utmpdump and
  systemd-journal-remote (in podman containers); `forensic_oracle.py`
  compares the reports with python-evtx, regipy, LnkParse3,
  windowsprefetch, minidump, idstools and capinfos.
  `scripts/fixtures/apple.sh` makes the Apple fixtures with plutil,
  genstrings, actool, ditto and Swift on macOS (and openssl and ds_store
  in a podman container); `apple_oracle.py` compares the reports with
  plistlib, plutil, assetutil, `security cms` and ds_store over system
  folders and /Applications. `scripts/fixtures/binser.sh` makes the
  serialisation fixtures with each format's own library or tool
  (msgpack, cbor2, bson, py-ubjson, amazon.ion, bencode.py, nbtlib,
  pickle, fastavro, mktorrent, PHP, OpenJDK, Jackson, protoc, flatc,
  openssl), and `binser_oracle.py` checks generated documents against
  them.

## 0.5.1 — 2026-10-27

Software packages and installers, and disk images: Stage 5 is complete.
What was deliberately set aside is listed in
[`docs/known-gaps.md`](docs/known-gaps.md).

- **Packages:** one set of facts for every package format — ecosystem,
  name, version, release, architecture, summary and description, licence,
  authors or maintainer, homepage, repository, dependencies with their
  constraints, install-time scripts (`install_script` risk) and
  signatures — and the payload listed with the archive inventory (so the
  archive risks apply) and handed on within the limits:
  - Linux: Debian `.deb` / `.udeb` (control file, maintainer scripts,
    conffiles, the DEP-5 `copyright` licence, `debsigs` signatures), RPM
    (lead, signature and main headers: digests, OpenPGP signatures,
    scriptlets, requires / provides / conflicts / obsoletes / recommends,
    the file list from the header, the cpio payload), Arch `.pkg.tar.*`
    and Alpine `.apk` (`.PKGINFO`, install scripts, Alpine signatures),
    Slackware and FreeBSD `pkg`;
  - mobile: Android APK, App Bundle (protocol-buffer manifest), APK sets
    and XAPK (binary XML manifest: package, version code and name, SDK
    levels, permissions and which are dangerous, features, components and
    exported ones, the launcher activity, the label from `resources.arsc`,
    flags; v1 / v2 / v3 / v3.1 signing schemes; DEX files, native ABIs,
    Flutter / React Native / Xamarin / Unity), iOS IPA (`Info.plist`:
    bundle id, versions, minimum OS, devices, URL schemes, privacy usage
    keys; the provisioning profile: team, expiry, entitlements,
    distribution kind; code signature, FairPlay);
  - language ecosystems: npm tarballs and Rust crates (through the
    `code.manifest` mappings), Python wheels, source distributions and
    eggs (core metadata, wheel tags, commands, `.pth` start-up hooks),
    Ruby gems (the YAML specification; native extensions), Java JAR / WAR
    / EAR / AAR (manifest, Maven coordinates, JAR signatures, the Java
    release targeted, servlets, modules), NuGet (`.nuspec`, PowerShell
    install scripts), conda (`.conda` and `.tar.bz2`);
  - Windows: Windows Installer `.msi` / `.msm` / `.msp` (summary
    information, the Property table, file / component / feature counts and
    installed size, custom actions that run code, embedded cabinets handed
    on, Authenticode), MSIX / APPX and bundles (identity, publisher,
    device families, capabilities and the restricted ones);
  - macOS: installer packages `.pkg` / `.mpkg` and plain XAR (table of
    contents, Distribution: product, components, architectures, minimum
    OS, installer JavaScript; PackageInfo: identifier, install location,
    scripts; the gzip or `pbzx` cpio payload), disk images `.dmg` (UDIF
    trailer, partitions, chunk compression, licence agreement, encrypted
    images);
  - others: Helm charts, Docker / OCI image tarballs (tags, platform,
    entry point, environment with secrets redacted, ports, labels, layers;
    `runs_as_root`), VS Code / Visual Studio extensions (`.vsix`), Firefox
    `.xpi` and Chrome `.crx` (CRX2 / CRX3 header, signatures, extension
    id; WebExtension permissions and `broad_extension_permissions`),
    Electron `.asar`;
  - Linux bundles: Snap (`meta/snap.yaml`: apps, plugs and slots, base,
    grade, confinement; install hooks), AppImage (desktop entry, AppStream
    metadata, update information, signature section) and Flatpak
    `.flatpakref` / `.flatpakrepo`. Raw `.dmg` images now report their
    partition table and file systems.
- **Disk images** (feature `forensics`, which now includes `common`):
  every image reports its own facts and then what is on the disk, read
  without mounting it: the partition table (MBR with extended partitions,
  GPT with checksums, Apple Partition Map) and each partition's file
  system (ext2 / 3 / 4, FAT12 / 16 / 32, exFAT, NTFS, HFS / HFS+ / HFSX,
  APFS with its volumes, roles and encryption, btrfs, XFS, ISO 9660, UDF,
  squashfs, swap, LVM2, LUKS, BitLocker: label, UUID, sizes, free space,
  times, features). FAT, ext, ISO 9660, UDF, squashfs, Amiga and C64
  volumes are listed with the archive inventory and their files handed on.
  - raw disks and file-system images (`.img`, `.dd`, ext, FAT floppies,
    exFAT, NTFS, HFS+, APFS, LUKS);
  - optical discs: ISO 9660 (primary volume descriptor, Joliet and Rock
    Ridge names, El Torito boot entries, EFI boot images handed on,
    isohybrid partition tables), UDF (512- and 2048-byte blocks; checked on
    revisions 1.02, 1.50 and 2.01; metadata partitions of 2.50+ are read
    but untested on a real disc; write-once discs with a virtual partition
    are described, not listed), raw 2352-byte CD images (mode 1 and mode 2),
    CloneCD control files;
  - VM disks, read through their block maps: VirtualBox VDI, VMware VMDK
    (sparse, stream-optimised, descriptor files), VHD (fixed, dynamic,
    differencing with parent locators), VHDX, QEMU QCOW / QCOW2 (zlib and
    zstd clusters, snapshots, backing files, encryption) and QED, Apple
    `.sparseimage`; OVF descriptors and OVA appliances (product, vendor,
    guest OS, CPUs, memory, disks, networks; manifest, signature);
  - forensic evidence: EnCase / Expert Witness `.E01` (case metadata,
    acquisition software, dates and device, MD5 / SHA-1; the acquired disk
    read through its chunk tables) and AFF;
  - Android sparse images (expanded through their chunks) and boot images
    (header versions 0–4 and vendor boot: command line, OS version, patch
    level, kernel version; kernel, ramdisk and device tree handed on);
  - firmware: U-Boot legacy images (checksums checked, multi-file) and FIT
    images, Intel HEX, Motorola S-record, UEFI capsules (FMP images,
    signing, firmware versions);
  - home computers: Amiga OFS / FFS volumes (`.adf`, `.hdf`) and
    Commodore 1541 `.d64`.
- **Archives:** squashfs 4.0 (gzip, LZMA, xz and zstd; fragments,
  symbolic links), listed and its files handed on.
- **Risks:** `debuggable` (Android `debuggable`, iOS `get-task-allow`).
- **Fixes:** `code.manifest` no longer reports `build_script` for a
  Cargo manifest with `build = false`.
- **Developer tools:** `scripts/fixtures/packages.sh` makes the package
  fixtures with npm, cargo, setuptools, RubyGems, Helm, the JDK (jar,
  jarsigner), the Android build tools (aapt2, d8, zipalign, apksigner) and
  hdiutil; `craft_packages.py` writes the rest (Debian, RPM, Windows
  Installer, MSIX, NuGet, CRX3, IPA, XAR / `.pkg` …) with real signatures
  from throwaway keys. The tar and cpio readers are shared with the
  package extractors. `whiff-dev catalogue` matches formats by name as
  well as by extension, and long-tail formats already handled keep their
  stage. `scripts/fixtures/disks.sh` makes the disk image fixtures with
  the Linux tools (in a podman container: mkfs, mksquashfs, xorriso,
  mkudffs, cryptsetup, ewfacquire, mkbootimg, mkimage …), hdiutil and the
  macOS newfs tools, qemu-img, amitools and the d64 package;
  `craft_disks.py` writes the rest (AFF, raw CD sectors, CloneCD, a UEFI
  capsule, stand-in kernel and AppImage runtime). `disk_oracle.py`
  compares the reports with 7-Zip, qemu-img, hdiutil, blkid, ewfinfo,
  unsquashfs, mkimage, srec_info and unpack_bootimg.

## 0.5.0 — 2026-10-25

Archives and compressed files (packages and disk images to come).

- **Compressed files:** gzip (name, time, comment, operating system,
  level, extra subfields incl. BGZF and dictzip; several members), raw
  zlib, bzip2 (several streams), xz (check, filters, dictionary; streams,
  blocks and size from the index), `.lzma`, lzip, Zstandard (window,
  content size, dictionary id, checksum, skippable frames, seekable
  format), LZ4 (frame and legacy formats), Brotli, Unix `compress` (`.Z`)
  and the Snappy framing format are decompressed and the stream inside is
  analysed in turn, so `x.tar.gz` lists the tar's entries. The stream
  does not use up a recursion level (up to three nested layers). lzop and
  LZFSE headers are read. Declared and measured sizes, trailing data and
  decompression bombs are reported.
- **Archives:** ZIP (Zip64, extended-timestamp and NTFS times, Unix modes,
  ZipCrypto and WinZip AES, comment, the system that made it, a
  self-extractor or polyglot prefix; stored, deflate, bzip2, LZMA,
  Zstandard and xz entries handed on), tar (v7, ustar, pax with global
  and extended headers, GNU long names and sparse files; checksums
  verified), 7z (plain and packed headers, folders, coders, solid blocks,
  encrypted headers; copy, LZMA, LZMA2, deflate and bzip2 folders, with
  BCJ or delta filters, handed on), RAR 4 and 5 (volume, solid, recovery
  record, lock, encrypted headers, comment; stored entries handed on),
  Microsoft Cabinet (sets of cabinets, folders; uncompressed and MSZIP
  folders handed on), LHA (header levels 0–2), ARJ, cpio (newc, crc, odc,
  binary) and `ar` (GNU and BSD names, symbol tables). Every archive
  reports the same inventory: entry, file, folder and link counts, sizes
  and ratio, methods, encrypted entries, file types, top-level folders,
  the range of modification times and the first 50 entries. ZIP names
  without the UTF-8 flag are read as code page 437.
- **Risks:** `path_traversal`, `absolute_path`, `symlink_escape`,
  `decompression_bomb` and `overlapping_entries` (Fifield's overlapping
  zip bomb), plus `double_extension` for archive entries; `trailing_data`
  now also covers archives and compressed streams.
- **Engine and plugin API:** `plugin::codec` decodes every codec above
  into at most a given number of bytes, charged to the decompression
  budget, with memory bounded by the output (LZMA dictionaries are never
  larger than it); `Context::decompress`, `decompress_mszip`,
  `emit_inner` (the stream inside a compressed file), `emit_child_prefix`
  (the start of a larger entry) and `child_room`. The ZIP reader reads
  extra fields, more methods and entries' first bytes
  (`Zip::read_prefix`). New dependencies, all pure Rust: `ruzstd`,
  `lzma-rust2` and `brotli-decompressor` (132 of 185 for the library).
- **Tests:** `tests/bombs.rs` checks that a 1 GiB zip bomb, a 42.zip-style
  nest of them (256 GiB in all), an overlapping-entry bomb, archives whose
  paths leave the target folder and a deep gzip-in-gzip chain are all
  reported within the limits; the inputs are built in memory, not kept as
  fixtures.
- **Developer tools:** `scripts/fixtures/archives.sh` regenerates the
  archive and compression fixtures with bsdtar, Info-ZIP, 7-Zip, Python's
  zipfile and tarfile, gzip, bzip2, xz, zstd, lz4, brotli, compress and
  `compression_tool`; `craft_archives.py` writes RAR, CAB, LHA, ARJ, lzip,
  Snappy, lzop and BGZF files (checked with `7zz t`).
  `archive_corpus.sh` builds a larger corpus from system folders with
  every method each tool offers, and `archive_oracle.py` compares entry
  counts, paths, types and sizes with 7-Zip's listing and uncompressed
  sizes with the reference decompressors.

## 0.4.0 — 2026-10-22

Audio, video, subtitles, playlists and scores.

- **Audio** (in-house readers, no new dependencies): MP3 / MP2 / MP1
  (frame header, Xing / Info / VBRI and LAME tags, duration from the VBR
  header, the CBR size or a bounded frame walk), AAC (ADTS) and MPEG-4
  audio (M4A, M4B, M4P, M4R: AAC profile, ALAC, Opus, FLAC, AC-3, AMR),
  FLAC (STREAMINFO, cue sheet, seek table, pictures), Ogg Vorbis / Opus /
  Speex / FLAC (headers reassembled across pages, duration from the last
  granule), WAV, Broadcast Wave (`bext`, iXML), RF64 / BW64 and Wave64,
  AIFF / AIFF-C, CAF (packet table, `info`), WMA (ASF header objects, DRM),
  WavPack, Monkey's Audio, Musepack SV7 / SV8, TTA, DSF and DSDIFF, AMR,
  Sun AU and Creative VOC. Streams report codec, profile, sample rate,
  channels and layout, bit depth, bitrate and CBR / VBR. HE-AAC reports
  its output rate and channels from the AudioSpecificConfig (SBR / PS
  signalling included), not the sample entry's. Durations, sample rates
  and channel counts agree with `ffprobe` on every fixture and on 6 615
  audio files found on a Mac (system sounds, ringtones, voice prompts,
  GarageBand and application content). Durations are the presentation
  length: the encoder priming and padding an MP4 edit list or CAF packet
  table marks are left out, where ffprobe keeps them (497 of those files).
- **Video** (in-house readers, no new dependencies): MP4 / M4V / MOV / 3GP
  / F4V / CMAF (fragmented files' durations from `mehd` or the `moof`
  run tables), Matroska / WebM / MKA / MKS (EBML; seek head, chapters,
  tags, attachments; the duration from the last cluster when the header
  has none), AVI and OpenDML, MPEG transport streams (TS, BDAV M2TS:
  PAT / PMT / SDT, stream types and descriptors, scrambling) and program
  streams (MPEG-1, MPEG-2, DVD VOB with private-stream audio and
  subpictures), FLV (AMF0 `onMetaData`, enhanced-RTMP FourCCs), WMV,
  RealMedia, Ogg Theora, and elementary streams (H.264, HEVC, MPEG-1 / 2
  video, AV1 OBU, IVF, YUV4MPEG2). Each stream reports codec and tag,
  profile, level and tier, size, display size, sample and display aspect
  ratios, frame rate and CFR / VFR, frame count, bit depth, chroma
  subsampling, colour primaries / transfer / matrix / range, HDR format
  (HDR10, HLG, Dolby Vision), mastering display and content light level,
  scan type and field order, rotation, stereo mode, bitrate, language,
  title, and default / forced flags, read from the container and the
  codec configuration (H.264 / HEVC parameter sets with VUI, `avcC`,
  `hvcC`, `av1C` and the AV1 sequence header, `vpcC` and VP8 / VP9 key
  frames, MPEG-1 / 2 sequence headers and extensions, MPEG-4 Part 2
  profiles, `colr`, `pasp`, `mdcv`, `clli`, `dvcC`). TS and PS durations
  come from the first and last presentation time stamps. Camera make,
  model and software go to `format.device`, QuickTime / ISO 6709
  locations to `content.location`, the QuickTime creation date to the
  captured date, and MP4 XMP to the XMP decoder. Durations, sizes,
  frame rates and codecs agree with `ffprobe` on 2 052 video files that
  ship with macOS and installed applications (one duration differs: an
  edit list that ends a track after the movie header's length).
- **Subtitles** (in-house readers, no new dependencies): SubRip, WebVTT,
  ASS / SSA, TTML (TTML 1 / 2, DFXP, IMSC, SMPTE-TT, EBU-TT: clock, frame,
  tick and offset times, nested time containers, agents), SAMI (classes
  and their languages), YouTube SBV, srv1 / srv2 / srv3 and json3,
  SubViewer 1 and 2, Spruce STL, MicroDVD, MPL2, LRC (ID tags, offsets,
  word times), Scenarist SCC (a CEA-608 decoder for pop-on, roll-up and
  paint-on captions), EBU STL (GSI titles, language, dates and counts; ISO
  6937 and ISO 8859 text), Blu-ray PGS and the VobSub index. Each reports
  the cue count, the first cue and the end of the last, language, title
  and author, styles and fonts, speakers, the frame rate, the markup used,
  sound-description and music cues, overlapping and out-of-order cues, and
  the format's header fields, and hands the transcript to the text
  analyzers. Codecs, cue counts and end times agree with `ffprobe` on 51
  of 52 files (the fixtures, ffmpeg's own subtitle test samples and the
  Sintel subtitles; the miss is a trimmed VobSub sample whose index points
  past its picture data). Where ffmpeg reads a format differently (it
  drops SubViewer cues whose text starts with `[`, reads LRC millisecond
  fractions and Spruce STL frames as hundredths), whiff follows the format.
- **Playlists** (in-house readers): M3U and extended M3U (IPTV attributes
  and groups), HLS master playlists (variants with bandwidth, resolution,
  codecs, frame rate and video range; renditions; I-frame variants;
  session data) and media playlists (segments and total duration, target
  duration, VOD / live, fMP4 / TS / packed audio, byte ranges, gaps,
  encryption and key formats, program date-times, ad markers,
  low-latency parts), PLS, XSPF, ASX, WPL / ZPL, CUE sheets (catalogue
  number, REM fields, files, tracks with ISRCs and index times, disc
  images), MPEG-DASH (type, duration, periods, adaptation sets,
  representations, segment addressing, DRM systems) and Smooth Streaming
  client manifests. Entries report titles, artists, albums and durations;
  locations only by file name and host, since paths name folders and users
  and query strings can carry access tokens. Remote entries count as
  external references; HLS keys and DRM systems set `security.encrypted`.
- **Subtitle text in video files:** the text of SubRip, ASS / SSA and
  WebVTT tracks in Matroska and WebM (zlib and header-stripping
  compression included), and of 3GPP timed text, QuickTime text and
  WebVTT tracks in MP4 / MOV, is read into cues. Each subtitle stream
  reports its cue count and the end of its last cue, and the text of one
  track (the default one that is not forced) goes to the text analyzers.
  Matroska blocks of other tracks are skipped by their headers; the walk
  is skipped in the `minimal` profile and stops at its block, byte and
  time limits with a warning.
- **Scores** (in-house readers): Standard MIDI files (formats 0, 1 and 2),
  karaoke `.kar` and RIFF MIDI: division, tracks with names and
  instruments, the tempo map and the duration it gives, time and key
  signatures, General MIDI program names, percussion, note counts, GM /
  GM2 / GS / XG, markers (as chapters), cue points, copyright and lyrics.
  Tracker modules (MOD, XM, S3M, IT, MPTM): title, tracker, channels,
  orders, patterns, instrument and sample names, the IT song message, and
  the length of one pass, from a walk of the patterns for the commands
  that change timing. Notation: MusicXML (partwise and timewise) and
  compressed MXL, MEI, MuseScore (`.mscx`, `.mscz`), Guitar Pro 3 to 5,
  ABC (tune books too) and LilyPond: title, composer and other creators,
  rights, software, parts with instruments, staves, measures, notes and
  rests, key, time signature, tempo, repeats, length in quarter notes
  (seconds when a tempo is marked) and lyrics. MIDI durations agree with
  mido on every fixture and on 100 corpus scores rendered by music21; on
  music21's corpus (627 MusicXML / MXL scores, 1 146 ABC files) staves,
  measures and ABC tune counts agree on all, notes on 99.8 % and lengths
  in quarter notes on 97.1 %. `.abc` Alembic, `.mod` DTD and `.gpx` GPS
  files are not mistaken for scores.
- **Tags:** ID3v1 / v1.1 and ID3v2.2–2.4 (unsynchronisation, compressed
  and grouped frames, iTunes' non-syncsafe sizes, CHAP / CTOC chapters),
  Vorbis comments, APEv1 / v2, iTunes `ilst` (with free-form `----` items
  and QuickTime `keys`), RIFF `INFO`, ASF / `WM/` attributes, AIFF text
  chunks, CAF `info` and DSDIFF edited-master data are kept in their own
  names under `metadata.<standard>` and normalised into `format.tags`
  (title, artist, album, track / disc and totals, dates, genre, composer,
  label, ISRC, BPM, key, MusicBrainz ids, ReplayGain…), which fills
  `content`, `rights` and `temporal`. Cover art is described and handed
  on as an embedded file; chapters fill `format.chapters` and the outline;
  lyrics go to the text analyzers. A purchaser's Apple ID or name
  (`apID`, `ownr`) goes through the privacy setting.
- **Containers:** `plugin::mp4` (ISO base media: tracks, sample tables,
  `esds`, `ilst`, chapters, visual sample entries and their configuration
  boxes, protection schemes, movie fragments, subtitle text samples, XMP)
  and `plugin::asf` (ASF
  header objects, extended stream properties, language list) are shared
  by the audio and video extractors; the HEIF extractor uses
  `plugin::mp4`'s box iterator. A WMA file with a video stream is handed
  to the WMV extractor, and an Ogg file with a Theora stream is reported
  as Ogg video.
- **Developer tools:** `scripts/fixtures/scores.sh` regenerates the score
  fixtures with mido, music21, verovio and pyguitarpro;
  `craft_scores.py` writes the tracker modules, RIFF MIDI, ABC, LilyPond
  and MuseScore files; `score_oracle.py` compares whiff with music21 and
  mido. `whiff-dev oracle subtitles` compares subtitle
  codecs, cue counts and the end of the last cue with `ffprobe`'s packets
  (gate: 98 % of cue counts). `scripts/fixtures/subtitles.sh` regenerates
  the subtitle and playlist fixtures with ffmpeg, GStreamer, pysubs2,
  pycaption, the m3u8 library and metaflac; `craft_subtitles.py` writes
  the formats none of them does (SBV, SubViewer, Spruce STL, YouTube timed
  text, EBU STL, PGS, VobSub, hand-written playlists).
  `whiff-dev oracle media` compares durations,
  sample rates and channel counts, and the first video stream's codec,
  size and frame rate, with `ffprobe` (gate: 98 % of durations within
  0.1 s; mono HE-AAC, which ffmpeg decodes to stereo, counts as agreeing).
  `scripts/fixtures/video.sh` regenerates the video fixtures with ffmpeg,
  GStreamer's own muxers, the x264 / x265 encoders, VideoToolbox and
  `avconvert`. `scripts/fixtures/audio.sh` regenerates the audio
  fixtures with ffmpeg, LAME, flac / metaflac, speexenc, mpcenc and Core
  Audio's `afconvert`; `craft_audio.py` writes the iXML chunk and the
  Monkey's Audio, DSF and DSDIFF files no available tool writes.

## 0.3.0 — 2026-10-18

Documents, e-mail, calendars and contacts.

- **PDF** (in-house parser): cross-reference tables and streams, object
  streams, incremental updates, and a repair scan for damaged files; RC4 and
  AES (128 and 256) decryption with the empty user password, so files
  encrypted only to set permissions are read in full. Reports the Info
  dictionary, XMP, page count and sizes, outline (as headings), fonts,
  images, annotations, AcroForm / XFA fields, signatures, PDF/A, /UA and /X
  claims, permissions and per-page text. JavaScript, automatic actions,
  launch actions, form submission, remote go-to actions and executable
  attachments are `security.risks`; embedded files become children. FDF
  field names too.
- **Office Open XML** (Word, Excel, PowerPoint, Visio, with their
  templates, macro-enabled and show variants, and XLSB): core, app and
  custom properties, sensitivity labels, outline, comments, tracked changes,
  fields, hyperlinks, sheets, slides, notes and text. Macros (VBA source
  decompressed and scanned), auto-run procedures, DDE fields, external
  templates and OLE links, Excel 4.0 macro sheets and remote images are
  risks; embeddings become children.
- **OpenDocument** (text, spreadsheet, presentation, drawing, formula,
  database, chart, master document, templates and flat XML): `meta.xml`,
  outline, text, comments, tracked changes, StarBasic macros and the events
  that run them, encryption.
- **Legacy Office and other compound files** (in-house CFB and property-set
  readers): Word 97–2003 text through the piece table and its fields, Excel
  97–2003 sheets and shared strings, PowerPoint 97–2003 slide titles and
  text, Visio, Publisher, Project, Hangul HWP, Thumbs.db, VBA projects and
  encrypted OOXML containers; macros, embedded objects and Equation Editor
  objects are flagged.
- **RTF** (in-house): the `\info` group, fonts, styles and outline, text in
  every code page, comments, fields and links, pictures, tracked changes and
  protection; embedded OLE objects become children, and linked or
  auto-updating objects, DDE fields and remote includes are risks.
- **Ebooks:** EPUB 2 / 3 (OPF metadata, creators and roles, identifiers
  with ISBN checks, series, navigation document or NCX, cover, DRM and font
  obfuscation, reading-order text), Mobipocket / Kindle MOBI, AZW and AZW3
  (EXTH records, PalmDOC-compressed text), PalmDOC, FictionBook (FB2, FBZ)
  and comic book ZIPs with `ComicInfo.xml`.
- **E-mail:** EML, mbox, MHTML and Apple Mail EMLX (via `mail-parser`) and
  Outlook MSG (in-house, including compressed RTF bodies): addresses,
  dates, Received hops, SPF / DKIM / DMARC verdicts, lists, S/MIME and PGP,
  body text and attachments as children. Phishing signals are risks: a
  Reply-To on another domain, a display name naming a different address,
  link text naming another site, failed authentication, risky attachment
  names (executables, double extensions, macro documents) and password
  forms.
- **Calendars and contacts** (in-house RFC 5545 / 6350 parsers): iCalendar
  and vCalendar events, to-dos, recurrence, time zones, organizers and
  attendees, date range and alarms that run a procedure; vCard 2.1 / 3.0 /
  4.0 names, organisations, titles, e-mail domains, phone and address
  counts.
- **PostScript and EPS** (DSC comments, previews, XMP, shown text) and
  **BibTeX** (entries, types, years, DOIs). LaTeX sources now also report
  class options, packages, the abstract, included files, figure / table /
  citation counts and the body text.
- **Privacy:** `--privacy strict` (the default) keeps only the domain of an
  e-mail address and counts phone numbers and street addresses;
  `--privacy off` lists them.
- **Engine:** a container extractor can hand a file to the format it found
  inside (`detected_by: content`), so compound files are routed to Word,
  Excel, Outlook and the rest by their streams.
- **Risk categories and severities:** every `security.risks[]` entry now
  has a `category` (`active_content`, `phishing`, `external_reference`,
  `exploit`, `obfuscation`, `data_exposure`, `supply_chain`,
  `unsafe_operation`, `provenance`) and a `severity` (`info`, `low`,
  `medium`, `high`), both decided by the kind in one vocabulary
  (`src/report/risk.rs`, listed in the generated `docs/risks.md`).
  `security.risk_level` is the highest severity of a file and everything
  embedded in it; `security.embedded_risks` counts embedded files' risks by
  kind, at any depth. The LLM view shows the level and each risk's
  severity. Kinds outside the vocabulary (third-party extractors) are
  `other` / `medium`; the conformance suite fails on any in whiff.
- **Report schema:** new `DateField` values `printed`, `sent` and
  `received`, `DetectedBy::Content`, and the risk fields above (additive;
  still `whiff/1`).
- **Pure-Rust check:** `whiff-dev check-deps` fails on `-sys` crates and
  native build tools in the library's and CLI's dependency graph, and CI
  checks that the published crate holds no development tooling.
- **Developer tools:** `scripts/fixtures/documents.sh` regenerates the
  document fixtures with textutil, Ghostscript, Core Graphics and poppler,
  third-party writers (rust_xlsxwriter, simple_excel_writer, docx-rs and
  ppt-rs in `scripts/fixtures/office_gen`; Apache POI for BIFF8 workbooks,
  PowerPoint 97 slide shows and genuinely encrypted xls, ppt and OOXML),
  plus standard-library generators for the formats no local tool writes.
  Files from these independent writers showed and fixed: a false macro
  risk on every PowerPoint-saved `.ppt` (the VBA-info record is present
  without a project), slides lost after a record whose length overruns its
  container, master-slide placeholders read as slide text, packed string
  vectors in property sets (PowerPoint's `TitlesOfParts`), sheet names read
  from encrypted BIFF records, and encrypted OOXML whose directory is not
  contiguous left as a plain compound file. Excel cell notes and threaded
  comments are now counted, with their authors.
- **Release:** the release workflow now pushes the Homebrew formula and
  Scoop manifest to `baoulo/homebrew-tap` and `baoulo/scoop-bucket`, and
  publishes to crates.io only once that has succeeded.

## 0.2.0 — 2026-10-17

Images and embedded metadata blocks.

- **Image extractors (41 formats):** JPEG (JFIF, EXIF, XMP and extended
  XMP, ICC, MPF, Photoshop IRB, Adobe, quality estimate, Ultra HDR, C2PA),
  PNG / APNG, GIF, WebP, BMP, ICO / CUR, TIFF / BigTIFF, HEIC / HEIF / AVIF,
  JPEG XL, JPEG 2000 (JP2 and codestreams), TGA, PCX, Netpbm, QOI, Radiance
  HDR, OpenEXR, DDS, KTX / KTX2, Photoshop PSD / PSB (layers), GIMP XCF, SVG
  / SVGZ, EMF / WMF, and camera raw: DNG, CR2, CR3, NEF, ARW, ORF, RW2, PEF,
  RAF, SRW. Headers and structure only; pixels are never decoded.
- **Metadata blocks:** EXIF, XMP, IPTC-IIM, ICC profiles and Photoshop
  image resources are decoded wherever they are embedded, into
  `metadata.exif`, `metadata.xmp`, `metadata.iptc`, `metadata.icc` and
  `metadata.photoshop`.
- **Normalisation (MWG):** title, description, creators, copyright,
  keywords, credit, licence, capture / digitisation / modification dates and
  GPS location are reconciled across XMP, IPTC and EXIF with the Metadata
  Working Group's precedence rules (including the IPTC digest check).
- **AI provenance:** Stable Diffusion, ComfyUI and InvokeAI generation
  parameters in PNGs, and the IPTC `DigitalSourceType` for generated media,
  are reported; the prompt becomes the description and `security.risks`
  flags the image as AI-generated. C2PA manifests set `security.signed`.
- **SVG risks:** scripts, event handlers, `foreignObject`, external
  references and entity declarations are flagged.
- **Developer tools:** `whiff-dev oracle images` compares the normalised
  fields with `exiftool -use MWG`; `scripts/fixtures/` regenerates the image
  fixtures and a 200-image oracle corpus.
- MSRV is now Rust 1.89.

Fixes:

- Reports read from stdin no longer carry the source name `-`.
- The LLM view no longer lowercases date values (`T` and `Z` came out as
  `t` and `z`).

## 0.1.0 — 2026-10-16

First release.

- **Report:** one JSON document per file (`whiff/1`) with fixed sections —
  identification, system, temporal, security, rights, physical, integrity,
  content, metadata, format, embedded, diagnostics — and a JSON Schema
  (`whiff schema`).
- **Every file:** detection (registered extractors, then a ~1000-signature
  database), filesystem identity and times, permissions with owner names,
  extended attributes (macOS quarantine, "Where from", Finder tags; Windows
  `Zone.Identifier`), SHA-256 and BLAKE3, entropy, and `wc`-compatible counts
  for text.
- **Extractors (79 formats):** plain text, logs, diffs, Markdown, HTML,
  XML, RSS / Atom / JSON Feed / OPML / sitemaps, JSON / NDJSON / JSON5, YAML,
  TOML, INI / properties / dotenv, CSV / TSV, SQL, 43 programming languages,
  package manifests (npm, Cargo, Python, Go, Maven), Jupyter notebooks,
  Dockerfiles, Makefiles and unknown binary data. About 20 well-known
  configuration schemas are recognised (OpenAPI, Kubernetes, GitHub Actions,
  Docker Compose, HAR, SARIF, …).
- **Content analysis:** language, keywords, keyword frequency, outline,
  excerpt and summary; `--profile llm` prints a compact, token-budgeted view.
- **Privacy:** secrets are counted and redacted; personal data is counted,
  never listed.
- **Safety:** pure Rust with `unsafe` forbidden; read, decompression and time
  budgets; contained panics; nesting limits before recursive parsers; a
  watchdog for extractors that ignore their deadline; fuzzed.
- **Library:** `whiff::Engine` with profiles and limits; a plugin API for
  adding formats in one file, with an automatic conformance suite.
