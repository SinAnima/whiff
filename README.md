# whiff

[![crates.io](https://img.shields.io/crates/v/whiff.svg)](https://crates.io/crates/whiff)
[![docs.rs](https://img.shields.io/docsrs/whiff)](https://docs.rs/whiff)
[![CI](https://github.com/SinAnima/whiff/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/SinAnima/whiff/actions/workflows/ci.yml)
[![MSRV](https://img.shields.io/crates/msrv/whiff)](https://github.com/SinAnima/whiff/blob/main/docs/stability.md#minimum-supported-rust-version)
[![Downloads](https://img.shields.io/crates/d/whiff.svg)](https://crates.io/crates/whiff)
[![License: MIT](https://img.shields.io/crates/l/whiff.svg)](https://github.com/SinAnima/whiff/blob/main/LICENSE)

<img width="800" height="447" alt="whiff" src="https://github.com/user-attachments/assets/e776d2c0-e0b5-49f4-b90e-3f7f58271055" />

**whiff** (verb): to catch the scent of something. Point `whiff` at any file and get back one JSON document describing it: what it is, where it came from, who made it and when, what rights apply, what is risky about it, and a compact, LLM-ready view of its content.

- **More than 1,000 formats**: documents, e-mail, images, audio and video, archives, executables, certificates, databases, source code, and behind features forensic artefacts, columnar data and ML models, scientific, geo, CAD and game files. Anything else is still identified by signature.
- **Safe on untrusted input**: pure Rust with no unsafe code, nothing is run, decrypted or unpacked to disk, and every file has read, decompression and time budgets.
- **Private by default**: personal data is masked and secrets are redacted unless you ask otherwise.
- **Prompt-injection checks** for text that will be read by a language model.

## Install

```sh
brew install SinAnima/tap/whiff                                      # macOS, Linux
scoop bucket add sinanima https://github.com/SinAnima/scoop-bucket   # Windows
scoop install whiff
asdf plugin add whiff https://github.com/SinAnima/asdf-whiff.git && asdf install whiff latest
mise use -g github:SinAnima/whiff
curl -fsSL https://raw.githubusercontent.com/SinAnima/whiff/main/scripts/install.sh | bash
cargo install whiff --features full                                  # from source
```

Release binaries (Linux static, macOS, Windows) include every format collection. In GitHub Actions: `uses: SinAnima/whiff/.github/actions/setup-whiff@main`.

## Quick start

```sh
whiff notes.md                        # one report (pretty-printed on a terminal)
whiff ~/projects/app                  # a directory (honours .gitignore): one JSON report per line
curl -s https://example.org/ | whiff -    # stdin: detected from the content alone
whiff --profile llm README.md         # compact, token-budgeted view for language models
whiff --profile minimal disk.iso      # fast: no hashing or text analysis
whiff investigate ./knowledge/        # also look for prompt injection
whiff formats                         # formats this build reads
whiff schema                          # JSON Schema of the report
```

`whiff --profile llm guide.md` on a Markdown file with YAML front matter prints (abridged):

```json
{
  "format": "Markdown (markdown)",
  "title": "A Guide to the Old Harbour",
  "authors": ["Ada Example", "Ben Sample"],
  "language": "en",
  "dates": ["published: 2026-09-14", "modified: 2026-10-01T09:30:00+02:00"],
  "physical": { "lines": 48, "words": 158 },
  "rights": { "license": "CC-BY-4.0", "creators": ["Ada Example", "Ben Sample"] },
  "keywords": ["harbour", "boats", "quay", "harbour cafe", "fishing boats", "lighthouse"],
  "summary": "The old harbour is where the fishing boats come home. This guide covers the walk along the quay, the boats you will see and where to eat.",
  "outline": ["The Old Harbour", "  Walking the quay", "    Things to bring", "  Boats", "  Food"],
  "details": { "links": { "internal": 1, "external": 1 }, "tasks": { "total": 3, "done": 1 } }
}
```

<details>
<summary><b>More examples: images, executables, columnar data</b></summary>

Images get EXIF, XMP, IPTC and ICC decoded and reconciled into the normalised fields. `whiff --profile llm harbour.jpg`:

```json
{
  "format": "JPEG image (jpeg)",
  "title": "Old harbour",
  "authors": ["Mira Castell"],
  "dates": ["captured: 2024-05-01T19:42:10+02:00"],
  "physical": { "pixels": "96x64" },
  "rights": { "copyright": "(c) 2024 Mira Castell, CC BY 4.0", "license": "https://creativecommons.org/licenses/by/4.0/" },
  "keywords": ["harbour", "boats", "dusk"],
  "details": { "process": "baseline", "chroma_subsampling": "4:2:0", "quality_estimate": 85 }
}
```

Executables report architecture, libraries, imports, hardening and toolchain. `whiff --profile llm tides-gcc-hardened`:

```json
{
  "format": "ELF executable / shared object (elf)",
  "details": {
    "bits": 64, "architecture": "arm64", "kind": "executable",
    "libraries": ["libc.so.6", "ld-linux-aarch64.so.1"],
    "imports": ["__libc_start_main", "__snprintf_chk", "__stack_chk_fail", "puts", "strcmp"],
    "hardening": { "nx": true, "pie": true, "relro": "full", "stripped": true, "stack_canary": true, "fortify": true },
    "toolchain": { "compilers": ["GCC: (Debian 14.2.0-19) 14.2.0"] }
  }
}
```

Columnar data, scientific files, geodata and 3D models are read from their headers, footers and indexes, never loaded whole. `whiff --profile llm readings-snappy.parquet`:

```json
{
  "format": "Apache Parquet (parquet)",
  "details": {
    "created_by": "parquet-cpp-arrow version 26.0.0", "rows": 120, "row_groups": 3,
    "columns": { "station": "string", "at": "timestamp[ms, UTC]", "height_m": "double" },
    "codecs": ["snappy"],
    "statistics": { "height_m": { "min": 0.699, "max": 4.343, "nulls": 0 } }
  }
}
```

</details>

## What each report contains

- **For every file:** identification (format, MIME, how it was detected), system facts (size, times, owner, permissions, extended attributes such as macOS quarantine and "Where from", Windows `Zone.Identifier`), hashes, entropy and risk signals.
- **For anything readable:** word counts, language, keywords, an excerpt and, with the `full` and `llm` profiles, a summary.
- **Format details**, for example:
  - documents: properties, outline and text;
  - images: GPS location and camera settings;
  - PDFs, Office files and e-mail: macros, JavaScript and phishing signals;
  - archives: entries listed, never extracted;
  - certificates and keys: who they name and how they are protected, never the key itself;
  - Python pickles and Java serialization: walked without being loaded;
  - ML models: architecture and parameter counts, never the weights.
- **Embedded files** (attachments, archive entries) as nested reports.

Risks carry a `category` (`active_content`, `phishing`, `exploit`, …) and a `severity` from `info` to `high`; [docs/risks.md](https://github.com/SinAnima/whiff/blob/main/docs/risks.md) lists every kind.

## Prompt injection

`whiff investigate` (alias `whiff scan`) looks for text written to steer a language model that will later read the file. Examples are "ignore all previous instructions", requests for the system prompt, fake chat-role markers, notes addressed to "the AI", and instructions in invisible Unicode tag characters. It checks all extracted text, metadata values and embedded files.

- **Languages:** English, plus French, Spanish, German, Italian and Portuguese overrides.
- **Disguises:** zero-width and bidi characters, look-alike letters, leetspeak, base64 and hex are seen through.
- **Hidden text:** hidden HTML, hidden Word runs, deleted revisions, hidden sheets and slides. It raises a finding's confidence.

```sh
whiff scan ./knowledge/ --fail-on medium                          # exit 3 on a medium or high finding
whiff scan ./knowledge/ --fail-on medium --min-confidence medium  # ... but not for quoted mentions
whiff scan ./knowledge/ --require-complete                        # exit 3 if any text could not be scanned
```

A finding is evidence, not a verdict. `status` (was anything found) and `coverage` (how much was looked at) are kept apart, so a file whiff could not read is never "clean". Lexical rules miss rephrased attacks; the measured recall and false-positive rates are in [docs/investigate-measurement.md](https://github.com/SinAnima/whiff/blob/main/docs/investigate-measurement.md).

More: [what each format covers](https://github.com/SinAnima/whiff/blob/main/docs/investigate-coverage.md), [a twelve-chapter tutorial on the code](https://github.com/SinAnima/whiff/blob/main/docs/tutorials/investigating-prompt-injection-with-rust.md) and [a library example](https://github.com/SinAnima/whiff/blob/main/examples/investigate.rs).

## Options

<details>
<summary>All options (defaults in brackets; limits are those of the <code>standard</code> profile)</summary>

```text
-p, --profile <minimal|standard|full|llm>   how much work per file [standard]
    --max-tokens <N>        token budget of the LLM view [800]
    --jsonl / --pretty      one compact report per line / indented JSON [jsonl for several files, pretty for one on a terminal]
    --max-depth <N>         recursion depth into embedded files [1]
    --timeout <DURATION>    deadline per file: 30s, 500ms, 2m or none [30s]
    --max-bytes <SIZE>      bytes extractors may read per file [256MiB]
    --hash <LIST>           sha256, blake3, a comma list, or none [sha256,blake3]
    --only <ID> / --skip <ID>   run only / never run these extractors or groups (repeatable) [all]
    --format <ID>           force a format id instead of detecting [detect]
    --provenance            record which source set each normalised field [off]
    --privacy <strict|off>  personal data masked, or listed as found [strict]
    --redaction <on|off>    secrets redacted, or left as found [on]
    --hidden / --no-ignore  walk hidden files / ignore .gitignore when walking directories [off]
-j, --jobs <N>              worker threads [number of CPUs]
    formats --json          the format list as JSON
    investigate / scan      also look for prompt injection; takes every option above, plus:
      --check <CHECK>       check to run (repeatable): prompt-injection [all]
      --fail-on <low|medium|high>   exit 3 when a finding is this severe or worse [off]
      --min-confidence <low|medium|high>   with --fail-on, count only findings this sure or surer [low]
      --require-complete    exit 3 when any text could not be scanned [off]
```

Exit codes: 0 success, 1 an input could not be read, 2 bad arguments, 3 an `investigate` policy was met.

</details>

## Privacy

Secrets (keys, tokens, passwords) and personal data (e-mail addresses, phone, card and account numbers, user names in paths) are always counted. Two switches decide what is shown:

| | `--redaction on` (default) | `--redaction off` |
|---|---|---|
| **`--privacy strict`** (default) | personal data masked, secrets redacted | personal data masked, secrets as found |
| **`--privacy off`** | personal data as found, secrets redacted | everything as found |

Key material from key files is never copied into a report.

## Library

```toml
whiff = "1"
# or, without the CLI's dependencies:
whiff = { version = "1", default-features = false, features = ["common"] }
```

```rust
let engine = whiff::Engine::new();
let report = engine.extract_path("Cargo.toml")?;
println!("{}", serde_json::to_string_pretty(&report)?);
let compact = report.llm_view(800); // about 800 tokens
```

Use `Engine::builder()` to set options and limits, and `whiff::plugin` to add your own extractors and analyzers. The API reference is on [docs.rs](https://docs.rs/whiff).

## The report

Every report has the same top-level sections: `whiff`, `source`, `identification`, `system`, `temporal`, `security`, `rights`, `physical`, `integrity`, `content`, `metadata`, `format`, `embedded` and `diagnostics`. Empty fields are left out. The schema is [docs/schema/whiff-1.schema.json](https://github.com/SinAnima/whiff/blob/main/docs/schema/whiff-1.schema.json), and `whiff schema` prints it.

## Feature flags

| Feature | Default | Adds |
|---|---|---|
| `common` | yes | text and markup, data and config files, source code and manifests, images, documents and ebooks, e-mail, audio, video and subtitles, archives and packages, executables and bytecode, certificates and keys, databases, Apple formats, binary serialisations, fonts |
| `cli` | yes | the `whiff` binary |
| `forensics` | no | disk images, file systems, VM disks, packet captures, event logs, registry hives and other artefacts |
| `data` | no | columnar data (Parquet, Arrow, ORC, Delta Lake, Iceberg …) and ML models (safetensors, GGUF, ONNX, PyTorch …) |
| `science` | no | HDF5, NetCDF, FITS, Zarr, genomics, chemistry, instruments, DICOM, NIfTI, FHIR … |
| `geo` | no | GeoJSON, KML, GPX, shapefiles, GeoTIFF, LAS / LAZ, PMTiles, map styles … |
| `cad` | no | glTF, OBJ, STL, USD, FBX, Blender, STEP, IFC, DXF, KiCad, G-code … |
| `games` | no | cartridge ROMs, chiptunes, game archives and packs, engine assets and projects |
| `full` | no | all of the above |

[File_FORMATS.md](https://github.com/SinAnima/whiff/blob/main/File_FORMATS.md) lists every format, and [docs/metadata-extracted.md](https://github.com/SinAnima/whiff/blob/main/docs/metadata-extracted.md) shows what is extracted from each.

## Stability

The command line, the `whiff/1` report and the library API follow semantic versioning. Within `whiff/1` the report only grows. The minimum supported Rust version is 1.89, and it is raised only in a minor release. [docs/stability.md](https://github.com/SinAnima/whiff/blob/main/docs/stability.md) has the details, [docs/known-gaps.md](https://github.com/SinAnima/whiff/blob/main/docs/known-gaps.md) lists what was deliberately left out, and the [CHANGELOG](https://github.com/SinAnima/whiff/blob/main/CHANGELOG.md) covers each release.

## Contributing

Adding a format is one file. See [CONTRIBUTING.md](https://github.com/SinAnima/whiff/blob/main/CONTRIBUTING.md).

## Licence

MIT. See [LICENSE](https://github.com/SinAnima/whiff/blob/main/LICENSE).
