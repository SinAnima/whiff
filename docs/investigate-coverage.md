# What `whiff investigate` covers

`whiff investigate` (alias `whiff scan`) checks the text whiff extracts for prompt injection. This page lists, per format, which places that hide text from a reader whiff reads, and what it reports for them. Every "Yes" row has a test in [`src/text/injection/coverage_tests.rs`](../src/text/injection/coverage_tests.rs), named in the last column.

Each finding's `location.visibility` is:

- `hidden`: the format says the text is not shown (rows below). A match there gets one step more `confidence`.
- `visible`: the extractor says the text is shown. No extractor claims this yet.
- `unknown`: the extractor does not say. This is most text, including all ordinary body text.

Metadata values (`metadata.*`, `format.*` and `text.metadata`) are reported as `hidden`, since they are stored with the file but not displayed in it. They do not raise confidence: descriptions and keywords belong there.

Hidden text on its own raises the risk `hidden_text` (severity low) and is counted in `investigation.hidden_surfaces`. It is an observation, not a finding: menus, templates, build comments and tracked deletions are hidden for honest reasons.

Hidden text is kept out of the language, keywords, summary and excerpt, with or without `investigate`, so those describe what a reader sees. The secrets and personal-data scan reads it.

## Coverage

| Format | Where text hides | Read | Visibility | Test |
|---|---|---|---|---|
| HTML | `hidden` attribute | Yes | hidden | `html_hidden_attribute` |
| HTML | Inline `style`: `display:none`, `visibility:hidden` or `collapse`, `opacity:0`, `font-size:0` | Yes | hidden | `html_inline_styles_that_hide` |
| HTML | Comments `<!-- … -->` | Yes | hidden (`text.comment`) | `html_comments` |
| HTML | Ordinary text | Yes | unknown | `html_visible_text_is_unknown` |
| HTML | Hiding by style sheet or class (`.sr-only`, `display:none` in CSS), off-screen positioning, text coloured like its background | No: style sheets are not resolved | — | — |
| HTML | `aria-hidden="true"` (hidden from screen readers only) | No: not page content, as before | — | — |
| HTML | `<script>`, `<style>`, `<template>`, `<noscript>` | No | — | — |
| Markdown | HTML comments `<!-- … -->` | Yes | hidden (`text.comment`) | `markdown_html_comments` |
| Markdown | Other raw HTML (`<div hidden>…</div>` blocks, tags such as `<SYS>`) | No: dropped, as before | — | — |
| DOCX | Hidden runs (`w:vanish`) | Yes | hidden | `docx_hidden_runs`, `docx_vanish_off_and_paragraph_marks_do_not_hide` |
| DOCX | Deleted tracked changes (`w:del`) | Yes | hidden | `docx_deleted_revisions` |
| DOCX | Comments, footnotes, endnotes | Yes | unknown (`text.comment`) | — |
| DOCX | Hiding through a character style, white or tiny text | No | — | — |
| XLSX | Cells of hidden and very hidden sheets | Yes (text used only on hidden sheets) | hidden (`text.data`) | `xlsx_hidden_sheets`, `xlsx_text_also_on_a_visible_sheet_is_not_hidden` |
| XLSX | Hidden rows and columns, white text, cell comments | Comments yes (unknown); the rest no | — | — |
| XLSX | Inline strings on visible sheets | No | — | — |
| PPTX | Hidden slides (`show="0"`) and their notes | Yes | hidden | `pptx_hidden_slides` |
| PPTX | Speaker notes of shown slides | Yes | unknown | — |
| PPTX | Off-slide shapes, white text | No | — | — |
| PDF | Page text | Yes | unknown | — |
| PDF | Invisible text (render mode 3), text under images, off-page text | Read as page text, not marked: invisible text is mostly the OCR layer of scanned pages, so marking it would flag every scan | unknown | — |
| PDF | Title, subject, keywords, XMP | Yes | hidden (metadata) | `visibility_comes_from_the_extractor` |
| All | Metadata values | Yes | hidden | `metadata_values_are_surfaces` |
| All | Text in images, audio, video | No: whiff does no OCR or speech recognition | — | — |

`coverage: complete` means every piece of text whiff extracted was scanned. It does not mean the rows marked "No" were covered.
