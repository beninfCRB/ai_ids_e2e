# Build pipeline for `artikel_id.docx`

The Indonesian article is rendered from `paper/artikel_id.md` with pandoc and
then post-processed into an IEEE-style **two-column** layout.

```bash
cd paper
bash build/build_docx.sh
```

Pipeline:

| File | Purpose |
|---|---|
| `reference_id.docx` | Pandoc reference document: Times New Roman 11 pt, Heading 1 (13 pt bold), Heading 2 (11.5 pt bold italic), centered italic captions, `id-ID` language. |
| `number_captions.lua` | Prefixes captions with `Tabel N.` / `Gambar N.` (pandoc's cross-reference numbering is disabled for docx). |
| `fix_layout.py` | WordprocessingML post-processing, see below. |

What `fix_layout.py` does to `word/document.xml`:

1. The title block (judul, identitas penulis, Abstrak, Kata kunci) is a
   **single-column** section; a continuous section break placed inside the
   "Kata kunci" paragraph starts the **two-column** body (`w:cols w:num="2"`).
2. Images are capped at one column width (2 900 000 EMU ≈ 8,0 cm) so they
   never overflow the column.
3. Tables with **4 or more columns** are wrapped in a continuous
   single-column section, so wide tables span the full page width the way
   they do in IEEE papers. Narrow tables (2–3 columns) stay in the column.

There is no table of contents: the Tugas 4 brief's sistematika
(Judul → Abstrak → I–V → Daftar Pustaka) follows the IEEE conference
template, which has none.

Word/LibreOffice will show the layout exactly as built; macOS QuickLook only
previews page 1 and renders the document as a single column, so use Word or
LibreOffice to check the two-column body.
