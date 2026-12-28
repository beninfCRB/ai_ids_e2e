#!/usr/bin/env python3
"""Post-process a pandoc-generated docx into an IEEE-style two-column layout.

Usage: python3 fix_layout.py artikel_id.docx

What it does (all via word/document.xml):
  1. The title block (judul, identitas penulis, Abstrak, Kata kunci) stays in a
     single-column section; a continuous section break right after the "Kata
     kunci" paragraph starts the two-column body.
  2. The body-level <w:sectPr> is set to two columns (space 425 twips).
  3. Inline images are capped to the width of one column so they never overflow.
  4. Tables with >= 4 columns are wrapped in a full-width (single-column)
     section, as wide tables do in IEEE papers.
"""
import re
import sys
import zipfile
import shutil

DOC = sys.argv[1] if len(sys.argv) > 1 else "artikel_id.docx"

with zipfile.ZipFile(DOC) as z:
    names = z.namelist()
    blobs = {n: z.read(n) for n in names}

xml = blobs["word/document.xml"].decode("utf-8")

PGSZ = '<w:pgSz w:w="11906" w:h="16838" />'
PGMAR = ('<w:pgMar w:top="1440" w:right="1100" w:bottom="1440" w:left="1100" '
         'w:header="720" w:footer="720" w:gutter="0" />')


def sect(cols, space, brk="continuous"):
    return ('<w:p><w:pPr><w:sectPr>'
            '<w:type w:val="%s" />' % brk + PGSZ + PGMAR +
            '<w:cols w:num="%d" w:space="%d" />' % (cols, space) +
            '</w:sectPr></w:pPr></w:p>')


# ---- 1. close the single-column front matter after the "Kata kunci" paragraph
# Put the section break inside the "Kata kunci" paragraph itself so that it
# adds no extra empty line. The section that ends there is single-column.
kw = re.search(r'<w:p>(?:(?!</w:p>).)*?Kata kunci(?:(?!</w:p>).)*?</w:p>', xml, re.S)
if not kw:
    raise SystemExit("paragraph with 'Kata kunci' not found")
para = kw.group(0)
sp = ('<w:sectPr><w:type w:val="continuous" />' + PGSZ + PGMAR +
      '<w:cols w:num="1" w:space="720" /></w:sectPr>')
if '<w:pPr>' in para:
    # w:sectPr is the last child of w:pPr in the schema
    para = para.replace('</w:pPr>', sp + '</w:pPr>', 1)
else:
    para = para.replace('<w:p>', '<w:p><w:pPr>' + sp + '</w:pPr>', 1)
xml = xml[:kw.start()] + para + xml[kw.end():]

# ---- 2. body-level sectPr -> two columns -----------------------------------
last = xml.rfind('<w:sectPr>')
if last < 0 or '</w:body>' not in xml[last:]:
    raise SystemExit("body sectPr not found")
body_sect = ('<w:sectPr>' + PGSZ + PGMAR +
             '<w:cols w:num="2" w:space="425" />'
             '<w:docGrid w:linePitch="360" />'
             '</w:sectPr>')
xml = xml[:last] + body_sect + xml[xml.find('</w:sectPr>', last) + len('</w:sectPr>'):]

# ---- 3. cap image widths to one column -------------------------------------
# column width = (11906 - 2*1100 - 425) / 2 = 4640 twips -> 2,946,400 EMU
MAX_CX = 2900000


def _cap(m):
    cx, cy = int(m.group(1)), int(m.group(2))
    if cx <= MAX_CX:
        return m.group(0)
    return m.group(0).split('cx="')[0] + 'cx="%d" cy="%d"' % (MAX_CX, round(cy * MAX_CX / cx))


xml = re.sub(r'<wp:extent cx="(\d+)" cy="(\d+)"', _cap, xml)
xml = re.sub(r'<a:ext cx="(\d+)" cy="(\d+)"', _cap, xml)

# ---- 4. wide tables span both columns --------------------------------------
close2 = sect(2, 425)
close1 = sect(1, 720)
out = []
pos = 0
for m in re.finditer(r'<w:tbl>', xml):
    start = m.start()
    end = xml.find('</w:tbl>', start)
    if end < 0:
        continue
    end += len('</w:tbl>')
    ncols = len(re.findall(r'<w:gridCol', xml[start:end]))
    if ncols < 4:
        continue
    cap_start = xml.rfind('<w:p>', 0, start)
    if cap_start < 0:
        continue
    out.append(xml[pos:cap_start])
    out.append(close2)
    out.append(xml[cap_start:end])
    out.append(close1)
    pos = end
if out:
    out.append(xml[pos:])
    xml = ''.join(out)

blobs["word/document.xml"] = xml.encode("utf-8")

tmp = DOC + ".tmp"
with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
    for n in names:
        z.writestr(n, blobs[n])
shutil.move(tmp, DOC)
print("layout fixed: two-column body, %d sections" % xml.count('<w:sectPr>'))
