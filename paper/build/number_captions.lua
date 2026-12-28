-- Prefix table/figure captions with "Tabel N." / "Gambar N." and
-- convert section numbers to Roman numerals for level-1 headings.
local table_no, fig_no = 0, 0
local roman = {"I","II","III","IV","V","VI","VII","VIII","IX","X","XI","XII"}

local function append_prefix(el, prefix)
  if el.content and #el.content > 0 then
    table.insert(el.content, 1, pandoc.Str(prefix))
    table.insert(el.content, 2, pandoc.Space())
  end
  return el
end

function Table(el)
  if el.caption and el.caption.long and #el.caption.long > 0 then
    table_no = table_no + 1
    local first = el.caption.long[1]
    if first.t == "Plain" then
      first = pandoc.Para(first.content)
      el.caption.long[1] = first
    end
    append_prefix(first, "Tabel " .. table_no .. ".")
    el.caption.long[1] = first
  end
  return el
end

function Figure(el)
  if el.caption and el.caption.long and #el.caption.long > 0 then
    fig_no = fig_no + 1
    local first = el.caption.long[1]
    if first.t == "Plain" then
      first = pandoc.Para(first.content)
      el.caption.long[1] = first
    end
    append_prefix(first, "Gambar " .. fig_no .. ".")
    el.caption.long[1] = first
  end
  return el
end
