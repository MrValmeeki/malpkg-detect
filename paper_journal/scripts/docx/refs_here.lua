-- Put the citeproc bibliography right after the "References" heading (before the author bios).
function Pandoc(doc)
  local out = {}
  for _, b in ipairs(doc.blocks) do
    table.insert(out, b)
    if b.t == 'Header' and pandoc.utils.stringify(b) == 'References' then
      table.insert(out, pandoc.Div({}, pandoc.Attr('refs')))
    end
  end
  doc.blocks = out
  return doc
end
