"""Word layout matching the co-author's reference manuscript (plain IEEE two-column Word style):
Times New Roman, 9.5 pt justified body, centred bold small-caps section heads, bold-italic subsection heads,
single-column title block, two-column body, full-width tables and wide figures in single-column breaks,
grid tables with a shaded header row, 8 pt references, bold upper-case names opening the biographies.

  faculty_format.py ref PANDOC_DEFAULT_REF.docx OUT_REF.docx     -> pandoc reference document (styles)
  faculty_format.py post IN.docx OUT.docx FRONT.json               -> title block, sections, tables, bios
"""
import json
import re
import sys
import zipfile

TNR = '<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman" w:eastAsia="Times New Roman"/>'
WIDE_FIGS = ('fig_pipeline', 'fig_v3_main', 'fig_v3_pool_ablation')
PG = ('<w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1080" w:right="900" w:bottom="1440" w:left="900" '
      'w:header="720" w:footer="720" w:gutter="0"/>')


def rewrite_zip(src, dst, edits):
    zin = zipfile.ZipFile(src)
    zout = zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED)
    for it in zin.infolist():
        data = zin.read(it.filename)
        if it.filename in edits:
            data = edits[it.filename](data.decode()).encode()
        zout.writestr(it, data)
    zout.close()


def set_style(st, sid, ppr, rpr):
    m = re.search(r'<w:style [^>]*w:styleId="%s".*?</w:style>' % sid, st, re.S)
    if not m:
        return st
    head = re.match(r'(<w:style [^>]*>.*?)(?=<w:pPr|<w:rPr|</w:style>)', m.group(0), re.S).group(1)
    return st.replace(m.group(0), head + ppr + rpr + '</w:style>', 1)


def make_ref(src, dst):
    def styles(st):
        st = re.sub(r'<w:docDefaults>.*?</w:docDefaults>',
                    f'<w:docDefaults><w:rPrDefault><w:rPr>{TNR}<w:sz w:val="19"/><w:szCs w:val="19"/>'
                    '<w:lang w:val="en-US"/></w:rPr></w:rPrDefault><w:pPrDefault/></w:docDefaults>', st, flags=re.S)
        body = '<w:pPr><w:spacing w:before="0" w:after="120"/><w:ind w:firstLine="216"/><w:jc w:val="both"/></w:pPr>'
        black = '<w:color w:val="000000"/>'
        st = set_style(st, 'BodyText', body, f'<w:rPr>{TNR}<w:sz w:val="19"/><w:szCs w:val="19"/></w:rPr>')
        st = set_style(st, 'FirstParagraph', body, '')
        st = set_style(st, 'Compact', '<w:pPr><w:spacing w:before="0" w:after="0"/><w:ind w:firstLine="0"/><w:jc w:val="center"/></w:pPr>',
                       '<w:rPr><w:sz w:val="14"/><w:szCs w:val="14"/></w:rPr>')
        st = set_style(st, 'Heading1', '<w:pPr><w:keepNext/><w:spacing w:before="200" w:after="120"/><w:jc w:val="center"/><w:outlineLvl w:val="0"/></w:pPr>',
                       f'<w:rPr>{TNR}<w:b/><w:bCs/><w:smallCaps/>{black}<w:sz w:val="21"/><w:szCs w:val="21"/></w:rPr>')
        st = set_style(st, 'Heading2', '<w:pPr><w:keepNext/><w:spacing w:before="160" w:after="60"/><w:outlineLvl w:val="1"/></w:pPr>',
                       f'<w:rPr>{TNR}<w:b/><w:bCs/><w:i/><w:iCs/>{black}<w:sz w:val="19"/><w:szCs w:val="19"/></w:rPr>')
        st = set_style(st, 'TableCaption', '<w:pPr><w:keepNext/><w:spacing w:before="120" w:after="60"/><w:jc w:val="center"/></w:pPr>',
                       f'<w:rPr>{TNR}<w:i w:val="0"/><w:smallCaps/><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr>')
        st = set_style(st, 'ImageCaption', '<w:pPr><w:spacing w:before="60" w:after="160"/><w:ind w:left="200" w:right="200"/><w:jc w:val="both"/></w:pPr>',
                       f'<w:rPr>{TNR}<w:i w:val="0"/><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr>')
        st = set_style(st, 'CaptionedFigure', '<w:pPr><w:keepNext/><w:jc w:val="center"/></w:pPr>', '')
        st = set_style(st, 'VerbatimChar', '', '<w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New"/><w:sz w:val="17"/><w:szCs w:val="17"/></w:rPr>')
        st = set_style(st, 'Bibliography', '<w:pPr><w:spacing w:before="0" w:after="60"/><w:ind w:left="216" w:hanging="216"/><w:jc w:val="both"/></w:pPr>',
                       '<w:rPr><w:sz w:val="16"/><w:szCs w:val="16"/></w:rPr>')
        return st
    rewrite_zip(src, dst, {'word/styles.xml': styles})


def run(text, rpr=''):
    text = text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    return f'<w:r><w:rPr>{TNR}{rpr}</w:rPr><w:t xml:space="preserve">{text}</w:t></w:r>'


def para(runs, ppr):
    return f'<w:p><w:pPr>{ppr}</w:pPr>{runs}</w:p>'


def sect(cols):
    c = '<w:cols w:space="720" w:num="1"/>' if cols == 1 else '<w:cols w:space="288" w:num="2" w:equalWidth="1"/>'
    return f'<w:p><w:pPr><w:sectPr><w:type w:val="continuous"/>{PG}{c}</w:sectPr></w:pPr></w:p>'


def front_xml(f):
    sz = lambda n: f'<w:sz w:val="{n}"/><w:szCs w:val="{n}"/>'  # noqa: E731
    out = [para(run(f['title'], '<w:b/><w:bCs/>' + sz(40)), '<w:spacing w:after="120"/><w:jc w:val="center"/>')]
    a = ''.join(run(name, sz(22)) + run(sup, '<w:vertAlign w:val="superscript"/>' + sz(22)) + run(sep, sz(22))
                for name, sup, sep in f['authors'])
    out.append(para(a, '<w:spacing w:after="40"/><w:jc w:val="center"/>'))
    for sup, aff in f['affiliations']:
        out.append(para(run(sup, '<w:i/><w:vertAlign w:val="superscript"/>' + sz(18)) + run(aff, '<w:i/>' + sz(18)),
                        '<w:spacing w:after="40"/><w:jc w:val="center"/>'))
    out.append(para(run(f['corresponding'], '<w:i/>' + sz(17)), '<w:spacing w:after="40"/><w:jc w:val="center"/>'))
    out.append(para(run(f['funding'], '<w:i/>' + sz(17)), '<w:spacing w:after="200"/><w:jc w:val="center"/>'))
    for label, text, after in (('Abstract— ', f['abstract'], 120), ('Index Terms— ', f['keywords'], 160)):
        out.append(para(run(label, '<w:b/><w:bCs/><w:i/><w:iCs/>' + sz(19)) + run(text, sz(19)),
                        f'<w:spacing w:after="{after}"/><w:ind w:firstLine="216"/><w:jc w:val="both"/>'))
    return ''.join(out)


TBL_PR = ('<w:tblPr><w:tblW w:w="5000" w:type="pct"/><w:jc w:val="center"/><w:tblBorders>'
          + ''.join(f'<w:{b} w:val="single" w:color="auto" w:sz="4"/>' for b in ('top', 'left', 'bottom', 'right', 'insideH', 'insideV'))
          + '</w:tblBorders><w:tblCellMar><w:top w:w="20" w:type="dxa"/><w:left w:w="50" w:type="dxa"/>'
          '<w:bottom w:w="20" w:type="dxa"/><w:right w:w="50" w:type="dxa"/></w:tblCellMar></w:tblPr>')


def style_table(tbl):
    tbl = re.sub(r'<w:tblPr>.*?</w:tblPr>', TBL_PR, tbl, count=1, flags=re.S)
    rows = re.findall(r'<w:tr>.*?</w:tr>|<w:tr .*?</w:tr>', tbl, re.S)
    if rows and '<w:tblHeader' in rows[0]:
        head = rows[0].replace('<w:tcPr />', '<w:tcPr><w:shd w:val="clear" w:fill="D9E2F3"/></w:tcPr>')
        head = head.replace('<w:tcPr/>', '<w:tcPr><w:shd w:val="clear" w:fill="D9E2F3"/></w:tcPr>')
        head = re.sub(r'<w:r>(<w:rPr>)?', lambda m: '<w:r><w:rPr><w:b/><w:bCs/>' if m.group(1) else '<w:r><w:rPr><w:b/><w:bCs/></w:rPr>', head)
        tbl = tbl.replace(rows[0], head, 1)
    return tbl


def top_level(body):
    """Split <w:body> content into its top-level elements (paragraphs, tables, bookmarks...)."""
    out, depth, start = [], 0, None
    for m in re.finditer(r'<(/?)(w:[A-Za-z]+)\b[^>]*?(/?)>', body):
        closing, tag, selfclose = m.group(1), m.group(2), m.group(3)
        if depth == 0 and not closing:
            start = m.start()
        if selfclose:
            if depth == 0:
                out.append(body[start:m.end()])
            continue
        depth += -1 if closing else 1
        if depth == 0:
            out.append(body[start:m.end()])
    squash = lambda t: re.sub(r'>\s+<', '><', t.strip())  # noqa: E731
    assert squash(''.join(out)) == squash(body), 'unexpected body structure'
    return out


def post(src, dst, front_json):
    f = json.load(open(front_json))

    def doc(x):
        start = x.index('<w:body>') + len('<w:body>')
        end = x.rindex('<w:sectPr')
        body = x[start:end]
        blocks = top_level(body)
        first_h1 = next(i for i, b in enumerate(blocks) if 'w:val="Heading1"' in b)
        out = [front_xml(f), sect(1)]
        i = first_h1
        while i < len(blocks):
            b = blocks[i]
            if 'w:val="TableCaption"' in b and i + 1 < len(blocks) and blocks[i + 1].startswith('<w:tbl'):
                out += [sect(2), b, style_table(blocks[i + 1]), sect(1)]
                i += 2
                continue
            if 'w:val="CaptionedFigure"' in b:
                ext = re.search(r'<wp:extent cx="(\d+)"', b)
                if ext and int(ext.group(1)) > 4000000:  # set at \textwidth in the LaTeX source: span both columns
                    group = [b]
                    if i + 1 < len(blocks) and 'w:val="ImageCaption"' in blocks[i + 1]:
                        group.append(blocks[i + 1])
                        i += 1
                    out += [sect(2)] + group + [sect(1)]
                    i += 1
                    continue
            if b.startswith('<w:tbl'):
                b = style_table(b)
            out.append(b)
            i += 1
        body2 = ''.join(out)
        # biographies: bold names in upper case
        for name in f['bio_names']:
            body2 = body2.replace(f'<w:t xml:space="preserve">{name}</w:t>', f'<w:t xml:space="preserve">{name.upper()}</w:t>')
            body2 = body2.replace(f'<w:t>{name}</w:t>', f'<w:t>{name.upper()}</w:t>')
        final = f'<w:sectPr>{PG}<w:cols w:space="288" w:num="2" w:equalWidth="1"/></w:sectPr>'
        return x[:start] + body2 + final + '</w:body></w:document>'

    z = zipfile.ZipFile(src)
    rels = z.read('word/_rels/document.xml.rels').decode()
    global RELS
    RELS = dict(re.findall(r'Id="([^"]+)"[^>]*Target="([^"]+)"', rels))
    RELS.update({k: v for v, k in re.findall(r'Target="([^"]+)"[^>]*Id="([^"]+)"', rels)})
    rewrite_zip(src, dst, {'word/document.xml': doc})


RELS = {}
if __name__ == '__main__':
    if sys.argv[1] == 'ref':
        make_ref(sys.argv[2], sys.argv[3])
    else:
        post(sys.argv[2], sys.argv[3], sys.argv[4])
