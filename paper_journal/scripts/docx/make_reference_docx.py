"""Make the pandoc reference .docx: the IEEE Access Word template plus pandoc's own styles (restyled
to the IEEE look). Usage: make_reference_docx.py ACCESS_TEMPLATE.docx PANDOC_DEFAULT_REF.docx OUT.docx"""
import re, sys, zipfile
T, D, OUT = sys.argv[1:4]
dst = zipfile.ZipFile(D).read('word/styles.xml').decode()
tz = zipfile.ZipFile(T); st = tz.read('word/styles.xml').decode()
have = set(re.findall(r'w:styleId="([^"]+)"', st))
st = st.replace('</w:styles>', ''.join(m.group(0) for m in re.finditer(r'<w:style [^>]*w:styleId="([^"]+)".*?</w:style>', dst, re.S)
                                       if m.group(1) not in have) + '</w:styles>')
st = st.replace('<w:style w:type="table" w:default="1" w:styleId="Table">', '<w:style w:type="table" w:styleId="Table">')
def setstyle(sid, ppr, rpr):
    global st
    m = re.search(r'<w:style [^>]*w:styleId="%s".*?</w:style>' % sid, st, re.S)
    head = re.match(r'(<w:style [^>]*>.*?)(?=<w:pPr|<w:rPr|</w:style>)', m.group(0), re.S).group(1)
    st = st.replace(m.group(0), head + ppr + rpr + '</w:style>', 1)
times = '<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/>'
helv = '<w:rFonts w:ascii="Helvetica" w:hAnsi="Helvetica"/>'
setstyle('BodyText', '<w:pPr><w:spacing w:before="0" w:after="0" w:line="252" w:lineRule="auto"/><w:ind w:firstLine="202"/><w:jc w:val="both"/></w:pPr>', f'<w:rPr>{times}<w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr>')
setstyle('FirstParagraph', '<w:pPr><w:ind w:firstLine="0"/></w:pPr>', '')
setstyle('Compact', '<w:pPr><w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/><w:ind w:firstLine="0"/><w:jc w:val="left"/></w:pPr>', '<w:rPr><w:sz w:val="16"/><w:szCs w:val="16"/></w:rPr>')
for sid in ['ImageCaption', 'Caption']:
    setstyle(sid, '<w:pPr><w:spacing w:before="60" w:after="160"/><w:jc w:val="both"/></w:pPr>', f'<w:rPr>{helv}<w:i w:val="0"/><w:sz w:val="14"/><w:szCs w:val="14"/></w:rPr>')
setstyle('Title', '<w:pPr><w:spacing w:before="120" w:after="200"/><w:jc w:val="left"/></w:pPr>', f'<w:rPr>{helv}<w:b/><w:color w:val="00629B"/><w:sz w:val="44"/><w:szCs w:val="44"/></w:rPr>')
setstyle('Bibliography', '<w:pPr><w:spacing w:before="0" w:after="40"/><w:ind w:left="360" w:hanging="360"/><w:jc w:val="both"/></w:pPr>', '<w:rPr><w:sz w:val="16"/><w:szCs w:val="16"/></w:rPr>')
out = zipfile.ZipFile(OUT, 'w', zipfile.ZIP_DEFLATED)
for it in tz.infolist():
    out.writestr(it, st.encode() if it.filename == 'word/styles.xml' else tz.read(it.filename))
out.close()
