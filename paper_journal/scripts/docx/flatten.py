"""Flatten main_access.tex into paper_docx.tex for pandoc: inline sections, number figures/tables as in the PDF,
resolve \\ref from main_access.aux, use PNG figures. Run inside the docx build folder."""
import re, sys
NUMBER = '--number' in sys.argv  # write I./A. into heading text (for templates without heading numbering)
aux=open('main_access.aux').read()
lab={}
for m in re.finditer(r'\\newlabel\{([^}]*)\}\{\{(?:\\mbox\s*\{)?([^}]*)\}',aux): lab[m.group(1)]=m.group(2)
main=open('main_access.tex').read()
def inp(t): return re.sub(r'\\input\{([^}]*)\}', lambda m: inp(open(m.group(1)+('' if m.group(1).endswith('.tex') else '.tex')).read()), t)
body=main[main.index('\\maketitle')+len('\\maketitle'):main.index('\\bibliographystyle')]
bios=main[main.index('\\begin{IEEEbiographynophoto}'):main.index('\\EOD')]
body=inp(body)
body=re.sub(r'(?<!\\)%.*','',body)
# numbering
sec=[0,0]; roman=['I','II','III','IV','V','VI','VII','VIII','IX','X','XI','XII']
def head(m):
    kind,star,title=m.group(1),m.group(2),m.group(3)
    if star: return m.group(0)
    if kind=='section': sec[0]+=1; sec[1]=0
    else: sec[1]+=1
    if not NUMBER: return m.group(0)  # the IEEE Access Word template numbers headings itself
    num=roman[sec[0]-1] if kind=='section' else chr(64+sec[1])
    return f'\\{kind}{{{num}. {title}}}'
body=re.sub(r'\\(section|subsection)(\*?)\{((?:[^{}]|\{[^{}]*\})*)\}',head,body)
fig=[0]; tab=[0]
def env(m):
    e=m.group(1); txt=m.group(0)
    if e.startswith('figure'): fig[0]+=1; pre=f'Fig. {fig[0]}. '
    else: tab[0]+=1; pre=f'TABLE {tab[0]}. '
    return txt.replace('\\caption{','\\caption{'+pre,1)
body=re.sub(r'\\begin\{(figure\*?|table\*?)\}.*?\\end\{\1\}',env,body,flags=re.S)
body=re.sub(r'\\ref\{([^}]*)\}',lambda m: lab[m.group(1)],body)
body=re.sub(r'(figures/[A-Za-z0-9_]+)\.pdf',r'\1.png',body)
# pandoc drops the caption of table* floats (starred), and of floats where sizing commands sit between it and the tabular
body=re.sub(r'\\setlength\{\\tabcolsep\}\{[^}]*\}','',body)
body=re.sub(r'\\(footnotesize|small|scriptsize)\b','',body)
body=body.replace('\\begin{table*}','\\begin{table}').replace('\\end{table*}','\\end{table}')
body=re.sub(r'\\includegraphics\[width=(0\.92)?\\figw\]',r'\\includegraphics[width=0.5\\textwidth]',body)
abstract=open('sections/abstract_access.tex').read()
kw=re.search(r'\\begin\{keywords\}(.*?)\\end\{keywords\}',main,re.S).group(1).strip()
bios=re.sub(r'\\begin\{IEEEbiographynophoto\}\{([^}]*)\}',r'\\textbf{\1} ',bios).replace('\\end{IEEEbiographynophoto}','\n')
open('paper_docx.tex','w').write(open('guarddog_numbers.tex').read()+r'''
\title{Does Active Learning Help Malicious-Package Detectors Adapt to New Attack Families? A Re-evaluation on PyPI}
\begin{document}
\maketitle
\noindent ATHARV BABU\textsuperscript{1}, RAJURI PRANAV\textsuperscript{1}, AND PRAKASH MARIMUTHU\textsuperscript{2}

\noindent \textsuperscript{1}Amrita School of Engineering, Bengaluru, Amrita Vishwa Vidyapeetham, India (e-mail: bl.en.u4rae24065@bl.students.amrita.edu; bl.en.u4rae24046@bl.students.amrita.edu)

\noindent \textsuperscript{2}Department of Mechanical Engineering, Amrita School of Engineering, Bengaluru, Amrita Vishwa Vidyapeetham, India (e-mail: k\_prakash@blr.amrita.edu)

\noindent Corresponding author: Prakash Marimuthu (e-mail: k\_prakash@blr.amrita.edu).

\noindent This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.

\noindent \textbf{ABSTRACT} '''+abstract.strip()+r'''

\noindent \textbf{INDEX TERMS} '''+kw+'\n'+body+r'''
\section*{References}
\printbibliography
\section*{Author Biographies}
'''+bios+'\n\\end{document}\n')
out=open('paper_docx.tex').read(); out=re.sub(r'\\ref\{([^}]*)\}',lambda m: lab[m.group(1)],out); open('paper_docx.tex','w').write(out)
print('figs',fig[0],'tabs',tab[0],'sections',sec[0])
