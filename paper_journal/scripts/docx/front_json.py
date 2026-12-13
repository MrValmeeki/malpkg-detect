"""Write front.json (title block, abstract, keywords, bio names) for faculty_format.py from main_access.tex."""
import json, re
m = open('main_access.tex').read()
ab = open('sections/abstract_access.tex').read().strip()
ab = ab.replace('\\%', '%').replace('--', '\u2013').replace('$p=0.065$', 'p = 0.065')
assert '\\' not in ab and '$' not in ab, ab
kw = re.search(r'\\begin\{keywords\}(.*?)\\end\{keywords\}', m, re.S).group(1).strip()
title = re.search(r'\\title\{(.*?)\}\n', m).group(1)
json.dump({
    'title': title,
    'authors': [['Atharv Babu', '1', ', '], ['Rajuri Pranav', '1', ', '], ['Prakash Marimuthu', '2', '']],
    'affiliations': [['1', 'Amrita School of Engineering, Amrita Vishwa Vidyapeetham, Bengaluru, Karnataka-560035, India '
                            '(e-mail: bl.en.u4rae24065@bl.students.amrita.edu; bl.en.u4rae24046@bl.students.amrita.edu)'],
                     ['2', 'Department of Mechanical Engineering, Amrita School of Engineering, Amrita Vishwa Vidyapeetham, '
                            'Bengaluru, Karnataka-560035, India (e-mail: k_prakash@blr.amrita.edu)']],
    'corresponding': 'Corresponding author: Prakash Marimuthu (e-mail: k_prakash@blr.amrita.edu).',
    'funding': 'This research did not receive any specific grant from funding agencies in the public, commercial, or not-for-profit sectors.',
    'abstract': ab, 'keywords': kw,
    'bio_names': ['Atharv Babu', 'Rajuri Pranav', 'Prakash Marimuthu'],
}, open('front.json', 'w'), ensure_ascii=False, indent=1)
