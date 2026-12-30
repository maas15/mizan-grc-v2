"""A word in a third script inside an Arabic or English document.

The model wrote «دور رسمي (штатный أو مُكلَّف)» in the middle of an Arabic
table. Such words are asked for again, in the language of the document; what is
still not answered is taken out.
"""
from __future__ import annotations

import re
from typing import List

# Cyrillic, Armenian, Hebrew, Devanagari, Thai, Georgian, Kana, Han, Hangul.
# Greek stays: its letters stand in formulas.
_LETTER = ('\u0400-\u052f\u0531-\u058a\u0590-\u05ff\u0900-\u097f\u0e00-\u0e7f'
           '\u10a0-\u10ff\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af')
_RUN = re.compile(f'[{_LETTER}]+(?:[ \\-][{_LETTER}]+)*')


def words(text: object, known: object = '') -> List[str]:
    """The foreign words of ``text`` that are not in ``known``, which holds
    what the user wrote."""
    known = str(known or '')
    return [w for w in dict.fromkeys(_RUN.findall(str(text or '')))
            if w not in known][:20]


def prompt(text: str, found: List[str], lang: str) -> str:
    rows = []
    for n, word in enumerate(found, 1):
        at = text.index(word)
        near = re.sub(r'\s+', ' ', text[max(0, at - 90):at + len(word) + 60])
        rows.append(f'{n}. {word} — «{near.strip()}»')
    listed = '\n'.join(rows)
    if str(lang or '').startswith('ar'):
        return ('وردت في وثيقة عربية كلمات بلغة أخرى. اكتب لكل منها ما يحل محلها بالعربية '
                f'في سياقها، بكلمة أو كلمات قليلة:\n{listed}\n\nأجب بهذا الجدول وحده:\n'
                '| الرقم | البديل بالعربية |\n|---|---|')
    return ('An English document holds words in another language. Give for each the '
            f'English word or few words that replace it in its context:\n{listed}\n\n'
            'Answer with this table only:\n| No. | English |\n|---|---|')


def replaced(text: str, found: List[str], answer: object) -> str:
    """``text`` with the words replaced, or taken out when not answered."""
    said = {}
    for line in str(answer or '').translate(
            str.maketrans('٠١٢٣٤٥٦٧٨٩', '0123456789')).split('\n'):
        cells = [c.strip(' *`') for c in line.strip().strip('|').split('|')]
        if (len(cells) == 2 and cells[0].isdigit() and 0 < len(cells[1]) <= 80
                and not _RUN.search(cells[1])):
            said[int(cells[0])] = cells[1]
    for word, new in sorted(
            ((w, said.get(n, '')) for n, w in enumerate(found, 1)),
            key=lambda x: -len(x[0])):
        if new:
            text = text.replace(word, new)
            continue
        gone = re.escape(word)
        # «(X أو كلمة)» and «كلمة أو X» lose the «أو» as well
        text = re.sub(rf'{gone}[ \t]+(?:أو|or)[ \t]+|[ \t]+(?:أو|or)[ \t]+{gone}'
                      rf'|[ \t]*\({gone}\)|[ \t]?{gone}', '', text)
    return text
