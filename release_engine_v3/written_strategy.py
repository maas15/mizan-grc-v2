"""A strategy kept as it was written (English).

The Arabic strategies are compiled from the organisation's gaps and a reviewed
catalogue. The English ones went through repair passes written for one domain:
they replaced the vision and the objectives by fixed text, named a framework
the user had not selected, and the exported file was refused or empty. When
the model's answer is complete it is now the document. This module says
whether it is, and tidies it.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Sequence, Tuple

from release_engine_v3.plain_document import (
    is_separator, looks_cut_off, split_row, tidy)

ORDER = ('vision', 'pillars', 'environment', 'gaps', 'roadmap', 'kpis',
         'confidence')
_BANNER = re.compile(r'(?m)^>[^\n]*(?:\n>[^\n]*)*\n*')
# (words of the header row, least number of rows)
_TABLES: Dict[str, Tuple[Tuple[str, int], ...]] = {
    'vision': (('objective', 4),),
    'pillars': (('initiative', 6),),
    'gaps': (('gap', 3), ('responsible|action|step', 3)),
    'roadmap': (('activity|initiative', 6),),
    'kpis': (('kpi|metric|indicator', 4),),
    'confidence': (('risk', 4), ('factor', 3)),
}


def split(text: str, section_of: Callable[[str], Any]) -> Dict[str, str]:
    """The seven sections of ``text``, tidied."""
    found: Dict[str, List[str]] = {}
    key = None
    for line in str(text or '').replace('[SECTION]', '').split('\n'):
        named = section_of(line) if line.lstrip().startswith('##') else None
        if named:
            key = named
        if key:
            found.setdefault(key, []).append(line)
    out = {}
    for n, k in enumerate(ORDER, 1):
        body = tidy('\n'.join(found.get(k) or ())).strip()
        if not body:
            continue
        # a drafting notice is about the generator, not the organisation
        body = _BANNER.sub(lambda m: '' if 'DRAFT DOCUMENT' in m.group(0)
                           else m.group(0), body)
        body = re.sub(r'(?m)^-{3,}[ \t]*$\n?', '', body)
        body = re.sub(r'\n\s*\(STOP after[^\n]*\)', '', body)
        body = re.sub(r'^##\s*(?:\d+\s*[.)]\s*)?', f'## {n}. ', body, count=1)
        out[k] = re.sub(r'\n{3,}', '\n\n', body).strip()
    return out


def _rows(body: str, words: str) -> int:
    count, header = 0, None
    lines = body.split('\n')
    for i, line in enumerate(lines):
        s = line.strip()
        if not s.startswith('|'):
            header = None
            continue
        if is_separator(s):
            continue
        if header is None:
            header = s.lower()
            continue
        if re.search(rf'\|[^|]*\b(?:{words})', header):
            cells = split_row(s)
            if sum(1 for c in cells if c and c not in '—-') >= max(
                    2, len(cells) - 1):
                count += 1
    return count


def problems(sections: Dict[str, str]) -> Dict[str, str]:
    """Section -> why it cannot be used as written."""
    out = {}
    for k in ORDER:
        body = str(sections.get(k) or '')
        if len(body) < 200:
            out[k] = 'missing'
        elif looks_cut_off(body):
            out[k] = 'cut off'
        elif re.search(r'\[(?:Write|X|Insert|First|Specific|Exact|Role)\b[^\]]*\]',
                       body):
            out[k] = 'unfilled template'
        elif re.search(r'[\u0600-\u06FF]{3,}', body):
            out[k] = 'Arabic text'
        else:
            for words, least in _TABLES.get(k, ()):
                n = _rows(body, words)
                if n < least:
                    out[k] = f'table "{words}" has {n} of {least} rows'
                    break
    if 'vision' not in out and not re.search(
            r'(?i)\*\*\s*vision[^*\n]*\*\*|vision\s*:|###\s*vision',
            sections['vision'].split('\n', 1)[-1]):
        out['vision'] = 'no vision statement'
    return out


def document(sections: Dict[str, str], title: str = '') -> str:
    """The sections as one Markdown document."""
    body = '\n\n'.join(str(sections[k]).strip() for k in ORDER
                       if str(sections.get(k) or '').strip())
    return (f'# {title}\n\n' if title else '') + body + '\n'


def is_as_written(sections: Any) -> bool:
    meta = sections.get('_contract_meta') if isinstance(sections, dict) else None
    return isinstance(meta, dict) and bool(meta.get('as_written'))


def cleaned(sections: Dict[str, Any]) -> Dict[str, str]:
    """Saved sections ready for a file."""
    out = {}
    for k in ORDER:
        body = tidy(str(sections.get(k) or '')).strip()
        body = _BANNER.sub(lambda m: '' if 'DRAFT DOCUMENT' in m.group(0)
                           else m.group(0), body)
        if body:
            out[k] = body
    return out
