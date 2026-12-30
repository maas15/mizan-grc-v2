"""A strategy kept as it was written.

The strategies went through repair passes and a catalogue written per domain:
they replaced the vision, objectives and initiatives by fixed text that names
things the organisation never mentioned. When the model's answer is complete
it is the document. This module says whether it is, and tidies it. An answer
that stays incomplete goes to the older path.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Sequence, Tuple

from release_engine_v3.plain_document import (
    is_separator, looks_cut_off, split_row, tidy)

ORDER = ('vision', 'pillars', 'environment', 'gaps', 'roadmap', 'kpis',
         'confidence')
# written after the seven sections, from their own names
TRACE = 'traceability'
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

_TABLES_AR: Dict[str, Tuple[Tuple[str, int], ...]] = {
    'vision': (('الهدف', 4),),
    'pillars': (('المبادرة', 6),),
    'gaps': (('الفجوة', 3), ('المسؤول|الإجراء', 3)),
    'roadmap': (('النشاط|المبادرة', 6),),
    'kpis': (('المؤشر|مؤشر', 4),),
    'confidence': (('المخاطر|الخطر|المخاطرة', 4), ('العامل', 3)),
}
_TEMPLATE = {
    'en': r'\[(?:Write|X|Insert|First|Specific|Exact|Role)\b[^\]]*\]',
    'ar': r'\[(?:اكتب|X|أدخل|حدّد|حدد|اسم|فقرة|\d+-\d+ جمل)[^\]]*\]',
}
_VISION = {
    'en': r'(?i)\*\*\s*vision[^*\n]*\*\*|vision\s*:|###\s*vision',
    'ar': r'\*\*\s*(?:ال)?رؤية[^*\n]*\*\*|(?:ال)?رؤية[^\n|]{0,40}:|###\s*(?:ال)?رؤية',
}


def _plain_names(body: str) -> str:
    """«ضوابط الضوابط الأساسية»: the name of the framework starts with the word."""
    body = re.sub(r'(?<![\u0621-\u064A])(و?)([بل]?)ضوابط (?=الضوابط (?:الأساسية|للأمن))',
                  r'\1\2', body)
    return re.sub(r'(?<![\u0621-\u064A])(و?)([بل])الضوابط (?=الأساسية|للأمن)',
                  lambda m: m.group(1) + ('لل' if m.group(2) == 'ل' else 'بال')
                  + 'ضوابط ', body)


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
        body = _plain_names(tidy('\n'.join(found.get(k) or ()))).strip()
        if not body:
            continue
        # a drafting notice is about the generator, not the organisation
        body = _BANNER.sub(lambda m: '' if 'DRAFT DOCUMENT' in m.group(0)
                           else m.group(0), body)
        # the document has one title, above the sections
        body = re.sub(r'(?m)^#[ \t][^\n]*\n*', '', body)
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


def _wrong_language(body: str, lang: str) -> bool:
    if lang != 'ar':
        return bool(re.search(r'[\u0600-\u06FF]{3,}', body))
    arabic = len(re.findall(r'[\u0621-\u064A]', body))
    latin = len(re.findall(r'[A-Za-z]', body))
    return arabic < 1.5 * latin


def problems(sections: Dict[str, str], lang: str = 'en') -> Dict[str, str]:
    """Section -> why it cannot be used as written."""
    lang = 'ar' if lang == 'ar' else 'en'
    tables = _TABLES_AR if lang == 'ar' else _TABLES
    out = {}
    for k in ORDER:
        body = str(sections.get(k) or '')
        if len(body) < 200:
            out[k] = 'missing'
        elif looks_cut_off(body):
            out[k] = 'cut off'
        elif re.search(_TEMPLATE[lang], body):
            out[k] = 'unfilled template'
        elif _wrong_language(body, lang):
            out[k] = 'English text' if lang == 'ar' else 'Arabic text'
        else:
            for words, least in tables.get(k, ()):
                n = _rows(body, words)
                if n < least:
                    out[k] = f'table "{words}" has {n} of {least} rows'
                    break
    if 'vision' not in out and not re.search(
            _VISION[lang], sections['vision'].split('\n', 1)[-1]):
        out['vision'] = 'no vision statement'
    return out


_STANDARD = re.compile(
    r'(?<![A-Za-z])(ISO(?:/IEC)?[ \-]?\d{4,5}|NIST|PCI|COBIT|COSO|ITIL|TOGAF|'
    r'PDPL|GDPR|SAMA|ECC|DCC|CSCC|OTCC|TCC|CCC|OSMACC|NDMO|SDAIA|DGA|NCA|CST|'
    r'CITC|NESA|DORA|NIS2|SOC[ ]?2|CMMC|HIPAA)(?![A-Za-z])', re.I)


def not_selected(text: str, allowed: str) -> List[str]:
    """Standards ``text`` names that the user neither selected nor mentioned."""
    def plain(v: str) -> str:
        return re.sub(r'ISO(?:/IEC)?|[\s\-]', '', v.upper())
    have = plain(allowed)
    out: List[str] = []
    for m in _STANDARD.finditer(str(text or '')):
        name = m.group(1)
        if plain(name) not in have and name not in out:
            out.append(name)
    return out


# --- traceability: gap -> requirement, initiative, indicator, risk ---------

_TRACE_COLUMNS = (
    ('gaps', r'^(?:الفجوة|Gap)$'),
    ('pillars', r'^(?:المبادرة|Initiative)'),
    ('kpis', r'المؤشر|KPI|Indicator'),
    ('confidence', r'^(?:المخاطر|الخطر|المخاطرة|Risk)'),
)


def _names(body: str, column: str) -> List[str]:
    """Cells of the first column named ``column`` in every table with one."""
    out: List[str] = []
    at = None
    fresh = True
    for line in str(body or '').split('\n'):
        s = line.strip()
        if not s.startswith('|'):
            fresh, at = True, None
            continue
        if is_separator(s):
            continue
        cells = [c.strip(' *') for c in split_row(s)]
        if fresh:
            at = next((i for i, c in enumerate(cells) if re.search(column, c)),
                      None)
            fresh = False
        elif at is not None and at < len(cells) and cells[at] and \
                cells[at] not in out:
            out.append(cells[at])
    return out


def trace_lists(sections: Dict[str, str]) -> Dict[str, List[str]]:
    lists = {k: _names(sections.get(k) or '', col) for k, col in _TRACE_COLUMNS}
    # the indicator table only: its assessment guides follow it
    first = re.split(r'(?m)^#{3,4}[^\n]*(?:دليل|أدلة|Guide)',
                     sections.get('kpis') or '')[0]
    lists['kpis'] = _names(first, _TRACE_COLUMNS[2][1])
    return lists


def trace_prompt(sections: Dict[str, str], frameworks: Sequence[str],
                 lang: str) -> str:
    """Ask which requirement, initiative, indicator and risk belong to each
    gap. The answer is numbers, so it cannot name what is not there."""
    lists = trace_lists(sections)
    ar = lang == 'ar'
    heads = (('الفجوات', 'المبادرات', 'المؤشرات', 'المخاطر', 'الأطر المختارة')
             if ar else ('GAPS', 'INITIATIVES', 'INDICATORS', 'RISKS',
                         'SELECTED FRAMEWORKS'))
    parts = [
        'اربط كل فجوة بما يعالجها في هذه الاستراتيجية، بحسب المعنى.' if ar else
        'Link each gap to what deals with it in this strategy, by meaning.']
    for head, items in zip(heads, [*(lists[k] for k, _c in _TRACE_COLUMNS),
                                   list(frameworks)]):
        parts.append(head + ':\n' + '\n'.join(
            f'{i}. {x}' for i, x in enumerate(items, 1)))
    parts.append(
        'أجب بهذا الجدول وحده، بسطر واحد لكل فجوة، وبالأرقام لا بالأسماء في '
        'الأعمدة الخمسة الأولى:\n'
        '| رقم الفجوة | رقم المبادرة | رقم المؤشر | رقم الخطر | رقم الإطار | '
        'موضوع المتطلب في ذلك الإطار |\n|---|---|---|---|---|---|\n'
        'الموضوع من كلمتين إلى سبع كلمات بالعربية، دون رقم بند أو ضابط. إن لم '
        'يوجد عنصر يخص الفجوة فاكتب 0 مكان رقمه.' if ar else
        'Answer with this table only, one row per gap, numbers and not names '
        'in the first five columns:\n'
        '| Gap no. | Initiative no. | Indicator no. | Risk no. | Framework no. '
        '| Subject of the requirement in that framework |\n'
        '|---|---|---|---|---|---|\n'
        'The subject has two to seven words and no clause or control number. '
        'When nothing in a list belongs to the gap write 0.')
    return '\n\n'.join(parts)


def trace_section(answer: str, sections: Dict[str, str],
                  frameworks: Sequence[str], lang: str,
                  partly: bool = False,
                  also: Sequence[str] = ()) -> str:
    """The traceability section from the numbers, or '' when a gap is left
    out of the answer. ``partly`` accepts an answer for most of the gaps; the
    others are listed as not linked. ``also`` holds each framework's Arabic
    name, in the same order."""
    lists = trace_lists(sections)
    ar = lang == 'ar'
    frameworks = list(frameworks)

    def pick(items: Sequence[str], cell: str) -> str:
        """The names behind «3» or «3، 5»; two at most. A name written in
        place of its number counts too."""
        cell = cell.lower()
        named = [x for x in items if len(cell) > 2 and (
            x.lower() in cell or cell in x.lower())] or [
                items[int(n) - 1] for n in re.findall(r'\d+', cell)
                if 0 < int(n) <= len(items)]
        return ('؛ ' if ar else '; ').join(dict.fromkeys(named[:2])) or '—'

    text = str(answer or '').translate(
        str.maketrans('٠١٢٣٤٥٦٧٨٩', '0123456789'))
    # «1 | 3 | …» comes back from the answer clean-up as «1» and «| 3 | …»
    text = re.sub(r'(?m)^[ \t]*(\d{1,2})[ \t]*\n\s*\|', r'| \1 |', text)
    rows: Dict[int, List[str]] = {}
    for line in text.split('\n'):
        cells = [c.strip(' *`') for c in line.strip().strip('|').split('|')]
        cells = cells[-6:]  # a counting column in front is dropped
        gap = re.search(r'\d+', cells[0])
        if len(cells) < 6 or not gap or not cells[0][:1].isdigit() and \
                len(cells[0]) > 12:
            continue
        gap = int(gap.group())
        subject = ' '.join(cells[5].strip(' .،').split()[:12])
        if not 0 < gap <= len(lists['gaps']) or gap in rows or \
                not 3 <= len(subject) <= 120:
            continue
        framework = pick(frameworks, cells[4])
        if framework == '—' and len(also) == len(frameworks):
            framework = pick(also, cells[4])
            if framework in also:
                framework = frameworks[list(also).index(framework)]
        if framework == '—' and len(frameworks) == 1:
            framework = frameworks[0]
        rows[gap] = [
            framework, subject, lists['gaps'][gap - 1],
            pick(lists['pillars'], cells[1]), pick(lists['kpis'], cells[2]),
            pick(lists['confidence'], cells[3])]
    total = len(lists['gaps'])
    linked = [n for n, r in rows.items() if r[0] != '—' or partly]
    if not any(r[0] != '—' for r in rows.values()):
        return ''
    if not total or len(linked) < (total * 2 / 3 if partly else total):
        return ''
    for n in range(1, total + 1):
        rows.setdefault(n, ['—', '—', lists['gaps'][n - 1], '—', '—', '—'])
    head = ('| الإطار المرجعي | موضوع المتطلب | الفجوة المرتبطة | '
            'المبادرة | المؤشر | الخطر المرتبط |' if ar else
            '| Framework | Requirement subject | Gap | Initiative | Indicator '
            '| Risk |')
    title = ('مصفوفة تتبع الأطر المرجعية' if ar else
             'Framework Traceability Matrix')
    return '\n'.join([f'## {len(ORDER) + 1}. {title}', '', head, '|---' * 6 + '|']
                     + ['| ' + ' | '.join(rows[n]) + ' |' for n in sorted(rows)])


_PILLAR = re.compile(r'(?m)^###\s[^\n]*(?:الركيزة|Pillar)[^\n]*$', re.I)
_MEASURED = re.compile(
    r'(?mi)^[ \t]*[*_]*(?:يُ?قاس التقدم|Progress\b[^\n]{0,40}?\bmeasured)[^\n]*\n?')


def link_pillars(sections: Dict[str, str]) -> Dict[str, str]:
    """Each pillar ends with the indicators that measure it.

    The pillars are written beside the KPI table and cannot know its numbers:
    pillar 2 used to cite KPI 2 whatever that was. The matrix says which
    indicators belong to the pillar's initiatives; without a matrix the
    pillar's own gaps lead to the objective, and so to the indicator, that
    closes them. A pillar with neither loses the line."""
    body = sections.get('pillars') or ''
    heads = list(_PILLAR.finditer(body))
    kpis = trace_lists(sections)['kpis']
    if not heads or not kpis:
        return sections
    ar = re.search('[\u0600-\u06ff]', heads[0].group()) is not None

    by_initiative: Dict[str, List[str]] = {}
    for line in str(sections.get(TRACE) or '').split('\n'):
        cells = [c.strip() for c in line.strip().strip('|').split('|')]
        if len(cells) == 6:
            for name in re.split(r'[؛;]\s*', cells[3]):
                by_initiative.setdefault(name, []).extend(
                    re.split(r'[؛;]\s*', cells[4]))
    # the objective in row n closes a gap and is measured by indicator n
    by_gap: Dict[str, List[str]] = {}
    goals = [split_row(x) for x in (sections.get('vision') or '').split('\n')
             if re.match(r'\s*\|\s*\d+\s*\|', x)]
    if len(goals) == len(kpis):
        for goal, kpi in zip(goals, kpis):
            for n in re.findall(r'(?:الفجوة|Gap)\s*#?\s*(\d+)',
                                ' '.join(goal), re.I):
                by_gap.setdefault(n, []).append(kpi)

    parts = [body[:heads[0].start()]]
    for i, head in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(body)
        text = body[head.start():end]
        own = [k for name in _names(text, _TRACE_COLUMNS[1][1])
               for k in by_initiative.get(name, ())]
        if not any(k in kpis for k in own):
            table = '\n'.join(x for x in text.split('\n')
                              if x.lstrip().startswith('|'))
            own = [k for n in re.findall(
                r'(?:الفجوة|Gap)\s*#?\s*(\d+)', table, re.I)
                for k in by_gap.get(n, ())]
        found = sorted({kpis.index(k) for k in own if k in kpis})[:3]
        text = _MEASURED.sub('', text).rstrip()
        if found:
            names = ('، ' if ar else '; ').join(
                f'{n + 1} ({kpis[n]})' for n in found)
            text += '\n\n' + (
                f'*يُقاس التقدم في هذه الركيزة بالمؤشر رقم {names} — انظر القسم '
                'السادس.*' if ar and len(found) == 1 else
                f'*يُقاس التقدم في هذه الركيزة بالمؤشرات: {names} — انظر القسم '
                'السادس.*' if ar else
                f'*Progress in this pillar is measured by KPI {names} — see '
                'Section 6.*')
        parts.append(text + '\n\n')
    return dict(sections, pillars=''.join(parts).rstrip() + '\n')


def document(sections: Dict[str, str], title: str = '') -> str:
    """The sections as one Markdown document."""
    body = '\n\n'.join(str(sections[k]).strip() for k in (*ORDER, TRACE)
                       if str(sections.get(k) or '').strip())
    return (f'# {title}\n\n' if title else '') + body + '\n'


_GUIDE = re.compile(r'^#{3,5}\s[^\n]*(?:دليل|أدلة|إرشادات|guide)', re.I)


def overview(text: str, limit: int = 36000) -> str:
    """The whole strategy in ``limit`` characters: the step-by-step guides go
    first, then every section gives up its end in proportion. Cutting the
    text itself loses the roadmap, the indicators and the risks."""
    text = str(text or '').strip()
    if len(text) <= limit:
        return text
    out: List[str] = []
    skip = 0
    for line in text.split('\n'):
        head = re.match(r'#{1,5}(?=\s)', line)
        if head and (not skip or len(head.group()) <= skip
                     or _GUIDE.match(line)):
            skip = len(head.group()) if _GUIDE.match(line) else 0
        if not skip:
            out.append(line)
    text = re.sub(r'\n{3,}', '\n\n', '\n'.join(out)).strip()
    if len(text) <= limit:
        return text
    parts = re.split(r'(?m)^(?=##\s)', text)
    share = (limit - 20 * len(parts)) / len(text)
    return ''.join(
        p[:int(len(p) * share)].rsplit('\n', 1)[0] + '\n\n[…]\n\n'
        for p in parts if p.strip()).strip()


def is_as_written(sections: Any) -> bool:
    meta = sections.get('_contract_meta') if isinstance(sections, dict) else None
    return isinstance(meta, dict) and bool(meta.get('as_written'))


def _one_box_a_line(body: str) -> str:
    """«**Evidence:** ☐ a ☐ b» as a label and one line per item."""
    out: List[str] = []
    for line in body.split('\n'):
        if '☐' not in line or line.lstrip().startswith('|'):
            out.append(line)
            continue
        label, *items = [x.strip(' -*•') if i else x.strip()
                         for i, x in enumerate(line.split('☐'))]
        label = re.sub(r'^[-•]\s*$', '', label)
        if label:
            out += [label, '']
        for item in items:
            if item:
                out += ['☐ ' + item, '']
    return re.sub(r'\n{3,}', '\n\n', '\n'.join(out))


def cleaned(sections: Dict[str, Any]) -> Dict[str, str]:
    """Saved sections ready for a file."""
    out = {}
    for k in (*ORDER, TRACE):
        body = tidy(str(sections.get(k) or '')).strip()
        body = _BANNER.sub(lambda m: '' if 'DRAFT DOCUMENT' in m.group(0)
                           else m.group(0), body)
        if body:
            out[k] = _one_box_a_line(body)
    return out
