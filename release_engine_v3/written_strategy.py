"""A strategy kept as it was written.

The strategies went through repair passes and a catalogue written per domain:
they replaced the vision, objectives and initiatives by fixed text that names
things the organisation never mentioned. When the model's answer is complete
it is the document. This module says whether it is, and tidies it. An answer
that stays incomplete goes to the older path.
"""
from __future__ import annotations

import re
from difflib import SequenceMatcher
from typing import Any, Callable, Dict, List, Sequence, Tuple

from release_engine_v3.document_prompts import once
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


# lines of the template that a model has copied into its answer
_COPIED = re.compile(
    r'(?m)^[ \t]*[(⚠️ \t]*(?:هذه الركيزة يجب أن تحتوي|قاعدة العدد:'
    r'|دليل واحد لكل فجوة بالضبط)[^\n]*\n*')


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
        body = _plain_names(tidy(once('\n'.join(found.get(k) or ())))).strip()
        if not body:
            continue
        # a drafting notice is about the generator, not the organisation
        body = _BANNER.sub(lambda m: '' if 'DRAFT DOCUMENT' in m.group(0)
                           else m.group(0), body)
        body = _COPIED.sub('', body)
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


_PHASE = re.compile(r'(?m)^#{3,4}\s[^\n]*(?:المرحلة|Phase)[^\n]*$', re.I)


_MONTHS = re.compile(r'(\d{1,2})\s*[-–—]\s*(\d{1,2})')
_PILLAR = re.compile(r'(?m)^###\s[^\n]*(?:الركيزة|Pillar)[^\n]*$', re.I)
_GAP_NO = re.compile(r'(?:الفجوة|Gap)\s*#?\s*(\d+)', re.I)


_DEALS = re.compile(
    r'\s*[—–-]\s*(?:معالجة|يعالج|تعالج|يغلق|تغلق|إغلاق|closes|closing|addresses'
    r'|addressing)\s+(?:الفجو|gaps?\b).*$', re.I | re.S)


def _bare(name: str) -> str:
    """An initiative or activity without «— معالجة الفجوة 3» after its name."""
    return _DEALS.sub('', name.strip(' *')).strip(' *') or name.strip(' *')


def _phases(body: str):
    """(text before the phases, [the lines of each phase])."""
    heads = list(_PHASE.finditer(body))
    if not heads:
        return body, []
    ends = [h.start() for h in heads[1:]] + [len(body)]
    return body[:heads[0].start()], [
        body[h.start():e].split('\n') for h, e in zip(heads, ends)]


def _numbered(lines: List[str]) -> List[str]:
    """The rows of a phase counted 1, 2, 3 again."""
    out, n = [], 0
    for line in lines:
        if re.match(r'\s*\|\s*\d+\s*\|', line):
            n += 1
            line = re.sub(r'(\|\s*)\d+', rf'\g<1>{n}', line, count=1)
        out.append(line)
    return out


_REST = re.compile(r'^\s*(?:استكمال|إكمال|متابعة|Complet(?:e|ing|ion of)|Finish(?:ing)?)\s+', re.I)
_BEGUN = re.compile(r'^\s*(?:بدء|البدء في|الشروع في|Begin(?:ning)?|Start(?:ing)?)\s+', re.I)


def one_work(sections: Dict[str, str]) -> Dict[str, str]:
    """«بدء بناء النظام» 5-12 and «استكمال النظام» 5-14 for the same gap is one
    row from the first month to the last, in the phase it begins in."""
    before, phases = _phases(sections.get('roadmap') or '')
    open_: Dict[str, tuple] = {}
    moved = False
    for p, lines in enumerate(phases):
        for line in list(lines):
            cells = split_row(line) if line.lstrip().startswith('|') else []
            months = _MONTHS.search(cells[3]) if len(cells) == 5 else None
            gaps = set(_GAP_NO.findall(cells[1])) if months else set()
            if len(gaps) != 1 or not cells[0].strip().isdigit():
                continue
            gap, (first, last) = gaps.pop(), map(int, months.groups())
            was = open_.get(gap)
            if not was or not _REST.match(cells[1]) or was[0] == p \
                    or not was[2] <= first <= was[3] + 1:
                if not _REST.match(cells[1]):
                    open_.setdefault(gap, (p, line, first, last))
                continue
            q, old, start, end = was
            a = [c.strip() for c in split_row(old)]
            # what was left for a later phase is in this row now
            a[1] = re.sub(r'[،,]?\s*(?:تمهيداً|في انتظار|pending|ahead of)[^،,.؛]*$', '',
                          _BEGUN.sub('', a[1])).strip()
            ar = re.search('[\u0600-\u06ff]', a[1])
            a[3] = re.sub(r'\s*\([^()]*\)', '', a[3]).strip()
            when = _MONTHS.search(a[3])
            a[3] = a[3][:when.start()] + f'{start}-{max(end, last)}'
            a[4] = ('، ' if ar else ', ').join(
                dict.fromkeys((a[4], cells[4].strip())))
            row = '| ' + ' | '.join(a) + ' |'
            phases[q][phases[q].index(old)] = row
            lines.remove(line)
            open_[gap] = (q, row, start, max(end, last))
            moved = True
    if not moved:
        return sections
    return dict(sections, roadmap=before + ''.join(
        '\n'.join(_numbered(lines)) for lines in phases))


def one_row(sections: Dict[str, str]) -> Dict[str, str]:
    """Work of one gap with the same months in two phases becomes one row.

    It stays in the earlier phase, unless it starts after everything else
    there: then it belongs to the later one."""
    before, phases = _phases(sections.get('roadmap') or '')
    found: Dict[tuple, List[tuple]] = {}
    starts: Dict[int, Dict[int, int]] = {}
    for p, lines in enumerate(phases):
        for n, line in enumerate(lines):
            cells = split_row(line) if line.lstrip().startswith('|') else []
            months = _MONTHS.search(cells[3]) if len(cells) == 5 else None
            if not months or not cells[0].strip().isdigit():
                continue
            starts.setdefault(p, {})[n] = int(months.group(1))
            gaps = set(_GAP_NO.findall(cells[1]))
            if len(gaps) == 1:
                found.setdefault((gaps.pop(), *months.groups()), []).append((p, n))
    drop = set()
    for (_gap, first, last), rows in found.items():
        if len(rows) != 2 or (rows[0][0] == rows[1][0] and not _REST.match(
                split_row(phases[rows[1][0]][rows[1][1]])[1])):
            continue
        early, late = rows
        others = [m for n, m in starts[early[0]].items() if n != early[1]]
        keep, gone = ((late, early) if others and int(first) > max(others)
                      else (early, late))
        a, b = (split_row(phases[x][n]) for x, n in (early, late))
        # the second half names itself «completing» the first
        rest = re.sub(r'^\s*استكمال\s+', '', b[1])
        if early[0] == late[0]:     # the first says it all
            rest = ''
        if rest != b[1] and re.match(r'(?:خطة|برنامج|سياسة|دليل|إجراء)\b', rest):
            rest = 'إعداد ' + rest
        activity = rest if len(rest) > len(a[1]) else a[1]
        when = re.sub(r'\s*\([^()]*\)', '', a[3]).strip()
        made = '، ' if re.search('[\u0600-\u06ff]', activity) else ', '
        output = made.join(dict.fromkeys((a[4].strip(), b[4].strip())))
        phases[keep[0]][keep[1]] = '| ' + ' | '.join(
            ('0', activity.strip(), a[2].strip(), when, output)) + ' |'
        drop.add(gone)
    if not drop:
        return sections
    return dict(sections, roadmap=before + ''.join(
        '\n'.join(_numbered([x for n, x in enumerate(lines) if (p, n) not in drop]))
        for p, lines in enumerate(phases)))


_AGREED = re.compile(
    r'(?m)^- (?:الفجوة|Gap) (\d+) \(.*? — (?:الأشهر|months) (\d{1,2})-(\d{1,2})\b')


def on_time(sections: Dict[str, str], prompt: str) -> Dict[str, str]:
    """The main work of a gap has the months agreed for it in ``prompt``.

    The roadmap shortened them to fit the months of a phase."""
    agreed = {n: (a, b) for n, a, b in _AGREED.findall(str(prompt or ''))}
    lines = (sections.get('roadmap') or '').split('\n')
    found: Dict[str, List[int]] = {}
    for n, line in enumerate(lines):
        cells = split_row(line) if line.lstrip().startswith('|') else []
        gaps = _closed(cells[1]) if len(cells) == 5 else []
        if len(gaps) == 1 and _MONTHS.search(cells[3]):
            found.setdefault(gaps[0], []).append(n)
    for gap, rows in found.items():
        if gap not in agreed or len(rows) != 1:
            continue
        cells = [c.strip() for c in split_row(lines[rows[0]])]
        months = _MONTHS.search(cells[3])
        if months.groups() == agreed[gap]:
            continue
        cells[3] = cells[3][:months.start()] + '-'.join(agreed[gap])
        lines[rows[0]] = '| ' + ' | '.join(cells) + ' |'
    # of several rows, the one that reaches the target of the gap ends with it:
    # an objective had 70% by month 8 and the roadmap by month 14
    for gap, target in _TARGET.findall(str(prompt or '')):
        rows = found.get(gap, [])
        if gap not in agreed or len(rows) < 2:
            continue
        start, end = map(int, agreed[gap])
        for n in rows:
            cells = [c.strip() for c in split_row(lines[n])]
            months = _MONTHS.search(cells[3])
            if int(months.group(2)) <= end or _AGAIN.match(cells[1]) or not re.search(
                    rf'(?<![\d.]){target}\s*[%٪]', cells[1] + ' ' + cells[4]):
                continue
            first = int(months.group(1))
            cells[3] = (cells[3][:months.start()]
                        + f'{first if first < end else start}-{end}')
            lines[n] = '| ' + ' | '.join(cells) + ' |'
    return dict(sections, roadmap='\n'.join(lines))


_TARGET = re.compile(
    r'(?m)^- (?:الفجوة|Gap) (\d+) \(.*? — (?:الأشهر|months) \d{1,2}-\d{1,2}\b.*?'
    r'[:：]\s*(\d{1,3})\s*[%٪][^\n:]*$')
_AGAIN = re.compile(r'\s*(?:إعادة|مراجعة|تحديث|الحفاظ|re-?|review|maintain|updat)', re.I)


def by_others(sections: Dict[str, str]) -> Dict[str, str]:
    """A guide step that appoints the director is not done by the director,
    but by who did the step before it."""
    out, before = [], ''
    for line in (sections.get('gaps') or '').split('\n'):
        cells = [c.strip() for c in split_row(line)] if line.lstrip().startswith('|') else []
        if len(cells) == 5 and cells[0].isdigit():
            role = re.match(r'(?:استكمال\s+)?(?:تعيين|appoint(?:ing)?(?:\s+the)?)\s+(\S+(?:\s+\S+){1,2})',
                            cells[1], re.I)
            if role and before and role.group(1).lower() in cells[2].lower() \
                    and role.group(1).lower() not in before.lower():
                cells[2] = before
                line = '| ' + ' | '.join(cells) + ' |'
            before = cells[2]
        else:
            before = ''
        out.append(line)
    return dict(sections, gaps='\n'.join(out))


_ORDINAL = {w: n for n, w in enumerate((
    'الأول', 'الثاني', 'الثالث', 'الرابع', 'الخامس', 'السادس', 'السابع',
    'الثامن', 'التاسع', 'العاشر', 'الحادي عشر', 'الثاني عشر', 'الثالث عشر',
    'الرابع عشر', 'الخامس عشر', 'السادس عشر', 'السابع عشر', 'الثامن عشر',
    'التاسع عشر', 'العشرون', 'الحادي والعشرون', 'الثاني والعشرون',
    'الثالث والعشرون', 'الرابع والعشرون'), 1)}


def months_in(text: str) -> List[int]:
    """The months named in ``text``, in figures or in words."""
    text = str(text or '').replace('عشرين', 'عشرون')
    words = '|'.join(sorted(_ORDINAL, key=len, reverse=True))
    return [int(a) if a else _ORDINAL[b] for a, b in re.findall(
        rf'(?:شهر|month)\s+(?:(\d{{1,2}})(?!\d)|({words}))', text, re.I)]


def _first_month(cell: str) -> int:
    """The month a guide step begins in: «الشهر 9», «الأشهر 7-9» or «الشهر
    الحادي عشر»; 0 when it names none."""
    m = re.search(r'(?:شهر|month)\D{0,12}?(\d{1,2})', cell, re.I)
    if m:
        return int(m.group(1))
    m = re.search(r'(?:الشهر|الشهران|الأشهر)\s+(?:من\s+)?('
                  + '|'.join(sorted(_ORDINAL, key=len, reverse=True)) + ')', cell)
    return _ORDINAL[m.group(1)] if m else 0


_GAPS_TWO = re.compile(
    r'(?P<do>[يت]ُ?غلق|[يت]ُ?عالج|إغلاق|معالجة|closes|closing|addresses)\s+'
    r'(?:الفجوتين|الفجوات|gaps)\s*(?P<of>\d+(?:\s*(?:و|and|[,،&])\s*\d+)+)', re.I)


def goals_end(sections: Dict[str, str], prompt: str) -> Dict[str, str]:
    """An objective due in month 7 «يغلق الفجوتين 4 و7» when gap 7 is closed
    in month 12: it closes the first and prepares for the other."""
    ends = {n: int(b) for n, _a, b in _AGREED.findall(str(prompt or ''))}
    out = []
    for line in (sections.get('vision') or '').split('\n'):
        cells = [c.strip() for c in split_row(line)] if line.lstrip().startswith('|') else []
        due = re.findall(r'\d+', cells[-1]) if len(cells) > 3 and cells[0].isdigit() else []
        if due:
            due = int(due[-1])

            def told(m):
                gaps = re.findall(r'\d+', m.group('of'))
                late = [g for g in gaps if ends.get(g, 0) > due]
                now = [g for g in gaps if g not in late]
                if not late or not now:
                    return m.group()
                ar = re.search('[\u0600-\u06ff]', m.group())
                each = [f'الفجوة {g} التي تُغلق بحلول الشهر {ends[g]}' if ar else
                        f'gap {g}, which is closed by month {ends[g]}' for g in late]
                first = (('الفجوة ' if len(now) == 1 else 'الفجوتين ' if len(now) == 2
                          else 'الفجوات ') + ' و'.join(now)) if ar else (
                    ('gap ' if len(now) == 1 else 'gaps ') + ' and '.join(now))
                return m.group('do') + ' ' + first + (
                    '، ويمهّد لل' + ' ولل'.join(x[2:] for x in each) if ar else
                    ', and prepares for ' + ' and '.join(each))
            cells = [_GAPS_TWO.sub(told, c) for c in cells]
            new = '| ' + ' | '.join(cells) + ' |'
            if [c.strip() for c in split_row(line)] != cells:
                line = new
        out.append(line)
    return dict(sections, vision='\n'.join(out))


_PERMANENT = re.compile(
    r'(?:تعيين|شغل منصب)\s+(?P<ar>(?:مسؤول|مدير|رئيس|منسق|قائد|مشرف)'
    r'(?:\s+\S+){1,3}?)\s+الدائم(?!\w)'
    r'|appoint\w*\s+(?:of\s+)?(?:the\s+|a\s+)?permanent\s+(?P<en>\w+(?:\s+\w+)?'
    r'\s+(?:manager|officer|director|head|lead))\b', re.I)
_WAITING = re.compile(
    r'\s*[،,]?\s*(?:في انتظار|ريثما|إلى حين|لحين|pending|until)[^|،,.؛;—]*'
    r'(?:الدائم|permanent)[^|،,.؛;—]*?(?=\s*(?:[،,.؛;—]|$))', re.I)


def after_the_interim(sections: Dict[str, str]) -> Dict[str, str]:
    """Work that begins after the permanent manager is in post is not done by
    the interim one: the guide appointed him in month 2, and the roadmap kept
    the interim one in charge until month 5."""
    # permanent role -> (words of the interim one, month); of several steps
    # that speak of the appointment, the last
    found: Dict[str, tuple] = {}
    for line in (sections.get('gaps') or '').split('\n'):
        cells = split_row(line) if line.lstrip().startswith('|') else []
        named = _PERMANENT.search(cells[1]) if len(cells) == 5 else None
        month = _first_month(cells[3]) if named else 0
        if month:
            role = (named.group('ar') or named.group('en')).strip()
            topic = re.escape(role.split()[-1] if named.group('ar')
                              else role.split()[0])
            found[role] = (re.compile(
                rf'(?:مسؤول|مدير|رئيس|منسق|قائد|مشرف)(?:\s+\S+)?\s+{topic}'
                r'\s+المؤقت(?!\w)' if named.group('ar') else
                rf'(?:interim|acting|temporary)\s+{topic}\s+\w+', re.I), max(month, found.get(role, (None, 0))[1]))
    known = [(interim, role, month) for role, (interim, month) in found.items()]
    if not known:
        return sections

    def later(cells, start):
        for interim, role, month in known:
            if start > month:
                cells = [_WAITING.sub('', interim.sub(lambda _m, r=role: r, c)).strip()
                         if interim.search(c) else c for c in cells]
        return cells
    begins: Dict[str, int] = {}
    out = dict(sections)
    lines = (sections.get('roadmap') or '').split('\n')
    for n, line in enumerate(lines):
        cells = [c.strip() for c in split_row(line)] if line.lstrip().startswith('|') else []
        months = (_MONTHS.search(cells[3]) or _SINGLE.search(cells[3])
                  ) if len(cells) == 5 else None
        if not months:
            continue
        start = int(months.group(1))
        for gap in _closed(cells[1]):
            begins.setdefault(gap, start)
        new = later(cells, start)
        if new != cells:
            lines[n] = '| ' + ' | '.join(new) + ' |'
    out['roadmap'] = '\n'.join(lines)
    lines = (sections.get('pillars') or '').split('\n')
    for n, line in enumerate(lines):
        cells = [c.strip() for c in split_row(line)] if line.lstrip().startswith('|') else []
        gaps = _CLOSES.findall(' '.join(cells)) if len(cells) == 4 else []
        if len(set(gaps)) == 1 and gaps[0] in begins:
            new = later(cells, begins[gaps[0]])
            if new != cells:
                lines[n] = '| ' + ' | '.join(new) + ' |'
    out['pillars'] = '\n'.join(lines)
    return out


def _roles(cell: str) -> List[str]:
    return [x.strip(' *') for x in re.split(r'\s*(?:[،,;؛/&]|\s[—–-]\s|\sand\s)\s*', cell)
            if x.strip(' *')]


def owners_exist(sections: Dict[str, str], said: object = '') -> Dict[str, str]:
    """An indicator whose owner the plan never appoints or gives any work goes
    to the one who does that work in the roadmap."""
    kpis = sections.get('kpis') or ''
    plan = ' '.join([*(str(sections.get(k) or '') for k in (
        'pillars', 'gaps', 'roadmap', 'confidence')), str(said or '')]).lower()
    doer: Dict[str, str] = {}
    for line in (sections.get('roadmap') or '').split('\n'):
        cells = split_row(line) if line.lstrip().startswith('|') else []
        roles = _roles(cells[2]) if len(cells) == 5 and cells[0].strip().isdigit() else []
        for gap in _closed(cells[1]) if roles else ():
            doer.setdefault(gap, roles[0])
    # the objective in row n closes a gap and is measured by indicator n
    goals = [split_row(x) for x in (sections.get('vision') or '').split('\n')
             if re.match(r'\s*\|\s*\d+\s*\|', x)]
    by_kpi: Dict[str, List[str]] = {}
    for line in str(sections.get(TRACE) or '').split('\n'):
        cells = [c.strip() for c in split_row(line)] if line.lstrip().startswith('|') else []
        if len(cells) == 6 and cells[2] in trace_lists(sections)['gaps']:
            gap = str(trace_lists(sections)['gaps'].index(cells[2]) + 1)
            for name in re.split(r'[؛;]\s*', cells[4]):
                by_kpi.setdefault(name, []).append(gap)
    unknown: Dict[str, List[str]] = {}
    at, names = None, trace_lists(sections)['kpis']
    for line in re.split(r'(?m)^#{3,4}[^\n]*(?:دليل|أدلة|Guide)', kpis)[0].split('\n'):
        cells = [c.strip(' *') for c in split_row(line)] if line.lstrip().startswith('|') else []
        if not cells or is_separator(line.strip()):
            continue
        if not cells[0].isdigit():
            at = next((i for i, c in enumerate(cells) if re.fullmatch(
                r'(?:المالك|الجهة المالكة|المسؤول|Owner|Responsible)', c, re.I)), None)
            continue
        if at is None or at >= len(cells) or len(cells) < 4:
            continue
        gaps = by_kpi.get(cells[1], []) or (
            _GAP_NO.findall(' '.join(goals[int(cells[0]) - 1]))
            if len(goals) == len(names) and 0 < int(cells[0]) <= len(goals) else [])
        for role in _roles(cells[at]):
            if role.lower() not in plan and len(role.split()) > 1:
                unknown.setdefault(role, []).extend(
                    doer[g] for g in gaps[:1] if g in doer)
    for role, by in sorted(unknown.items(), key=lambda x: -len(x[0])):
        if by:
            who = max(dict.fromkeys(by), key=by.count)
            kpis = re.sub(rf'(?<!\w){re.escape(role)}(?!\w)', lambda _m: who, kpis)
    return dict(sections, kpis=kpis)


_WHEN = re.compile(
    r'(?:(?:الأشهر|أشهر)|months)\s*(\d{1,2})\s*[-–—]\s*(\d{1,2})'
    r'|(?:(?:ابتداءً|بدءاً|اعتباراً) من الشهر|from month)\s*(\d{1,2})', re.I)
# «بحلول الشهر 9», and not one of two dates such as a yearly report has
_BY = re.compile(
    r'((?:بحلول|قبل نهاية|في|حتى|خلال) (?:نهاية )?الشهر|(?:by|within|during) (?:the end of )?month)\s*(\d{1,2})'
    r'(?!\s*(?:و|and|[-–—\d]))', re.I)


def _promised(sections: Dict[str, str]) -> Dict[str, str]:
    """Initiative -> the months its own description or output names."""
    out = {}
    for line in (sections.get('pillars') or '').split('\n'):
        cells = split_row(line) if line.lstrip().startswith('|') else []
        when = next(filter(None, (
            word.search(cell) for cell in cells[2:] for word in (_WHEN, _BY))),
            None) if len(cells) == 4 else None
        if when:
            out[cells[1].strip(' *')] = when.group()
    return out


_OTHERS_DATE = re.compile(
    r'(?:المُ?عدّ?|المُ?نجز|المُ?عتمد|المكتمل|الصادر|المُ?نتهي|prepared|completed|approved|finished|issued)ة?\s*'
    r'(?:في|خلال|بنهاية|in|during|by)?\s*$', re.I)


def same_months(sections: Dict[str, str]) -> Dict[str, str]:
    """An initiative with a roadmap row of its own name has that row's months.

    The description was written before the row existed and named others."""
    dated = {}
    for lines in _phases(sections.get('roadmap') or '')[1]:
        for line in lines:
            cells = split_row(line) if line.lstrip().startswith('|') else []
            if len(cells) == 5 and _MONTHS.search(cells[3]):
                dated[_bare(cells[1])] = cells[3].strip()
    out = []
    for line in (sections.get('pillars') or '').split('\n'):
        cells = split_row(line) if line.lstrip().startswith('|') else []
        when = dated.get(_bare(cells[1])) if len(cells) == 4 else None
        old = _WHEN.search(cells[2]) if when else None
        # «وفق نتائج تحليل الأثر المُعدّ في الأشهر 4-6» dates the analysis
        if old and _OTHERS_DATE.search(cells[2][:old.start()]):
            old = None
        if old and _MONTHS.search(when).groups() != old.groups()[:2]:
            # what it ran beside in the old months it no longer runs beside
            after = re.sub(r'^\s*(?:بالتوازي|بالتزامن) مع[^،.؛—]*'
                           r'|^\s*(?:in parallel|together) with[^,.;—]*', '',
                           cells[2][old.end():])
            when = re.sub(r'\s*\([^()]*\)', '', when).strip()
            if old.group(3):    # «ابتداءً من الشهر 9» stood without «في»
                when = ('خلال ' if 'الشهر' in old.group() else 'during ') + when
            cells[2] = cells[2][:old.start()] + when + after
        if when:
            # and the output beside it ends when the row does
            first, last = _MONTHS.search(when).groups()
            old = _WHEN.search(cells[3])
            if old and old.group(1):
                cells[3] = (cells[3][:old.start(1)] + f'{first}-{last}'
                            + cells[3][old.end(2):])
            elif not old and len(re.findall(r'(?:ال)?شهر(?!\w)|\bmonths?\b', cells[3], re.I)) == 1:
                cells[3] = _BY.sub(rf'\g<1> {last}', cells[3])
            line = '| ' + ' | '.join(c.strip() for c in cells) + ' |'
        out.append(line)
    return dict(sections, pillars='\n'.join(out))


def in_its_phase(sections: Dict[str, str]) -> Dict[str, str]:
    """Work that begins before its phase does goes to the phase it begins in,
    when the phases name their months."""
    before, phases = _phases(sections.get('roadmap') or '')
    begins = [_MONTHS.search(lines[0]) for lines in phases]
    if len(phases) < 2 or not all(begins):
        return sections
    begins = [int(m.group(1)) for m in begins]
    if begins != sorted(set(begins)):
        return sections

    def start(line):
        cells = split_row(line) if line.lstrip().startswith('|') else []
        months = _MONTHS.search(cells[3]) if len(cells) == 5 else None
        return int(months.group(1)) if months and cells[0].strip().isdigit() else 0
    moved = False
    for p in range(1, len(phases)):
        for line in [x for x in phases[p] if 0 < start(x) < begins[p]]:
            to = max((q for q in range(p) if begins[q] <= start(line)), default=None)
            table = [n for n, x in enumerate(phases[to]) if start(x)] if to is not None else []
            left = sum(1 for x in phases[p] if re.match(r'\s*\|\s*\d+\s*\|', x))
            if not table or left < 2:
                continue
            phases[p].remove(line)
            cells = [c.strip() for c in split_row(line)]
            cells[3] = re.sub(r'\s*\([^()]*\)', '', cells[3]).strip()
            at = next((n for n in table if start(phases[to][n]) > start(line)),
                      table[-1] + 1)
            phases[to].insert(at, '| ' + ' | '.join(cells) + ' |')
            moved = True
    if not moved:
        return sections
    return dict(sections, roadmap=before + ''.join(
        '\n'.join(_numbered(lines)) for lines in phases))


def schedule_prompt(sections: Dict[str, str], lang: str) -> str:
    """Ask for a roadmap row for each initiative that has none.

    The pillars and the roadmap are written side by side, so an initiative
    beyond the main work of a gap was promised and never dated."""
    lists = trace_lists(sections)

    def listed(items):
        return '\n'.join(f'{n}. {x}' for n, x in enumerate(items, 1))
    said = _promised(sections)
    initiatives = [f'{x} ({said[x]})' if x in said else x
                   for x in lists['pillars']]
    roadmap = sections.get('roadmap') or ''
    pillars = [re.sub(r'^#+\s*', '', m.group())
               for m in _PILLAR.finditer(sections.get('pillars') or '')]
    if lang == 'ar':
        return (
            f"الفجوات:\n{listed(lists['gaps'])}\n\nالركائز:\n{listed(pillars)}\n\n"
            f"مبادرات الركائز:\n{listed(initiatives)}\n\nخارطة الطريق:\n{roadmap}\n\n"
            'الجدول الأول: ما المبادرات التي لا ينفّذها أي نشاط في خارطة الطريق؟ المبادرة التي '
            'يغطيها نشاط قائم ولو بصياغة أخرى أو ضمن عمل أوسع لا تُذكر. لكل مبادرة '
            'باقية صف واحد، ولا تضف عملاً غير المبادرات أعلاه. الأشهر من بداية '
            'البرنامج بين 1 و24، بعد انتهاء ما تحتاجه المبادرة من أعمال الخارطة، '
            'والتدريب على إجراء يسبق اختباره. والأشهر المذكورة بجانب المبادرة تُكتب كما '
            'هي ما لم تسبق عملاً تحتاجه، '
            'والمسؤول دور ورد في الخارطة:\n'
            '| رقم المبادرة | رقم المرحلة | المسؤول | الأشهر | المخرج | تنتظر النشاط |\n'
            '|---|---|---|---|---|---|\nتُكتب الأشهر هكذا: 3-5. والعمود الأخير هو النشاط '
            'الذي تحتاج المبادرة إلى ناتجه المكتمل، مثل 1.3 للنشاط 3 في المرحلة 1: '
            'توعية أصحاب دور أو تدريبهم ينتظر تعيينهم، والتدريب على منهجية أو على قراءة '
            'تقرير ينتظر إعدادهما، ولا ينتظر نشاطاً يطبّقها المتدربون فيه أو جلسات يحضرونها. واكتب 0 إن لم تنتظر شيئاً.\n\n'
            'الجدول الثاني: صف لكل فجوة من الفجوات أعلاه بلا استثناء. اكتب رقم المبادرة '
            'التي تنفّذ النشاط الرئيسي الذي يغلقها في الخارطة، ثم «-» في بقية الأعمدة. '
            'التوعية بالعمل أو التدريب عليه أو التنبيه إليه أو التصعيد أو حفظ وثائقه أو '
            'اختباره لا يُعد تنفيذاً له. فإن لم تنفّذه مبادرة فاكتب 0، وصف ذلك النشاط '
            'نفسه، لا عملاً جديداً، في الركيزة الأقرب إليه:\n'
            '| رقم الفجوة | رقم المبادرة | رقم الركيزة | اسم النشاط مبادرةً | الوصف في جملة | المخرج المتوقع |\n'
            '|---|---|---|---|---|---|\n\n'
            'الجدول الثالث: ما المبادرات التي تعيد عمل مبادرة أخرى ومخرجها نفسه، ولو في '
            'ركيزة أخرى؟ التدريب على العمل أو مراجعته أو أداته التقنية ليس إعادة له:\n'
            '| رقم المبادرة الباقية | رقم المبادرة المعادة |\n|---|---|\n\n'
            'أجب بالجداول الثلاثة وحدها، واكتب «لا يوجد» مكان الجدول الذي لا صفوف له.')
    return (
        f"Gaps:\n{listed(lists['gaps'])}\n\nPillars:\n{listed(pillars)}\n\n"
        f"Initiatives of the pillars:\n{listed(initiatives)}\n\nRoadmap:\n{roadmap}\n\n"
        'First table: which initiatives are carried out by no activity in the roadmap? Leave '
        'out one that an activity covers in other words or as part of wider '
        'work. Write one row for each that is left, and add no work beyond the '
        'initiatives above. Months count from the start of the programme, 1 to '
        '24, after the roadmap work the initiative needs has ended; training on a '
        'procedure comes before its test. Months given beside an initiative are '
        'kept unless they come before work it needs; the owner is a role named in the roadmap:\n'
        '| Initiative no. | Phase no. | Owner | Months | Output | Waits for |\n'
        '|---|---|---|---|---|---|\nWrite months as 3-5. The last column is the activity whose '
        'finished output the initiative needs, such as 1.3 for activity 3 of phase 1: '
        'awareness or training of people in a role waits for their appointment, and '
        'training on a method or on reading a report waits until that is ready, but not '
        'for the activity in which the trained apply it or for meetings they sit in. Write '
        '0 when it waits for nothing.\n\n'
        'Second table: one row for every gap above, leaving none out. Write the number '
        'of the initiative that carries out the main activity closing it in the roadmap, '
        'and "-" in the other columns. Awareness of that work, training on it, alerts, '
        'escalation, filing its documents or testing it does not count as doing it. When '
        'no initiative does it write 0 and describe that same activity, no new work, in '
        'the pillar nearest to it:\n'
        '| Gap no. | Initiative no. | Pillar no. | Activity as an initiative | Description in one sentence | Expected output |\n'
        '|---|---|---|---|---|---|\n\n'
        'Third table: which initiatives repeat the work and the output of another, even in '
        'another pillar? Training on the work, reviewing it or its technical tool is not a repeat:\n'
        '| Initiative kept | Initiative repeated |\n|---|---|\n\n'
        'Answer with the three tables only, and "none" in place of one without rows.')


def schedule(sections: Dict[str, str], answer: str, lang: str) -> Dict[str, str]:
    """``sections`` with the rows of ``answer`` added to their phases."""
    names, gaps = (trace_lists(sections)[k] for k in ('pillars', 'gaps'))
    body = sections.get('roadmap') or ''
    pillars = list(_PILLAR.finditer(sections.get('pillars') or ''))
    doing: Dict[int, tuple] = {}
    heads = list(_PHASE.finditer(body))
    text = str(answer or '').translate(
        str.maketrans('٠١٢٣٤٥٦٧٨٩–—', '0123456789--'))
    text = re.sub(r'(?m)^[ \t]*(\d{1,2})[ \t]*\n\s*\|', r'| \1 |', text)
    new: Dict[int, List[List[str]]] = {}
    # when each activity ends, and when each phase begins
    ends: Dict[tuple, int] = {}
    begins: Dict[int, int] = {}
    for p, lines in enumerate(_phases(body)[1], 1):
        named = _MONTHS.search(lines[0])
        for line in lines:
            cells = split_row(line) if line.lstrip().startswith('|') else []
            when = (_MONTHS.search(cells[3]) or _SINGLE.search(cells[3])
                    ) if len(cells) == 5 else None
            if when and cells[0].strip().isdigit():
                ends[p, int(cells[0])] = int(when.group(when.lastindex))
                begins[p] = min(begins.get(p, 24), int(when.group(1)))
        if named:
            begins[p] = int(named.group(1))
    seen, known, again = set(), {_bare(x) for x in names}, {}
    for line in text.split('\n'):
        cells = [c.strip(' *`') for c in line.strip().strip('|').split('|')]
        if len(cells) == 2 and all(c.isdigit() for c in cells):
            again[int(cells[1])] = int(cells[0])
            continue
        if len(cells) == 6 and all(cells) and cells[0].isdigit() \
                and cells[1] == '0' and cells[2].isdigit():
            gap, pillar, name = int(cells[0]), int(cells[2]), _bare(cells[3])
            if (0 < gap <= len(gaps) and 0 < pillar <= len(pillars)
                    and gap not in doing and 5 < len(name) <= 160
                    and min(len(c) for c in cells[4:]) > 3
                    and name not in known
                    and not _is_there(name, gap, sections.get('pillars') or '')):
                known.add(name)
                doing[gap] = (pillar, [name, *cells[4:]])
            continue
        if len(cells) not in (5, 6) or not all(cells):
            continue
        months = re.search(r'(\d+)\s*-\s*(\d+)', cells[3])
        if not (cells[0].isdigit() and cells[1].isdigit() and months):
            continue
        number, phase = int(cells[0]), int(cells[1])
        first, last = int(months.group(1)), int(months.group(2))
        if 0 < number <= len(names) and _set_up(names[number - 1], body):
            continue
        if (not 0 < number <= len(names) or not 0 < phase <= len(heads)
                or number in seen or not 1 <= first <= last <= 24
                or cells[2] in '--' or len(cells[4]) < 4):
            continue
        waits = re.search(r'(\d)\s*[.٫]\s*(\d+)', cells[5]) if len(cells) == 6 else None
        ready = ends.get(tuple(map(int, waits.groups())), 0) if waits else 0
        if first <= ready < 24:
            first, last = ready + 1, min(24, ready + 1 + last - first)
        # in the phase that is running by then, whatever number it was given
        order = [begins.get(p, 0) for p in range(1, len(heads) + 1)]
        if all(order) and order == sorted(set(order)):
            phase = max([1] + [p for p, m in begins.items() if m <= first])
        seen.add(number)
        new.setdefault(phase, []).append(
            [names[number - 1], cells[2],
             f'الأشهر {first}-{last}' if lang == 'ar' else
             f'Months {first}-{last}', cells[4]])
    drop = _repeats(sections.get('pillars') or '', names, again)
    for rows in new.values():
        rows[:] = [r for r in rows if r[0] not in drop]
    joined = {}
    for gap, (pillar, (name, what, output)) in doing.items():
        told = f'معالجة الفجوة {gap}: ' if lang == 'ar' else f'Closes gap {gap}: '
        joined.setdefault(pillar, []).append(
            [name, what if _GAP_NO.search(what) else told + what, output])
    return dict(
        sections, roadmap=_with_rows(body, heads, new),
        pillars=_without(_with_rows(
            sections.get('pillars') or '', pillars, joined), drop))


def _is_there(name: str, gap: int, pillars: str) -> bool:
    """An initiative for the same gap has nearly this name already."""
    words = [w for w in name.split() if len(w) > 2]
    for line in pillars.split('\n'):
        cells = split_row(line) if re.match(r'\s*\|\s*\d+\s*\|', line) else []
        if len(cells) == 4 and str(gap) in _GAP_NO.findall(' '.join(cells[1:3])) \
                and SequenceMatcher(None, words, [
                    w for w in _bare(cells[1]).split() if len(w) > 2],
                    False).ratio() >= .6:
            return True
    return False


_SETS_UP = r'(?:إنشاء|تأسيس|تشكيل|establish\w*|set(?:ting)? up|form(?:ing|ation of)?|creat\w+)'
_BODY = re.compile(_SETS_UP + r'\s+(?:the\s+|an?\s+)?((?:لجنة|اللجنة|مجلس|المجلس|فريق)(?:\s+\S+)?'
                   r'|(?:\w+\s+)?(?:committee|council|board))', re.I)


def _set_up(name: str, roadmap: str) -> bool:
    """«تأسيس اللجنة التوجيهية» when a row of the roadmap forms it already,
    among other things: it was added a second time, with later months."""
    made = _BODY.match(name.strip())
    if not made:
        return False
    return any(
        re.search(_SETS_UP + r'\s+(?:the\s+|an?\s+)?' + re.escape(made.group(1))
                  + r'(?!\w)', split_row(line)[1], re.I)
        for line in roadmap.split('\n')
        if re.match(r'\s*\|\s*\d+\s*\|', line) and len(split_row(line)) == 5)


def _repeats(body: str, names: List[str], again: Dict[int, int]) -> set:
    """Initiatives said to repeat another, when both name the same gaps and
    the pillar keeps two others."""
    drop = set()
    parts = re.split(r'(?m)(?=^###\s)', body)
    for gone, kept in sorted(again.items()):
        if gone == kept or not (0 < gone <= len(names) and 0 < kept <= len(names)) \
                or names[kept - 1] in drop:
            continue
        rows = {}
        for part in parts:
            own = [split_row(x) for x in part.split('\n')
                   if re.match(r'\s*\|\s*\d+\s*\|', x)]
            for cells in own:
                if len(cells) == 4:
                    rows[cells[1].strip(' *')] = (
                        set(_GAP_NO.findall(' '.join(cells[1:3]))),
                        [c[1].strip(' *') for c in own])
        a, b = rows.get(names[gone - 1]), rows.get(names[kept - 1])
        if a and b and a[0] and a[0] == b[0] and \
                sum(1 for x in a[1] if x not in drop) > 2:
            drop.add(names[gone - 1])
    return drop


def _without(body: str, drop: set) -> str:
    """``body`` without the initiatives named in ``drop``."""
    if not drop:
        return body
    return ''.join('\n'.join(_numbered([
        x for x in part.split('\n')
        if not (re.match(r'\s*\|\s*\d+\s*\|', x)
                and split_row(x)[1].strip(' *') in drop)]))
        for part in re.split(r'(?m)(?=^###\s)', body))


_SINGLE = re.compile(r'(?:الشهر|month)\s*(\d{1,2})(?!\s*[-–—\d])', re.I)
_ONCE_DONE = re.compile(
    r'(?:بعد|عقب|after|once|following)[^|.؛;]{0,90}?(?:الفجوة|gap)\s*#?\s*(\d+)', re.I)
_CLOSES = re.compile(
    r'(?:[يت]ُ?عالج|معالجة|[يت]ُ?غلق|إغلاق|closes|addresses)\s+(?:الفجوة|gap)\s*(?:رقم|#)?\s*(\d+)', re.I)


_IN_BRACKETS = re.compile(r'\((?:الفجوة|gap)\s*(?:رقم|#)?\s*(\d+)\)', re.I)


def _closed(activity: str) -> List[str]:
    """The gaps a roadmap row closes: «— يعالج الفجوة 3», or a plain «(الفجوة
    3)» when the row is no repeat and names no work of that gap as done."""
    found = _CLOSES.findall(activity)
    if found or _AGAIN.match(activity):
        return found
    done = _ONCE_DONE.findall(activity)
    return [n for n in _IN_BRACKETS.findall(activity) if n not in done]


def after_it_ends(sections: Dict[str, str]) -> Dict[str, str]:
    """«إعادة اختبار بعد تعيين الملاك (الفجوة 6)» comes after the months in
    which gap 6 is closed; it was dated before they end."""
    before, phases = _phases(sections.get('roadmap') or '')
    ends: Dict[str, int] = {}
    for lines in phases:
        for line in lines:
            cells = split_row(line) if line.lstrip().startswith('|') else []
            months = _MONTHS.search(cells[3]) if len(cells) == 5 else None
            main = _closed(cells[1]) if months else None
            if main:
                ends.setdefault(main[0], int(months.group(2)))
    def start(line):
        cells = split_row(line) if line.lstrip().startswith('|') else []
        when = (_MONTHS.search(cells[3]) or _SINGLE.search(cells[3])
                ) if len(cells) == 5 else None
        return int(when.group(1)) if when and cells[0].strip().isdigit() else 0
    moved = False
    for p, lines in enumerate(phases):
        for n, line in enumerate(list(lines)):
            cells = split_row(line) if line.lstrip().startswith('|') else []
            if len(cells) != 5 or _closed(cells[1]):
                continue
            needs = [ends[g] for g in _ONCE_DONE.findall(cells[1]) if g in ends]
            when = _MONTHS.search(cells[3]) or _SINGLE.search(cells[3])
            if not needs or not when:
                continue
            first, last = int(when.group(1)), int(when.group(when.lastindex))
            to = max(needs) + 1
            if first >= to or to + last - first > 24:
                continue
            months = str(to) if when.lastindex == 1 else f'{to}-{to + last - first}'
            cells[3] = (cells[3][:when.start(1)] + months
                        + re.sub(r'\s*\([^()]*\)', '', cells[3][when.end():]))
            row = '| ' + ' | '.join(c.strip() for c in cells) + ' |'
            at = lines.index(line)
            lines[at] = row
            moved = True
            # the next phase has begun by then: the work belongs there
            later = [k for k, x in enumerate(phases[p + 1]) if start(x)] \
                if p + 1 < len(phases) else []
            if later and to >= min(start(phases[p + 1][k]) for k in later) \
                    and sum(1 for x in lines if start(x)) > 2:
                del lines[at]
                phases[p + 1].insert(next(
                    (k for k in later if start(phases[p + 1][k]) > to),
                    later[-1] + 1), row)
    if not moved:
        return sections
    return dict(sections, roadmap=before + ''.join(
        '\n'.join(_numbered(lines)) for lines in phases))


_AFTER = re.compile(
    r'\s*[—–،,-]?\s*(?:و?(?:يُ?بدأ|تُ?بدأ|ينطلق|تنطلق)\s+)?بعد\s+(?:الانتهاء من|اكتمال|استكمال'
    r'|اعتماد|إنجاز|إكمال|إتمام|إعداد|بناء)\s+(?P<ar>[^|،؛.()—–]{3,90})'
    r'|\s*[—–,-]?\s*(?:(?:starts?|begins?)\s+)?(?:after|once)\s+(?:the\s+)?(?:completion|approval|end) of'
    r'\s+(?P<en>[^|,;.()—–]{3,90})', re.I)


def _stems(text: str) -> set:
    text = re.sub(r'\bBIA\b|business impact analysis', 'تحليل الأثر', text, flags=re.I)
    return {re.sub(r'^و?(?:ال|لل|بال)?', '', w) for w in re.findall(r'\w{3,}', text)
            } - {'نتائج', 'عمال', 'أعمال', 'the', 'and', 'results'}


def after_what_is_ready(sections: Dict[str, str]) -> Dict[str, str]:
    """A row for months 6-11 «بعد الانتهاء من خطة المستودع», when that plan
    runs until month 8, loses these words: the dates are the agreed ones."""
    lines = (sections.get('roadmap') or '').split('\n')
    rows = {}
    for n, line in enumerate(lines):
        cells = [c.strip() for c in split_row(line)] if line.lstrip().startswith('|') else []
        months = (_MONTHS.search(cells[3]) or _SINGLE.search(cells[3])
                  ) if len(cells) == 5 else None
        if months and cells[0].isdigit():
            rows[n] = (cells, int(months.group(1)), int(months.group(months.lastindex)))
    own = {n: _stems(_AFTER.sub('', r[0][1])) for n, r in rows.items()}

    def ready(what: str, n: int) -> bool:
        for part in re.split(r'\s+(?:و(?=\w)|and\s)', what):
            words = _stems(part)
            fit = {k: len(words & own[k]) / len(words) for k in rows if k != n} if words else {}
            best = max(fit.values(), default=0)
            if best >= .6 and min(rows[k][2] for k in fit if fit[k] == best) >= rows[n][1]:
                return False
        return True
    for n, (cells, _first, _last) in rows.items():
        new = _AFTER.sub(lambda m: m.group() if ready(m.group('ar') or m.group('en'), n)
                         else ' ' if m.end() < len(m.string) else '', cells[1])
        new = re.sub(r' {2,}', ' ', new).strip()
        if new != cells[1] and len(new) > 15:
            lines[n] = '| ' + ' | '.join([cells[0], new, *cells[2:]]) + ' |'
    return dict(sections, roadmap='\n'.join(lines))


_WAIT = re.compile(
    r'بعد\s+(?:(?P<one>شهر)|(?P<two>شهرين)|(?P<n>\d+|ثلاثة|أربعة|خمسة|ستة)\s+أشهر)\s+من\s+(?P<ar>ال?تفعيل\w*|ال?إطلاق\w*)'
    r'|(?P<en_n>\d+|one|two|three|four|six)\s+months?\s+after\s+(?P<en>(?:its\s+|the\s+)?(?:activation|launch))', re.I)
_COUNT = {'ثلاثة': 3, 'أربعة': 4, 'خمسة': 5, 'ستة': 6,
          'one': 1, 'two': 2, 'three': 3, 'four': 4, 'six': 6}
_STARTED = re.compile(r'تفعيل|إطلاق|activat|launch', re.I)
_IN_PHASE = re.compile(r'\s*(?:في|ضمن|خلال)\s+المرحلة\s+(?:الأولى|الثانية|الثالثة|الرابعة|\d)(?!\w)'
                       r'|\s*(?:in|during)\s+phase\s+(?:\d|one|two|three|four)\b', re.I)


_PHASE_NOTE = re.compile(r'\s*\([^()]*(?:المرحلة|phase)[^()]*\)', re.I)


def waits_fit(sections: Dict[str, str]) -> Dict[str, str]:
    """A review in month 7 «بعد ثلاثة أشهر من التفعيل» of month 6 is one
    «بعد التفعيل»; and a roadmap row does not name the phase of other work,
    which may have moved since: the months are beside it."""
    out, begun = [], 0
    for line in (sections.get('gaps') or '').split('\n'):
        cells = [c.strip() for c in split_row(line)] if line.lstrip().startswith('|') else []
        if not cells:
            begun = 0
        elif len(cells) == 5 and cells[0].isdigit():
            wait = _WAIT.search(cells[1])
            ends = months_in(cells[3]) + [int(n) for n in re.findall(r'\d+', cells[3])]
            if wait and begun and ends:
                n = wait.group('n') or (wait.group('en_n') or '').lower()
                need = (1 if wait.group('one') else 2 if wait.group('two')
                        else int(n) if n.isdigit() else _COUNT[n])
                if max(ends) - begun < need:
                    cells[1] = _WAIT.sub(lambda m: f'بعد {m.group("ar")}' if m.group('ar')
                                         else f'after {m.group("en")}', cells[1], count=1)
                    line = '| ' + ' | '.join(cells) + ' |'
            elif not wait and _STARTED.search(cells[1]) and ends:
                begun = max(ends)
        out.append(line)
    road = []
    for line in (sections.get('roadmap') or '').split('\n'):
        cells = [c.strip() for c in split_row(line)] if line.lstrip().startswith('|') else []
        if len(cells) == 5 and cells[0].isdigit() and (
                _IN_PHASE.search(cells[1]) or _PHASE_NOTE.search(cells[3])):
            cells[1] = _IN_PHASE.sub('', cells[1]).strip()
            # «4-7 (يمتد إلى المرحلة 2)» in a phase that ends in month 7
            cells[3] = _PHASE_NOTE.sub('', cells[3]).strip()
            line = '| ' + ' | '.join(cells) + ' |'
        road.append(line)
    return dict(sections, gaps='\n'.join(out), roadmap='\n'.join(road))


_TEACHES = re.compile(r'\s*(?:برنامج\s+)?(?:تدريب|تأهيل|train)', re.I)
_AUDITS = re.compile(r'(?:مراجع(?:ة|ات)|تدقيق)\s+(?:ال)?داخلي|(?:المراجع(?:ة|ات)|التدقيق)\s+الداخلي'
                     r'|internal audits?', re.I)


def taught_first(sections: Dict[str, str]) -> Dict[str, str]:
    """The team is trained for the internal audit before it does one: the
    audit was in months 18-20 and its training in 21-24."""
    lines = (sections.get('roadmap') or '').split('\n')
    taught, done = [], []
    for n, line in enumerate(lines):
        cells = [c.strip() for c in split_row(line)] if line.lstrip().startswith('|') else []
        months = _MONTHS.search(cells[3]) if len(cells) == 5 else None
        if months and _AUDITS.search(cells[1]):
            (taught if _TEACHES.match(cells[1]) else done).append(
                (n, cells, int(months.group(1)), int(months.group(2)), months))
    for n, cells, first, last, months in taught:
        audit = min((x[2] for x in done), default=0)
        size = min(last - first, audit - 2)
        if last < audit or size < 0:
            continue
        cells[3] = (cells[3][:months.start()] + f'{audit - 1 - size}-{audit - 1}'
                    + cells[3][months.end():])
        lines[n] = '| ' + ' | '.join(cells) + ' |'
    return dict(sections, roadmap='\n'.join(lines))


_PUTS_TO_USE = re.compile(
    r'(?:تطبيق|تنفيذ)(?:ها|ه)?(?!\w)(?!\s+(?:ال)?(?:نظام|أداة|منصة|حل)(?!\w))'
    r'|تأهيل\s+(?:ال)?مورد|apply\w*|qualif\w+', re.I)
_A_TOOL = re.compile(r'(?<!\w)(?:ال)?(?:نظام|أداة|منصة)(?!\w)|\b(?:tool|platform|system)\b', re.I)
_APPOINTS = re.compile(r'تعيين|شغل المناصب|appoint', re.I)


_AWARE = re.compile(r'(?<!\w)(?:ال)?(?:توعية|وعي)(?!\w)|\bawareness\b', re.I)
_MEETS = re.compile(r'جلس(?:ة|ات)|اجتماع|تقرير|تقارير|session|meeting|report', re.I)


def taught_in_time(sections: Dict[str, str]) -> Dict[str, str]:
    """Those who apply a method are trained as it is first applied: risk
    owners applied theirs in months 8-12 and were trained on it in 13-15,
    buyers qualified the suppliers in 4-7 and learnt how in 13-15."""
    about = {}
    for line in (sections.get('pillars') or '').split('\n'):
        cells = split_row(line) if line.lstrip().startswith('|') else []
        # «— معالجة الفجوة 2» stands after the name or in the description
        gap = (re.search(r'(?:الفجو(?:ة|ات|تين)|gaps?)\s*#?\s*(\d+)', cells[1] + ' ' + cells[2], re.I)
               if len(cells) == 4 else None)
        if gap and (_TEACHES.match(cells[1]) or _AWARE.search(cells[1])) \
                and not _A_TOOL.search(cells[1]):
            about[_bare(cells[1])] = gap.group(1)
    lines = (sections.get('roadmap') or '').split('\n')
    rows, work, meets = [], {}, {}
    for n, line in enumerate(lines):
        cells = [c.strip() for c in split_row(line)] if line.lstrip().startswith('|') else []
        months = _MONTHS.search(cells[3]) if len(cells) == 5 else None
        if not months:
            continue
        first, last = int(months.group(1)), int(months.group(2))
        rows.append((n, cells, first, months))
        if _PUTS_TO_USE.search(cells[1]) and not _APPOINTS.search(cells[1]):
            for gap in _closed(cells[1])[:1]:
                work.setdefault(gap, (first, last))
        # meetings that run for months: those who sit in them learn their part first
        if last - first >= 6 and _MEETS.search(cells[1]) and not _AWARE.search(cells[1]):
            for gap in _closed(cells[1])[:1]:
                meets.setdefault(gap, (first, last))
    for n, cells, first, months in rows:
        name = _bare(cells[1])
        kinds = (meets,) if _AWARE.search(name) else (work, meets)
        begin, end = next((k[about[name]] for k in kinds if about.get(name) in k), (0, 0))
        if begin and first > end > begin:
            cells[3] = cells[3][:months.start()] + f'{begin}-{begin + 1}' + cells[3][months.end():]
            lines[n] = '| ' + ' | '.join(cells) + ' |'
    return dict(sections, roadmap='\n'.join(lines))


# the scale the organisation chose its own level from
_LEVELS = ((1, 'ابتدائي', 'initial'), (2, 'تطويري', 'developing'), (3, 'محدد', 'defined'),
           (4, 'مدار', 'managed'), (5, 'محسن', 'optimi[sz]ed'))


def levels_named(sections: Dict[str, str]) -> Dict[str, str]:
    """«مُدار (مستوى 3)» is «محدد (مستوى 3)» on the scale of the form, where
    «مُدار» is the fourth; the paper then names it so in every place."""
    def spelt(word):
        return word if word.isascii() else ''.join(c + '[\u064b-\u0652]*' for c in word)
    text = '\n'.join(str(v) for v in sections.values())
    wrong = {}
    for number, ar, en in _LEVELS:
        for word, level in ((spelt(ar), r'(?:ال)?مستوى'), (en, 'level')):
            said = {int(x) for m in re.finditer(
                rf'(?<!\w)(?:ال)?{word}\s*\(\s*(?:{level}\s*)?([1-5])\s*\)'
                rf'|(?<!\w){level}\s*([1-5])\s*\(\s*(?:ال)?{word}\s*\)', text, re.I)
                for x in m.groups() if x}
            if len(said) == 1 and said != {number}:
                wrong[word] = (level, _LEVELS[said.pop() - 1])
    # two names that change places, or a name already in use, are left alone
    if len(wrong) != 1:
        return sections
    (word, (level, (number, ar, en))), = wrong.items()
    new = ar if level != 'level' else re.sub(r'\[sz\]', 'z', en).capitalize()
    place = re.compile(
        rf'(?P<a>(?<!\w)(?:ال)?)(?P<w1>{word})(?=\s*\(\s*(?:{level}\s*)?{number}\s*\))'
        rf'|(?P<b>(?<!\w){level}\s*{number}\s*\(\s*(?:ال)?)(?P<w2>{word})(?=\s*\))'
        rf'|(?P<c>(?<!\w){level}(?:\s+(?:ال)?نضج)?\s+)(?P<w3>{word})(?!\w)', re.I)

    def put(m):
        if m.group('c'):
            return m.group('c') + (f'«{new}»' if level != 'level' else new)
        return (m.group('a') or m.group('b') or '') + new
    return {k: place.sub(put, v) if isinstance(v, str) else v for k, v in sections.items()}


def unmeasured(sections: Dict[str, str], prompt: str) -> int:
    """How many of the indicators agreed in ``prompt`` the table is short of."""
    agreed = len(re.findall(
        r'(?m)^- (?:الفجوة|Gap) \d+ \(.*(?:المؤشر والمستهدف|indicator and target): ',
        str(prompt or '')))
    return max(0, agreed - len(trace_lists(sections)['kpis'])) if agreed else 0


_BUILDS_ON = re.compile(
    r'[،,]?\s*(?:بالاستناد إلى|استناداً إلى|بناءً على|اعتماداً على|based on|building on|using)'
    r'\s[^|،,.؛;]{3,120}?(?:الفجوة|gap)\s*(?:رقم|no\.?|#)?\s*(\d+)(?!\d)', re.I)


def nothing_unfinished(sections: Dict[str, str]) -> Dict[str, str]:
    """A guide step in month 11 «بالاستناد إلى النموذج المُنجز في الفجوة 7»
    loses these words when gap 7 is closed in months 21-24."""
    ends: Dict[str, int] = {}
    for line in (sections.get('roadmap') or '').split('\n'):
        cells = split_row(line) if line.lstrip().startswith('|') else []
        months = _MONTHS.search(cells[3]) if len(cells) == 5 else None
        main = _closed(cells[1]) if months else None
        if main:
            ends.setdefault(main[0], int(months.group(2)))
    out = []
    for line in (sections.get('gaps') or '').split('\n'):
        cells = split_row(line) if line.lstrip().startswith('|') else []
        when = _first_month(cells[3]) if len(cells) == 5 else 0
        if when and cells[0].strip().isdigit():
            step = _BUILDS_ON.sub(
                lambda m: '' if ends.get(m.group(1), 0) >= when
                else m.group(), cells[1]).strip()
            if step != cells[1].strip() and len(step) > 15:
                cells[1] = step
                line = '| ' + ' | '.join(c.strip() for c in cells) + ' |'
        out.append(line)
    return dict(sections, gaps='\n'.join(out))


def _with_rows(body: str, heads, new: Dict[int, List[List[str]]]) -> str:
    """``body`` with rows added to the table under each numbered heading."""
    if not new:
        return body
    parts = [body[:heads[0].start()]]
    for i, head in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(body)
        lines = body[head.start():end].split('\n')
        table = [n for n, x in enumerate(lines) if x.lstrip().startswith('|')]
        rows = new.get(i + 1, [])
        if table and rows and len(split_row(lines[table[-1]])) == len(rows[0]) + 1:
            lines[table[-1] + 1:table[-1] + 1] = [
                '| ' + ' | '.join(['0', *row]) + ' |' for row in rows]
            lines = _numbered(lines)
        parts.append('\n'.join(lines))
    return ''.join(parts)




def fit_phases(sections: Dict[str, str]) -> Dict[str, str]:
    """A phase named «months 1-6» that holds work until month 7 ends in 7."""
    body = sections.get('roadmap') or ''
    heads = list(_PHASE.finditer(body))
    parts = [body[:heads[0].start()]] if heads else [body]
    for i, head in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(body)
        title, rest = head.group(), body[head.end():end]
        named = _MONTHS.search(title)
        last = [int(m.group(2)) for line in rest.split('\n')
                if line.lstrip().startswith('|')
                for cell in split_row(line)[2:4]
                for m in [re.fullmatch(r'[^\d|]{0,12}' + _MONTHS.pattern, cell.strip())]
                if m]
        if named and last and int(named.group(2)) < max(last) <= 24:
            title = title[:named.start(2)] + str(max(last)) + title[named.end(2):]
        parts.append(title + rest)
    return dict(sections, roadmap=''.join(parts))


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
        body = _COPIED.sub('', body)
        if body:
            out[k] = _one_box_a_line(body)
    return out
