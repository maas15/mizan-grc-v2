"""One more reading of a finished document, for what contradicts itself.

A policy had its retention schedule approved by the committee in the text and
by the chief data officer in the RACI table; a procedure measured «done within
one hour» for steps it gives two hours; an audit asked for the evidence two
days before the visit and reviewed it three days before. The model is shown
the document with its lines numbered and answers with the lines to correct. A
line is taken only when it is still the same line: the same table row, no new
standard and no new figure.
"""
from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from typing import Dict, List, Sequence, Tuple

from .plain_document import is_separator, split_row

LIMIT = 15
_DIGITS = str.maketrans('٠١٢٣٤٥٦٧٨٩', '0123456789')
_GAP = re.compile(r'(?:الفجوة|الفجوتين|الفجوات|Gaps?)\s*#?\s*'
                  r'(\d+(?:\s*(?:و|and|[,،&-])\s*\d+)*)', re.I)
_MARK = re.compile(r'[ARCI](?:\s*/\s*[ARCI])?', re.I)

_CHECK_AR = '''- القرار الواحد له صاحب واحد: من يعتمد أو يملك أو يراجع في النص هو نفسه في جدول المسؤوليات وفي كل جدول آخر.
- الموعد أو المدة أو المستهدف للعمل نفسه واحد أينما ورد، والمؤشر يقيس المهلة التي تحددها الوثيقة نفسها.
- لا يُطلب شيء قبل ما يعتمد عليه: لا يُراجع دليل قبل موعد تسليمه، ولا ينفذ دورٌ عملاً قبل تعيينه.
- كل حالة يذكرها النطاق تصلح لها الخطوات ومواعيدها، مثل قرار يسري في تاريخ لاحق وخطوة تُنفذ فور صدوره.
- الحدان الموضوعان للشيء نفسه لا يتعارضان، والمجاميع والإحالات إلى الأقسام صحيحة.
- «يُحدد بالقياس» للوضع الحالي وحده، لا لمدة احتفاظ ولا لمستهدف تحدده الوثيقة في موضع آخر.'''
_CHECK_EN = '''- One decision has one owner: whoever approves, owns or reviews in the text is the same in the responsibilities table and in every other table.
- The date, period or target of the same work is the same wherever it stands, and an indicator measures the deadline the document itself sets.
- Nothing is asked for before what it depends on: evidence is not reviewed before it is due, and a role does no work before it is appointed.
- The steps and their timing fit every case the scope names, such as a decision that takes effect on a later date and a step done as soon as it is issued.
- Two thresholds for the same thing do not conflict; totals and references to sections are right.
- "To be measured" is for the current state only, never for a retention period or a target the document sets elsewhere.'''


def _editable(line: str, following: str) -> bool:
    text = line.strip()
    return bool(text) and not text.startswith('#') and not re.fullmatch(
        r'[-*_=\s]{3,}', text) and not is_separator(text) and not (
            text.startswith('|') and is_separator(following))


def prompt(text: str, lang: str, extra: str = '') -> str:
    shown = '\n'.join(f'{n}: {line}' for n, line in enumerate(
        str(text or '').split('\n'), 1) if line.strip())
    extra = f'\n- {extra}' if extra else ''
    if str(lang or '').startswith('ar'):
        return f'''هذه وثيقة مكتملة، وقبل كل سطر رقمه:

{shown}

اقرأها كاملة وابحث عما يناقض بعضه بعضاً فيها:
{_CHECK_AR}{extra}

صحح التناقض بأقل تغيير، في السطر الأقل شأناً، واجعله يوافق ما تقوله بقية الوثيقة. لا تحسّن الصياغة، ولا تضف سطراً أو رقماً أو معياراً أو دوراً ليس في الوثيقة، ولا تغيّر العناوين. {LIMIT} سطراً على الأكثر، والأهم أولاً.
أجب بمصفوفة JSON وحدها، وفيها السطر كاملاً بعد تصحيحه (وصف الجدول بكل خلاياه)، أو [] إن لم تجد تناقضاً:
[{{"line": 12, "new": "السطر كاملاً بعد التصحيح"}}]'''
    return f'''This is a finished document, each line with its number:

{shown}

Read all of it and look for what contradicts itself:
{_CHECK_EN}{extra}

Correct a contradiction with the least change, in the line that matters less, so that it agrees with the rest of the document. Do not improve the wording, add a line, figure, standard or role that is not in the document, or change headings. At most {LIMIT} lines, the most important first.
Answer with a JSON array only, giving the whole line as corrected (a table row with all its cells), or [] when nothing conflicts:
[{{"line": 12, "new": "the whole corrected line"}}]'''


def _answers(answer: object) -> List[Tuple[int, str]]:
    """The corrections, also of an answer that was cut or has words around it."""
    text, out, at = str(answer or ''), [], 0
    decoder = json.JSONDecoder()
    while len(out) < LIMIT:
        at = text.find('{', at)
        if at < 0:
            break
        try:
            item, end = decoder.raw_decode(text, at)
        except ValueError:
            at += 1
            continue
        at = end
        line, new = item.get('line'), item.get('new')
        if str(line).isdigit() and isinstance(new, str) and new.strip():
            out.append((int(line), new.strip()))
    return out


def _same_line(old: str, new: str, known: str) -> bool:
    """Whether ``new`` is ``old`` corrected, and not something else."""
    if '\n' in new or new == old.strip() or new.lstrip().startswith('#'):
        return False
    table = old.strip().startswith('|')
    if table != new.startswith('|'):
        return False
    if table:
        was, now = split_row(old), split_row(new)
        if len(was) != len(now) or not all(
                c or not w for w, c in zip(was, now)):
            return False
        if was[0].strip(' *').translate(_DIGITS).isdigit() and was[0] != now[0]:
            return False
        marks = [c for c in was[1:] if _MARK.fullmatch(c)]
        if len(marks) > 1 and len(marks) == len(was) - 1:
            if was[0] != now[0] or not all(_MARK.fullmatch(c) for c in now[1:]):
                return False
            letters = ' '.join(now[1:]).upper()
            return letters.count('A') == 1 and 'R' in letters
    lead = re.match(r'\s*(?:[-*+]\s+)?(?:\*{0,2}\d+(?:\.\d+)+)?', old).group().strip()
    if not new.startswith(lead):
        return False
    if _GAP.findall(old) != _GAP.findall(new):
        return False
    if SequenceMatcher(None, old.split(), new.split(), False).ratio() < 0.5:
        return False
    figures = set(re.findall(r'\d+', known.translate(_DIGITS)))
    if set(re.findall(r'\d+', new.translate(_DIGITS))) - figures:
        return False
    return all(name in known for name in re.findall(r'\b[A-Z][A-Z0-9]+\b', new))


def corrected(text: str, answer: object, known: str = '',
              fixed: Sequence[int] = ()) -> Tuple[str, List[int]]:
    """``text`` with the usable corrections, and the numbers of their lines.

    ``fixed`` are lines that stay as they are."""
    lines = str(text or '').split('\n')
    known, done = f'{text}\n{known}', []
    for n, new in _answers(answer):
        if not 0 < n <= len(lines) or n in done or n in fixed:
            continue
        # the number that stood before the line comes back with it at times
        new = re.sub(rf'^{n}:\s*', '', new)
        old = lines[n - 1]
        if _editable(old, lines[n] if n < len(lines) else '') and _same_line(
                old, new, known):
            lines[n - 1] = old[:len(old) - len(old.lstrip())] + new
            done.append(n)
    return '\n'.join(lines), done


def joined(sections: Dict[str, str], keys: Sequence[str],
           fixed: Sequence[str] = ()) -> Tuple[str, List[int]]:
    """The named sections as one text, and the lines of the fixed ones."""
    lines, stay = [], []
    for key in keys:
        own = str(sections.get(key) or '').split('\n')
        if key in fixed:
            stay += range(len(lines) + 1, len(lines) + len(own) + 1)
        lines += own
    return '\n'.join(lines), stay


def parted(sections: Dict[str, str], keys: Sequence[str],
           text: str) -> Dict[str, str]:
    """``sections`` with the parts of a text made by :func:`joined`."""
    lines, out, at = text.split('\n'), dict(sections), 0
    for key in keys:
        size = len(str(sections.get(key) or '').split('\n'))
        if sections.get(key):
            out[key] = '\n'.join(lines[at:at + size])
        at += size
    return out
