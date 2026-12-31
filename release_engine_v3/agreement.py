"""One more reading of a finished document, for what contradicts itself.

A policy had its retention schedule approved by the committee in the text and
by the chief data officer in the RACI table; a procedure measured «done within
one hour» for steps it gives two hours; an audit asked for the evidence two
days before the visit and reviewed it three days before. The model is shown
the document with its lines numbered and answers with the lines to correct,
after it has written down what each place says: asked for the corrections
alone it missed the conflicts it finds this way. A line is taken only when it
is still the same line: the same table row, no new standard, no new figure.
"""
from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from typing import Dict, List, Sequence, Tuple

from . import one_language
from .plain_document import is_separator, split_row

LIMIT = 15
_DIGITS = str.maketrans('٠١٢٣٤٥٦٧٨٩', '0123456789')
_GAP = re.compile(r'(?:الفجوة|الفجوتين|الفجوات|Gaps?)\s*(?:رقم|no\.?|#)?\s*'
                  r'(\d+(?:\s*(?:و|and|[,،&-])\s*\d+)*)', re.I)
_MARK = re.compile(r'[ARCI](?:\s*/\s*[ARCI])?', re.I)
_ROLE = re.compile(rf'(?:{_MARK.pattern})|[-–—]', re.I)

_CHECK_AR = '''أ) لكل قرار أو سجل أو وثيقة أو عمل يعتمده أحد أو يملكه أو ينفذه أو يراجعه: من المذكور له في كل موضع، في النص وفي حرف A وR من جدول المسؤوليات وفي بقية الجداول. ومن يملك عملاً في الخطة وله عمود في جدول المسؤوليات فله A أو R في صف ذلك العمل، ومن لا عمود له فليس تعارضاً.
ب) لكل عمل له موعد أو مدة أو نسبة أو مبلغ أو مستهدف: ما المكتوب له في كل موضع، في الأهداف والخطة والأدلة والمؤشرات والنضج والتدريب. والمؤشر يقيس المهلة التي تحددها الوثيقة نفسها.
ج) لكل ما يحتاج إلى غيره: متى يجهز ومتى يُستخدم. الدليل يُسلَّم قبل مرحلة مراجعته لا قبل الزيارة فقط، ومهلته تتسع لها المرحلة التي يُطلب فيها، ولكل دور يُعيَّن: شهر تعيينه وأول شهر يبدأ فيه عمل باسمه، ولا يعمل قبله إلا إن سُمّي من ينوب عنه. والخطوة الفورية تصلح لقرار يسري في تاريخ لاحق.
د) لكل مجموع أو عدد أو إحالة إلى قسم: اجمع الأجزاء وتأكد من الرقم. وقارن الحدين الموضوعين للشيء نفسه.
هـ) «يُحدد بالقياس» للوضع الحالي وحده، لا لمدة احتفاظ ولا لمستهدف.'''
_CHECK_EN = '''a) For every decision, register, document or piece of work that somebody approves, owns, does or reviews: who is named for it in each place, in the text, under A and R in the responsibilities table and in the other tables. An owner in the plan who has a column in the responsibilities table has A or R in the row of that work; one without a column is no conflict.
b) For every piece of work with a date, period, percentage, amount of money or target: what is written for it in each place, in the objectives, plan, guides, indicators, maturity and training. An indicator measures the deadline the document itself sets.
c) For everything that needs something else: when that is ready and when it is used. Evidence is due before the phase that reviews it, not only before the visit, and its deadline fits into the phase in which it is requested; for each role that is appointed: the month of that and the first month work begins in its name, which is not earlier unless somebody is named to stand in; an immediate step must suit a decision that takes effect later.
d) For every total, count or reference to a section: add up the parts and check the number. Compare two thresholds set for the same thing.
e) "To be measured" is for the current state only, never for a retention period or a target.'''


def _editable(line: str, following: str) -> bool:
    text = line.strip()
    return bool(text) and not text.startswith('#') and not re.fullmatch(
        r'[-*_=\s]{3,}', text) and not is_separator(text) and not (
            text.startswith('|') and is_separator(following))


def prompt(text: str, lang: str, extra: str = '') -> str:
    shown = '\n'.join(f'{n}: {line}' for n, line in enumerate(
        str(text or '').split('\n'), 1) if line.strip())
    extra = f'\n{extra}' if extra else ''
    if str(lang or '').startswith('ar'):
        return f'''هذه وثيقة مكتملة، وقبل كل سطر رقمه:

{shown}

تحقق من أن الوثيقة لا يناقض بعضها بعضاً. أجب بجزأين.

الجزء 1، ملاحظات قصيرة: سطر واحد لكل بند يرد في أكثر من موضع، فيه البند ثم أرقام السطور وما كُتب في كل منها، ثم «متفق» أو «متعارض». لا جداول ولا شرح:
{_CHECK_AR}{extra}
العمل المختلف ليس تعارضاً، ولا اختلاف نوع الدور كالتنفيذ والاعتماد، ولا إنجاز العمل قبل موعد هدفه، ولا إجراء تسميه الوثيقة مؤقتاً.

الجزء 2، بعد كلمة JSON: مصفوفة فيها تصحيح لكل بند كتبت أمامه «متعارض» وحده، أو [] إن لم يوجد. صحح بأقل تغيير السطر الذي يخالف بقية المواضع، واكتبه كاملاً (وصف الجدول بكل خلاياه). لا تحسّن الصياغة، ولا تضف سطراً أو رقماً أو معياراً أو دوراً ليس في الوثيقة، ولا تغيّر العناوين. {LIMIT} سطراً على الأكثر، والأهم أولاً:
[{{"line": 12, "new": "السطر كاملاً بعد التصحيح"}}]'''
    return f'''This is a finished document, each line with its number:

{shown}

Check that the document does not contradict itself. Answer in two parts.

PART 1, short notes: one line for each item that stands in more than one place, with the item, the line numbers and what each says, then AGREES or CONFLICT. No tables and no explanation:
{_CHECK_EN}{extra}
Different work is not a conflict, nor is a different kind of role such as doing and approving, nor work that is done before the date of its objective, nor a measure the document calls interim.

PART 2, after the word JSON: an array with a correction for each item you marked CONFLICT and nothing else, or [] when there is none. Correct with the least change the line that differs from the other places, and give it whole (a table row with all its cells). Do not improve the wording, add a line, figure, standard or role that is not in the document, or change headings. At most {LIMIT} lines, the most important first:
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


_BUILT_ON = re.compile(
    r'(?:بالاستناد|استناداً|بناءً|اعتماداً|بالاعتماد|يُ?بنى|تُ?بنى|بعد|عقب|المُ?نجز|based on|'
    r'using|after|builds? on|built on|following)[^|.؛;]{0,120}$', re.I)


def _gaps_kept(old: str, new: str) -> bool:
    """The gaps a line names stay, but for one named only as what the work is
    built on: that is the mistake when the other work comes later."""
    was, now = _GAP.findall(old), _GAP.findall(new)
    if was == now:
        return True
    left = list(now)
    for m in _GAP.finditer(old):
        if left and left[0] == m.group(1):
            left.pop(0)
        elif not _BUILT_ON.search(old[:m.start()]):
            return False
    return not left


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
        if len(marks) > 1 and all(_ROLE.fullmatch(c) for c in was[1:]):
            if was[0] != now[0] or not all(_ROLE.fullmatch(c) for c in now[1:]):
                return False
            # «R/C» says nothing: only the doer who also answers has two
            if any(c != w and re.search(r'[CI]\s*/|/\s*[CI]', c, re.I)
                   for w, c in zip(was[1:], now[1:])):
                return False
            letters = ' '.join(now[1:]).upper()
            return letters.count('A') == 1 and 'R' in letters
    lead = re.match(r'\s*(?:[-*+]\s+)?(?:\*{0,2}\d+(?:\.\d+)+)?', old).group().strip()
    if not new.startswith(lead):
        return False
    if not _gaps_kept(old, new):
        return False
    if SequenceMatcher(None, old.split(), new.split(), False).ratio() < 0.5:
        return False
    figures = set(re.findall(r'\d+', known.translate(_DIGITS)))
    if set(re.findall(r'\d+', new.translate(_DIGITS))) - figures:
        return False
    if one_language.words(new, known):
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
