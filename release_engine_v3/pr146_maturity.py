"""Read explicit Arabic maturity facts in prose and bind a provider's projection."""
from dataclasses import dataclass
from decimal import Decimal
import json
import re
import unicodedata


def _normal(text):
    text = unicodedata.normalize('NFKC', text).casefold()
    text = ''.join(str(unicodedata.decimal(c)) if c.isdecimal() else c
                   for c in text if unicodedata.category(c) not in ('Mn', 'Cf'))
    return text.translate(str.maketrans({'أ': 'ا', 'إ': 'ا', 'آ': 'ا', 'ٱ': 'ا', '٫': '.', 'ـ': None}))


_LEVELS = {
    '1': ('الاول', 'اول', 'اولي', 'ابتدائي', 'ناشئ', 'مبدئي', 'initial'),
    '2': ('الثاني', 'ثاني', 'نام', 'تطويري', 'قيد التطوير', 'developing'),
    '3': ('الثالث', 'ثالث', 'محدد', 'معرف', 'defined'),
    '4': ('الرابع', 'رابع', 'مدار', 'managed'),
    '5': ('الخامس', 'خامس', 'محسن', 'optimized'),
}
_LABEL = {word: value for value, words in _LEVELS.items() for word in words}
_LEVEL = (r'(?P<level>[1-5](?:\.[0-9]+)?|'
          + '|'.join(sorted(_LABEL, key=len, reverse=True)) + r')(?!\w|\.\d)')
# A role must introduce a level in the same clause. Unqualified words such
# as "محدد" elsewhere in a risk row or narrative carry no maturity authority.
_VALUE = (r'[\s*:：()«»"=،\-–]*(?:(?:هو|عند|نحو|من|الى|على|بلوغ|تحقيق|الوصول|'
          r'الانتقال|مرحلة|المرحلة|المستوى رقم|المستوي|المستوى|مستوى|مستوي|level)\s+)*'
          + _LEVEL)
_CURRENT = re.compile(
    r'(?:مستوى النضج (?:الحالي|الراهن)|النضج (?:الحالي|الراهن)|المستوى (?:الحالي|الراهن)'
    r'|مستوى النضج حاليا|النضج حاليا|المستوى الحالي للنضج|حاليا (?:عند |في )?(?:المستوى|مستوى)|current maturity(?: level)?|current level|من (?:المستوى|مستوى))'
    + _VALUE)
_TARGET = re.compile(
    r'(?:مستوى النضج (?:المستهدف|المتوقع)|النضج (?:المستهدف|المتوقع)'
    r'|المستوى (?:المستهدف|المنشود|المتوقع)|نستهدف|تستهدف|يستهدف'
    r'|(?:لبلوغ|بلوغ|لنبلغ|لتحقيق|للوصول الى|الوصول الى) (?:المستوى|مستوى)'
    r'|الى (?:المستوى|مستوى|مستوي)|هدف النضج|target maturity(?: level)?|target level)'
    r'(?: (?:المرحلي|النهائي|بعيد المدى|على المدى (?:البعيد|الطويل)))?'
    + _VALUE)

# A number printed as "(٣)" after a maturity-role label still denotes the
# named level. Do not remove parentheses from arbitrary evidence or durations.
_ROLE_PAREN_LEVEL = re.compile(
    r'(?P<prefix>(?:(?:مستوى النضج|النضج|المستوى) (?:الحالي|الراهن|المنشود|المستهدف|المتوقع)'
    r'|(?:نستهدف|تستهدف|يستهدف) (?:بلوغ )?(?:المستوى|مستوى))'
    r'(?: (?:المرحلي|النهائي))?[\s*:：«»"=،–-]*(?:هو\s+)?'
    r'(?:(?:المستوى|مستوى|المستوي|مستوي)(?: رقم)?\s*)?)'
    r'\(\s*(?P<number>[1-5](?:\.[0-9]+)?)\s*\)')
_LEVEL_ALIAS = re.compile(r'\s*\(\s*(?:(?:المستوى|مستوى)\s+)?' + _LEVEL
                          + r'\s*(?:/\s*5)?\s*\)')
# Arabic commonly omits the repeated word "level" in "from level two to three".
_TRANSITION = re.compile(
    r'من (?:المستوى|مستوى)' + _VALUE.replace('?P<level>', '?P<start>') +
    r'\s*(?:\([^)]{1,32}\)\s*)?(?:الى|→|←|⟶)\s*(?:(?:المستوى|مستوى)\s+)?' + _VALUE)

_MONTH_NAMES = {
    3: r'ثلاثة?', 6: r'ستة?', 9: r'تسعة?', 30: r'ثلاث(?:ين|ون)', 36: r'ستة وثلاث(?:ين|ون)',
    12: r'اثن[اي] عشر|اثنت[اي] عشرة', 13: r'ثلاثة? عشر', 14: r'اربعة? عشر',
    15: r'خمسة? عشر', 16: r'ستة? عشر', 17: r'سبعة? عشر', 18: r'ثمانية? عشر',
    19: r'تسعة? عشر', 20: r'عشر(?:ين|ون)', 21: r'واحد وعشر(?:ين|ون)',
    22: r'اثن(?:ان|ين) وعشر(?:ين|ون)', 23: r'ثلاثة? وعشر(?:ين|ون)', 24: r'اربعة? وعشر(?:ين|ون)',
}
_MONTH_NUMBER = '(?:' + '|'.join([r'\d+', *(_MONTH_NAMES[n] for n in sorted(_MONTH_NAMES, reverse=True))]) + ')'
_DURATION = re.compile(
    r'(?:خلال|في غضون|على مدى|على مدار|في افق|بافق|بحلول|بنهاية|بعد|في مدة|في فترة|في نهاية|في حدود|ضمن|within)'
    r'\s+(?:(?:مدة|فترة|الاشهر|اشهر|شهور|شهر|المدة الزمنية|مدة تتراوح بين)\s+)?'
    r'(?:(?:من|ما بين|بين)\s+)?'
    r'(?:(?P<years>(?:نهاية )?(?:العام الثاني|السنة الثانية)|عام ونصف(?: العام)?|سنة ونصف|'
    r'عامين(?: ونصف)?|سنتين(?: ونصف)?|عام(?: واحد)?|سنة(?: واحدة)?)(?!\w)'
    r'|(?P<year_count>\d+|ثلاثة?|اربعة?|خمسة?)\s+(?:سنوات|اعوام)(?!\w)'
    r'|(?P<one>' + _MONTH_NUMBER + r')(?:\s*(?:(?:شهرا?|اشهر|شهور)\s+)?'
    r'(?:[-–—]|الى|وحتى|حتى|و)\s*(?P<two>' + _MONTH_NUMBER
    + r'))?\s*(?:شهرا?|شهور|اشهر|months?)(?!\w))')
_EVIDENCE = re.compile(r'اختبار|اختبارات|تدقيق|تقرير|تقارير|ادلة|دليل|اثبات|توثيق|سجل|سجلات|'
                       r'قياس|مؤشر|مراجعة|تحقق|محضر|عينة|مخرجات|اعتماد|استيفاء|نتائج|شهادة')
_CONDITION = re.compile(r'بشرط|شريطة|مشروط|رهنا|عند |بعد |استنادا|على ان|يتطلب|بناء على|'
                        r'متى|من خلال|عبر |مع |اذا |بتنفيذ|باعتماد|باجتياز|باثبات|بمراجعة|'
                        r'يتحقق|التحقق|يثبت|دليل التحقق|دليل تحقق|بشرط ان')
_PLACEHOLDER = re.compile(r'غير (?:محدد|معروف)|لم يحدد|يحدد لاحقا|سيحدد لاحقا|placeholder|\btbd\b')


def _blocks(source):
    """A target may span adjacent sentences, never a table or a new heading."""
    blocks, lines = [], []
    for line in re.sub(r'<!--[\s\S]*?-->', '', source or '').splitlines():
        if not line.strip() or line.lstrip().startswith(('|', '#')):
            if lines:
                blocks.append(_normal(' '.join(lines)))
            lines = []
            if line.lstrip().startswith('|'):
                continue
        lines.append(line.strip())
    if lines:
        blocks.append(_normal(' '.join(lines)))
    return [text for text in blocks if text.strip()]


def _level(value):
    return Decimal(_LABEL.get(value, value))


def _levels(pattern, text):
    return {level for match in pattern.finditer(text)
            if 1 <= (level := _level(match['level'])) <= 5}


def _month_number(value):
    if value.isdigit():
        return int(value) if len(value) <= 3 else 999
    return next(n for n, pattern in _MONTH_NAMES.items() if re.fullmatch(pattern, value))


def _horizons(text):
    # "خلال الأشهر الثمانية عشر المقبلة" puts the unit before the numeral.
    text = re.sub(r'(خلال|على مدى|في غضون) (?:الاشهر|الشهور) (?:ال)?(' + _MONTH_NUMBER
                  + r')(?!\w)', r'\1 \2 شهرا', text)
    result = set()
    for match in _DURATION.finditer(text):
        years = match['years']
        if years:
            base = 24 if years.startswith(('عامين', 'سنتين')) or 'الثاني' in years else 12
            duration = base + 6 if 'نصف' in years else base
            result.add((duration, duration))
        elif match['year_count']:
            value = match['year_count']
            years = _month_number(value) if value.isdecimal() else {'ث': 3, 'ا': 4, 'خ': 5}[value[0]]
            result.add((12 * years, 12 * years))
        else:
            first = _month_number(match['one'])
            last = _month_number(match['two']) if match['two'] else first
            result.add((first, last))
    return result


_SENTENCE = re.compile(r'(?<=[.!؟؛])\s+')
# A following sentence can qualify the maturity target or describe its proof.
_FOLLOW_ON = re.compile(
    r'و?(?:ذلك|خلال|بحلول|الافق|المدة|يتحقق|يتم التحقق|نتوقع بلوغ|يتوقع بلوغ|تستهدف الجهة بلوغ|'
    r'بشرط|شريطة|يتطلب|دليل التحقق|التحقق|مشروط|رهنا)')
# An implementation or verification deadline cannot date the maturity milestone.
_EVIDENCE_START = re.compile(r'بشرط|شريطة|مشروط|رهنا|على ان|متى |بتنفيذ|باجتياز|يتطلب|'
                             r'يتم التحقق|دليل التحقق|ويتحقق|بعد (?:اكتمال|اجتياز|تنفيذ|توثيق)|'
                             r'و(?:تتم|تراجع|يراجع|يختبر|تختبر|تنفذ|ينفذ|تنتهي|ينتهي)\s|'
                             r'[،,]\s*(?!\s|(?:و?ذلك|و?خلال|و?بحلول|و?بنهاية|و?بعد|في غضون))')
_INTERIM = re.compile(r'(?:هدف|الهدف|مستهدف|المستهدف|مستوى|المستوى|معلم|انتقال) مرحلي'
                      r'|(?:مرحلة|المرحلة|محطة|المحطة|خطوة) (?:مرحلية|وسيطة|المرحلية|الوسيطة)'
                      r'|(?:المستهدف|الهدف|المستوى|المعلم) المرحلي')
_EXPLICIT_ROLE = re.compile(r'(?:مستوى النضج|المستوى|النضج) (?:المنشود|المستهدف)[\s*]*[:：]?[\s*]*\w+')


@dataclass
class Milestone:
    level: Decimal
    times: set[tuple[int, int]]
    evidence: bool
    sustaining: bool
    interim: bool

    @property
    def in_window(self):
        return len(self.times) == 1 and all(12 <= start <= end <= 24 for start, end in self.times)


@dataclass
class Projection:
    current: set[Decimal]
    milestones: list[Milestone]
    unknown_target: bool

    @property
    def complete(self):
        if len(self.current) != 1 or self.unknown_target:
            return False
        baseline = next(iter(self.current))
        if not self.consistent(baseline):
            return False
        for goal in self.milestones:
            if (goal.in_window and goal.evidence
                    and (goal.level > baseline or goal.level == baseline and goal.sustaining)
                    and all(_compatible(other, goal) for other in self.milestones)):
                return True
        return False

    def consistent(self, baseline):
        dated = [milestone for milestone in self.milestones if milestone.times]
        return all(m.level >= baseline and len(m.times) == 1 and _compatible(m, m)
                   and all(_compatible(other, m) for other in dated[:i])
                   for i, m in enumerate(dated))


def _compatible(existing, proposed):
    """Distinct horizons imply progression. Overlaps cannot bind differing levels."""
    if not existing.times:
        return existing.level == proposed.level
    if len(existing.times) != 1 or len(proposed.times) != 1:
        return False
    a, b = next(iter(existing.times))
    c, d = next(iter(proposed.times))
    if a > b or c > d:
        return False
    if b < c:
        return existing.level <= proposed.level
    if d < a:
        return proposed.level <= existing.level
    return existing.level == proposed.level


def _goals(sentence):
    # The explicit and transition forms may share a target token.
    transitions = list(_TRANSITION.finditer(sentence))
    origins = {m.span('start') for m in transitions}
    matches = {m.end('level'): m for m in transitions}
    # The role label may introduce a whole transition. Its first number
    # belongs to "from level ...", never to a second target.
    matches.update({m.end('level'): m for m in _TARGET.finditer(sentence)
                    if m.span('level') not in origins})
    return [matches[end] for end in sorted(matches) if 1 <= _level(matches[end]['level']) <= 5]


def _contradictory_parenthetical(sentence, match):
    tail = sentence[match.end('level'):]
    alias = _LEVEL_ALIAS.match(tail)
    if alias:
        return _level(alias['level']) != _level(match['level'])
    # A separately named parenthesis explicitly marked "level" is another
    # rating claim, not a way to turn an unknown label into its neighbor.
    return bool(re.match(r'\s*\(\s*(?:المستوى|مستوى)\s+[^()]+\)', tail))


def _has_evidence(support):
    condition = _CONDITION.search(support)
    if not condition:
        return False
    terms = support[condition.start():]
    return bool(_EVIDENCE.search(terms) and len(re.findall(r'[\w]{2,}', terms)) >= 6
                and re.search(r'اختبار|تدقيق|تقرير|تقارير|سجل|محضر|نتائج|عينة|'
                              r'مراجعة ادلة|توثيق|قياس|مؤشر|شهادة|نسبة|اعتماد', terms))


def projection_facts(source):
    current, milestones = set(), []
    unknown_target = False
    for block in _blocks(source):
        block = _ROLE_PAREN_LEVEL.sub(lambda m: m['prefix'].rstrip() + ' ' + m['number'], block)
        current.update(_levels(_CURRENT, block))
        sentences = _SENTENCE.split(block)
        for i, sentence in enumerate(sentences):
            goals = _goals(sentence)
            if any(_contradictory_parenthetical(sentence, match)
                   for match in [*_CURRENT.finditer(sentence), *goals]):
                unknown_target = True
            if _EXPLICIT_ROLE.search(sentence) and not goals and not _PLACEHOLDER.search(sentence):
                unknown_target = True
            for j, goal in enumerate(goals):
                last = j == len(goals) - 1
                start = goals[j - 1].end() if j else 0
                end = len(sentence) if last else goals[j + 1].start()
                before = sentence[start:goal.start()]
                support = sentence[goal.end():end]
                if last:
                    for next_sentence in sentences[i + 1:i + 3]:
                        if _goals(next_sentence) or not _FOLLOW_ON.match(next_sentence):
                            break
                        support += ' ' + next_sentence
                # Only a date adjacent to (or explicitly qualifying) this
                # target belongs to it. Strip an unrelated earlier clause.
                time_text = _EVIDENCE_START.split(support, maxsplit=1)[0]
                times = _horizons(time_text)
                if not times and not j:
                    prefix = re.split(r'[،,؛]', before)
                    candidate = prefix[-1].strip() or (prefix[-2].strip() if len(prefix) > 1 else '')
                    candidate = re.sub(r' (?:المقبلة|القادمة)$', '', candidate)
                    if _DURATION.fullmatch(candidate):
                        times = _horizons(candidate)
                milestones.append(Milestone(
                    _level(goal['level']), times,
                    not _PLACEHOLDER.search(sentence) and _has_evidence(support),
                    bool(re.search(r'استدامة|الحفاظ|المحافظة', sentence)),
                    bool(_INTERIM.search(before + sentence[goal.start():end])),
                ))
    return Projection(current, milestones, unknown_target)


class ProjectionError(ValueError):
    """A safe code with no provider text."""


def _linked_evidence(source, addition, frameworks):
    from release_engine_v3.pr146_confidence_evidence import bound_confidence_risk_rows, _success_factors
    from release_engine_v3.pr146_source_traceability import _frameworks

    def pairs(text):
        words = re.findall(r'[a-z0-9\u0621-\u064a]+', _normal(text))
        return {(left, right) for left, right in zip(words, words[1:])
                if max(len(left), len(right)) >= 4}

    # A verification condition must identify an actual source action/factor or
    # selected control framework. Comparing the condition alone prevents an
    # echoed current-level statement from serving as evidence.
    condition = _CONDITION.search(_normal(addition))
    if not condition:
        return False
    supporting = _normal(addition)[condition.start():]
    linked = pairs(supporting)
    names = [value for row in (bound_confidence_risk_rows(source) or []) for value in (row[1], row[4])]
    names += [item['description'] for item in _success_factors(source)]
    if any(linked & pairs(name) for name in names):
        return True
    for framework in _frameworks(frameworks):
        if not framework.startswith('unrecognized_framework:') and re.search(
                r'(?<![a-z0-9])' + re.escape(_normal(framework)) + r'(?![a-z0-9])', supporting):
            return True
    return False


def append_projection(source, reply, frameworks=()):
    """Only authenticated prose may follow the exact immutable source."""
    old = projection_facts(source)
    addition = reply.strip()
    # A model sometimes quotes an exact source maturity sentence before its
    # proposed addition. Never strip a paraphrase, a score or a table.
    excerpts = set()
    for line in source.splitlines():
        if line.lstrip().startswith(('|', '#')) or not line.strip():
            continue
        for excerpt in (line.strip(), *_SENTENCE.split(line.strip())):
            if excerpt.strip() and (_CURRENT.search(_normal(excerpt)) or _goals(_normal(excerpt))):
                excerpts.add(excerpt.strip())
    source_excerpts = sorted(excerpts, key=len, reverse=True)
    while addition:
        echo = next((s for s in source_excerpts if addition.startswith(s)
                     and len(addition) > len(s) and addition[len(s)].isspace()), None)
        if not echo:
            break
        addition = addition[len(echo):].lstrip()
    if (not addition or len(addition) > 1600 or re.search(r'^\s*[#|]|[<>]|\[SECTION\]', addition, re.M | re.I)
            or re.search(r'(?:درجة|مؤشر|نسبة)\s+الثقة|confidence score', addition, re.I)
            or _PLACEHOLDER.search(_normal(addition))):
        raise ProjectionError('maturity_projection_invalid_response')
    proposed = projection_facts(addition)
    if old.unknown_target:
        raise ProjectionError('maturity_projection_source_target_unbound')
    if (len(old.current) != 1 or proposed.current and proposed.current != old.current
            or proposed.unknown_target or len(proposed.milestones) != 1):
        raise ProjectionError('maturity_projection_source_conflict')
    goal = proposed.milestones[0]
    current = next(iter(old.current))
    if not goal.in_window:
        raise ProjectionError('maturity_projection_incomplete')
    in_window = [prior for prior in old.milestones if prior.in_window]
    if not old.consistent(current) or not all(_compatible(p, goal) for p in old.milestones):
        raise ProjectionError('maturity_projection_source_conflict')
    if in_window:
        if not any(p.level == goal.level and p.times == goal.times for p in in_window):
            raise ProjectionError('maturity_projection_source_conflict')
    elif any(p.times for p in old.milestones):
        proposed_start, proposed_end = next(iter(goal.times))
        for prior in old.milestones:
            for start, end in prior.times:
                if not goal.interim or not (end < proposed_start or proposed_end < start):
                    raise ProjectionError('maturity_projection_source_conflict')
    if (not goal.evidence or not _linked_evidence(source, addition, frameworks)
            or goal.level < current or goal.level == current and not goal.sustaining):
        raise ProjectionError('maturity_projection_incomplete')
    gap = '\r\n\r\n' if '\r\n' in source else '\n\n'
    return source + gap + addition


def projection_prompt(source, context):
    from release_engine_v3.pr146_confidence_evidence import bound_confidence_risk_rows
    # Provide specific evidence for this organisation without requesting other
    # rows or sections again. Existing target and time facts outrank examples.
    prior = [line.strip() for line in source.splitlines() if line.strip()
             and not line.lstrip().startswith('|') and (
                 'نضج' in line or 'مستوى' in line or 'المستهدف' in line or _DURATION.search(_normal(line)))]
    risks = bound_confidence_risk_rows(source) or []
    facts = projection_facts(source)
    bound_milestones = [
        {'level': str(m.level), 'horizons_months': sorted(m.times)}
        for m in facts.milestones
    ]
    return (
        'استكمل فقرة مسار النضج فقط في قسم تقييم الثقة والمخاطر. أعد فقرة عربية واحدة بلا عنوان أو جدول. '
        'احتفظ بكل مستوى حالي أو مستهدف أو مدة صريحة في المصدر، وارجع إلى نضج المنظمة المرسل عند الحاجة. '
        'لا تكرر نص المصدر أو درجة الثقة. إذا وُجد هدف في الأفق المطلوب فالتزم بمستواه ومدته كما وردا. '
        'إذا كانت المعالم الموقّتة كلها خارج الأفق، صف الإضافة صراحة بعبارة «هدف مرحلي»، '
        'واجعل مستواها بين المستوى الحالي وأي معلم لاحق، وبما لا يقل عن أي معلم سابق. '
        'اعتمد معالم النضج الواردة في source_milestones. مواعيد الاختبارات ومراجعة الضوابط '
        'ومدة الاستراتيجية العامة لا تغيّر أفق التوقع المطلوب. '
        'اكتب صراحة «مستوى النضج المستهدف» مع رقم من 1 إلى 5 أو اسم الدرجة، واذكر أفقاً بين 12 و24 شهراً. '
        'اربط التقدم بشرط تنفيذي قابل للاختبار يتصل بخطر أو مبادرة لدى الجهة، '
        'واقتبس في الشرط عبارة قصيرة من الإجراء الأصلي أو اذكر إطار العمل المختار المطبق عليه. '
        'وسمّ دليلاً محدداً يمكن فحصه للتحقق عند نهاية المدة. لا تغير درجة الثقة ولا تدّع أن الهدف قد تحقق.\n'
        + json.dumps({'request': context, 'maturity_source': prior, 'source_milestones': bound_milestones,
                      'risk_evidence': [
            {'risk': row[1], 'treatment': row[4]} for row in risks[:3]]}, ensure_ascii=False, default=str)
    )
