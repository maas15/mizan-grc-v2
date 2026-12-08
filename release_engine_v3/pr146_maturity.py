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
    + _VALUE)

# Arabic commonly omits the repeated word "level" in "from level two to three".
_TRANSITION = re.compile(
    r'من (?:المستوى|مستوى)' + _VALUE.replace('?P<level>', '?P<start>') +
    r'\s*(?:\([^)]{1,32}\)\s*)?(?:الى|→|←|⟶)\s*(?:(?:المستوى|مستوى)\s+)?' + _VALUE)

_MONTH_NAMES = {
    12: r'اثن[اي] عشر|اثنت[اي] عشرة', 13: r'ثلاثة? عشر', 14: r'اربعة? عشر',
    15: r'خمسة? عشر', 16: r'ستة? عشر', 17: r'سبعة? عشر', 18: r'ثمانية? عشر',
    19: r'تسعة? عشر', 20: r'عشر(?:ين|ون)', 21: r'واحد وعشر(?:ين|ون)',
    22: r'اثن(?:ان|ين) وعشر(?:ين|ون)', 23: r'ثلاثة? وعشر(?:ين|ون)', 24: r'اربعة? وعشر(?:ين|ون)',
}
_MONTH_NUMBER = r'(?:\d+|' + '|'.join('(?:' + v + ')' for v in _MONTH_NAMES.values()) + r')'
_DURATION = re.compile(
    r'(?:خلال|في غضون|على مدى|على مدار|في افق|بافق|بحلول|بنهاية|بعد|في مدة|في فترة|في نهاية|في حدود|ضمن|within)'
    r'\s+(?:(?:مدة|فترة|الاشهر|اشهر|شهور|شهر|المدة الزمنية|مدة تتراوح بين)\s+)?'
    r'(?:(?:من|ما بين|بين)\s+)?'
    r'(?:(?P<years>(?:نهاية )?(?:العام الثاني|السنة الثانية)|عام ونصف(?: العام)?|سنة ونصف|'
    r'عامين(?: ونصف)?|سنتين(?: ونصف)?|عام(?: واحد)?|سنة(?: واحدة)?)(?!\w)'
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
        if line.lstrip().startswith(('|', '#')):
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
        else:
            first = _month_number(match['one'])
            last = _month_number(match['two']) if match['two'] else first
            result.add((first, last))
    return result


@dataclass
class Projection:
    current: set[Decimal]
    targets: set[Decimal]
    horizons: set[tuple[int, int]]
    evidence: bool
    sustaining: bool

    @property
    def complete(self):
        if (len(self.current) != 1 or len(self.targets) != 1 or len(self.horizons) != 1
                or not self.evidence):
            return False
        current, target = next(iter(self.current)), next(iter(self.targets))
        return target > current or target == current and self.sustaining


def projection_facts(source):
    current, targets, horizons = set(), set(), set()
    has_evidence = sustaining = False
    for block in _blocks(source):
        current.update(_levels(_CURRENT, block))
        goals = _levels(_TARGET, block)
        transitions = list(_TRANSITION.finditer(block))
        for pair in transitions:
            if 1 <= _level(pair['start']) <= 5 and 1 <= _level(pair['level']) <= 5:
                current.add(_level(pair['start']))
                goals.add(_level(pair['level']))
        # A date in an independent sentence about a risk or audit does not
        # qualify the level. A following sentence may explicitly state its horizon.
        target = _TARGET.search(block) or (transitions[0] if transitions else None)
        clause = block
        if target:
            before_target = re.split(r'[.!؟]\s+', block[:target.start()])[-1]
            clauses = re.split(r'[.!؟]\s+', block[target.start():], maxsplit=2)
            clause = before_target + clauses[0]
            if len(clauses) > 1 and re.match(
                    r'(?:و?ذلك|و?خلال|و?بحلول|و?الافق|و?المدة|ويتحقق (?:ذلك|هذا)|'
                    r'و?نتوقع بلوغ|و?يتوقع بلوغ|و?تستهدف الجهة بلوغ)', clauses[1]):
                clause += ' ' + clauses[1]
        times = _horizons(clause)
        targets.update(goals)
        if goals or 'نضج' in block or 'المستوى الحالي' in block:
            horizons.update(times)
        if len(goals) != 1 or len(times) != 1 or _PLACEHOLDER.search(block):
            continue
        lower, upper = next(iter(times))
        if not 12 <= lower <= upper <= 24:
            continue
        # Do not borrow evidence from an earlier confidence-score rationale.
        support = block[target.start():]
        condition = _CONDITION.search(support)
        if condition:
            verbiage = support[condition.start():]
            if (_EVIDENCE.search(verbiage) and len(re.findall(r'[\w]{2,}', verbiage)) >= 6
                    and re.search(r'اختبار|اختبارات|تدقيق|تقرير|تقارير|سجل|سجلات|محضر|نتائج|عينة|'
                                  r'مراجعة ادلة|توثيق|قياس|مؤشر|شهادة|نسبة|اعتماد', verbiage)):
                has_evidence = True
                sustaining |= bool(re.search(r'استدامة|الحفاظ|المحافظة', block))
    return Projection(current, targets, horizons, has_evidence, sustaining)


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
    if (not addition or len(addition) > 1600 or re.search(r'^\s*[#|]|[<>]|\[SECTION\]', addition, re.M | re.I)
            or re.search(r'(?:درجة|مؤشر|نسبة)\s+الثقة|confidence score', addition, re.I)
            or _PLACEHOLDER.search(_normal(addition))):
        raise ProjectionError('maturity_projection_invalid_response')
    proposed = projection_facts(addition)
    explicit_role = r'(?:مستوى النضج|المستوى|النضج) (?:المنشود|المستهدف)'
    unsupported = any(re.search(explicit_role + r'\s*[:：]?\s*\w+', block)
                      and not _levels(_TARGET, block) and not _PLACEHOLDER.search(block)
                      for block in _blocks(source))
    if unsupported:
        raise ProjectionError('maturity_projection_source_target_unbound')
    if (len(old.current) != 1 or proposed.current and proposed.current != old.current
            or len(proposed.targets) != 1 or len(proposed.horizons) != 1
            or old.targets and old.targets != proposed.targets
            or old.horizons and old.horizons != proposed.horizons):
        raise ProjectionError('maturity_projection_source_conflict')
    goal, current = next(iter(proposed.targets)), next(iter(old.current))
    if (not proposed.evidence or not _linked_evidence(source, addition, frameworks)
            or goal < current or
            goal == current and not re.search(r'استدامة|الحفاظ|المحافظة', _normal(addition))):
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
    return (
        'استكمل فقرة مسار النضج فقط في قسم تقييم الثقة والمخاطر. أعد فقرة عربية واحدة بلا عنوان أو جدول. '
        'احتفظ بكل مستوى حالي أو مستهدف أو مدة صريحة في المصدر، وارجع إلى نضج المنظمة المرسل عند الحاجة. '
        'اكتب صراحة «مستوى النضج المستهدف» مع رقم من 1 إلى 5 أو اسم الدرجة، واذكر أفقاً بين 12 و24 شهراً. '
        'اربط التقدم بشرط تنفيذي قابل للاختبار يتصل بخطر أو مبادرة لدى الجهة، '
        'واقتبس في الشرط عبارة قصيرة من الإجراء الأصلي أو اذكر إطار العمل المختار المطبق عليه. '
        'وسمّ دليلاً محدداً يمكن فحصه للتحقق عند نهاية المدة. لا تغير درجة الثقة ولا تدّع أن الهدف قد تحقق.\n'
        + json.dumps({'request': context, 'maturity_source': prior, 'risk_evidence': [
            {'risk': row[1], 'treatment': row[4]} for row in risks[:3]]}, ensure_ascii=False, default=str)
    )
