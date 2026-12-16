"""Compare the measured populations of provider-authored cyber KPI rows."""

from dataclasses import dataclass
import re
import unicodedata


@dataclass(frozen=True)
class ComplianceMeasure:
    framework_cohorts: frozenset = frozenset()
    subject: str = ''
    operational_family: str = ''


_FRAMEWORK = re.compile(r'(?<![a-z0-9])(ecc|dcc|ccc)(?![a-z0-9])')
_FRAMEWORK_NAMES = {
    'ecc': ('الضوابط الاساسية للامن السيبراني', 'essential cybersecurity controls'),
    'dcc': ('ضوابط الامن السيبراني للبيانات', 'data cybersecurity controls'),
    'ccc': ('ضوابط الامن السيبراني للحوسبة السحابية', 'cloud cybersecurity controls'),
}
_EXCLUDED = re.compile(r'باستثناء|ما عدا|عدا ضوابط|خارج (?:نطاق|ضوابط)|غير (?:التابعة|الخاضعة|المشمولة)|'
                       r'\b(?:except|excluding|outside|out of scope)\b')
_CONTROL = re.compile(r'ضوابط|ضابط|\bcontrols?\b')
_FINDING = re.compile(r'ملاحظ|مخالف|\b(?:audit findings?|nonconformities)\b')
_CLOSURE = re.compile(r'اغلاق|اغلق|مغلق|معالج|\b(?:clos(?:ed|ure)|remediat\w*)\b')
_POSITIVE_CONTROL = re.compile(r'امتثال|ممتثل|ملتزم|مطابق|مطبق|مستوف|محقق|'
                               r'(?:ال)?منفذ(?:ة|ه|ات)?(?!\w)|'
                               r'\b(?:compliant|implemented|satisfied)\b')
_NEGATIVE_CONTROL = re.compile(r'غير\s+(?:ال)?(?:مطبق|مستوف|محقق|منفذ|مطابق|ممتثل|ملتزم)|'
                               r'لم\s+(?:يتم|تنفذ|تطبق)|لم\s+تستوف|\b(?:not|unimplemented|noncompliant)\b')
_POPULATIONS = {
    'datasets': r'بيانات|datasets?', 'databases': r'قواعد (?:ال)?بيانات|databases?',
    'files': r'ملفات|files?', 'records': r'سجلات|records?',
    'systems': r'انظمة|systems?', 'disks': r'اقراص|disks?', 'keys': r'مفاتيح|keys?',
    'assets': r'اصول|assets?', 'documents': r'وثائق|documents?', 'accounts': r'حسابات|حساب|accounts?',
    'users': r'مستخدم|users?', 'identities': r'هويات|identities', 'vulnerabilities': r'ثغر|vulnerabilit',
}
_OPERATIONAL = {
    # Both operands must count the same kind of object.
    'encryption': (r'تشفير|مشفر|encrypt', r'تشفير|مشفر|encrypt',
                   ('datasets', 'databases', 'files', 'records', 'systems', 'disks', 'keys', 'assets')),
    'data_classification': (r'تصنيف|مصنف|classif', r'تصنيف|مصنف|classif',
                            ('datasets', 'files', 'records', 'assets', 'documents')),
    'iam_mfa_pam': (r'\b(?:iam|mfa|pam)\b|مصادقة متعددة', r'\b(?:mfa|pam)\b|مصادقة متعددة',
                    ('accounts', 'users', 'identities')),
    'vulnerability_sla': (r'ثغر|vulnerabilit', r'ثغر|vulnerabilit', ('vulnerabilities',)),
}


def _text(value):
    text = unicodedata.normalize('NFKC', str(value or '')).casefold()
    text = ''.join(char for char in text if unicodedata.category(char) not in ('Mn', 'Cf'))
    return ' '.join(text.translate(str.maketrans('أإآٱى', 'ااااي')).split())


def _frameworks(text):
    codes = set(_FRAMEWORK.findall(text))
    codes.update(code for code, terms in _FRAMEWORK_NAMES.items() if any(term in text for term in terms))
    return frozenset(codes)


def _counted_population(operand):
    # The first measured noun is the unit. A later reference to a registry
    # or to linked records does not change a count of accounts into datasets.
    matches = [(match.start(), population) for population, pattern in _POPULATIONS.items()
               if (match := re.search(pattern, operand))]
    return min(matches)[1] if matches else ''


# A cloud residency ratio counts data objects, while a regulatory ratio
# counts controls. Only classify the former when its source row proves both
# the measured unit and a test of the approved storage location.
_RESIDENCY_NAME = re.compile(r'(?:اقامة|توطين) (?:ال)?بيانات')
_RESIDENCY_EVIDENCE = re.compile(r'(?:اقامة|توطين) (?:ال)?بيانات|'
                                 r'(?:مواقع|موقع|مناطق|منطقة) (?:ال)?(?:تخزين|استضافة)')
_DATA_UNIT = re.compile(r'^[(\s]*(?P<count>عدد|اجمالي|مجموع) (?:ال)?'
                        r'(?P<unit>مجموعات|قواعد) (?:ال)?بيانات\b')
_APPROVED_LOCATION = re.compile(
    r'(?:ال)?سحابية (?:ال)?(?:مخزنة|مستضافة|محفوظة) (?:داخل|ضمن|في) '
    r'(?:(?:ال)?(?:منطقة(?: (?:ال)?جغرافية)?|نطاق (?:ال)?جغرافي|مناطق) '
    r'(?:ال)?(?:معتمد[ةه]?|مسموح(?:ة| به| بها)?)|(?P<country>المملكة العربية السعودية))')
_CLOUD_TOTAL = re.compile(
    r'(?:ال)?سحابية(?: (?:المشمولة|الخاضعة) (?:بالتقييم|للتقييم|بالقياس|للقياس|للمراجعة))?'
    r'\s*\)?\s*(?:[×*x]\s*(?:100|١٠٠))?')


def _cloud_residency(name, numerator, denominator, source):
    if not (_RESIDENCY_NAME.search(name) and 'سحابي' in name
            and _RESIDENCY_EVIDENCE.search(source) and re.search(r'سجل|تقرير|تقارير|جرد|شهاد', source)):
        return False
    if (any(_EXCLUDED.search(value) or re.search(r'خارج|\b(?:غير|لم|دون|باستثناء)\b', value)
            for value in (name, source))
            or re.search(r'تشفير|مشفر|تصنيف|مصنف|تدريب|متدرب|ضوابط|ملاحظات', name)):
        return False
    measured = _DATA_UNIT.match(numerator)
    population = _DATA_UNIT.match(denominator)
    # Match whole operands. A control referring to datasets, a second count
    # or a denominator restricted to approved locations is a different ratio.
    if not (measured and population and measured['unit'] == population['unit']
            and population['count'] in ('اجمالي', 'مجموع')
            and _CLOUD_TOTAL.fullmatch(denominator[population.end():].strip())):
        return False
    location = _APPROVED_LOCATION.fullmatch(numerator[measured.end():].strip())
    if not location:
        return False
    if location['country']:
        # A named country is a location in this particular source. Do not
        # equate it to a generally approved region without an explicit link.
        country = location['country']
        if country not in name and country not in source:
            return False
        for value in (name, source):
            for prefix in re.finditer(r'\b(?:داخل|ضمن|في) ', value):
                if not value.startswith(country, prefix.end()):
                    return False
    return True


# A slash between two framework codes is a list separator inside one
# measured population. Retain every other slash as an arithmetic operator.
_FRAMEWORK_SLASH = re.compile(r'(?<=\b(?:ecc|dcc|ccc))\s*/\s*(?=(?:nca\s+)?(?:ecc|dcc|ccc)\b)')
_COUNT_CONTROLS = re.compile(
    r'^[(\s]*(?:(?:عدد|(?:اجمالي|مجموع)(?: عدد)?|كل) (?:ال)?ضوابط\b|'
    r'(?:(?:total )?(?:number|count) of |total |all )(?:the )?'
    r'(?:(?:applicable|compliant|implemented|satisfied|regulatory|security|cybersecurity|nca|ecc|dcc|ccc) )*'
    r'controls?\b)')
_GENERIC_COMPLIANCE = re.compile(r'(?:نسبة|معدل|مستوي) (?:ال)?امتثال لمتطلبات (?:ال)?امن (?:ال)?سيبراني')
_CONTROL_EVIDENCE = re.compile(r'(?:سجل|تقرير|تقارير) (?:تقييم |تدقيق |اختبار )?(?:ال)?ضوابط\b')
_SERVICE_UNIT = re.compile(r'^[(\s]*(?P<count>عدد|اجمالي|مجموع) (?:ال)?خدمات (?:ال)?سحابية\b')
_RESPONSIBILITY = r'(?:ال)?مس(?:ؤ|و|ئ)ولية (?:ال)?مشتركة'
# A trailing reference qualifies the name, while the measured population and
# matrix evidence still come exclusively from the original ratio and source.
_NCA_CODE = r'(?:nca +)?(?:ecc|dcc|ccc)'
_NCA_REFERENCES = _NCA_CODE + r'(?: *(?:/|,|،) *' + _NCA_CODE + r')*'
_NCA_CITATION = r'(?: +(?:وفق(?:ا)? +)?(?:' + _NCA_REFERENCES + r'|\( *' + _NCA_REFERENCES + r' *\)))?'
_SERVICE_RESPONSIBILITY_LABEL = re.compile(
    r'(?:نسبة|معدل) (?:امتثال |التزام )?(?:ال)?خدمات (?:ال)?سحابية (?:لمتطلبات |بمتطلبات |ذات مصفوفة )'
    + _RESPONSIBILITY + _NCA_CITATION)
_MATRIX = r'مصفوف(?:ة|ات) ' + _RESPONSIBILITY
_APPROVED_MATRIX = re.compile(r'(?:التي (?:اعتمدت|تم اعتماد) لها ' + _MATRIX + r'|'
                              r'ذات ' + _MATRIX + r' (?:ال)?معتمدة)')
_TOTAL_SUFFIX = re.compile(r'(?:(?:المشمولة|الخاضعة) (?:بالتقييم|للتقييم|بالقياس|للقياس|للمراجعة))?'
                           r'\s*\)?\s*(?:[×*x]\s*(?:100|١٠٠))?')


def _cloud_service_responsibility(name, numerator, denominator, source):
    if not (_SERVICE_RESPONSIBILITY_LABEL.fullmatch(name)
            and re.search(r'(?:سجل|تقرير|تقارير) (?:ال)?' + _MATRIX, source)
            and re.search(r'خدمات (?:ال)?سحابية', source)):
        return False
    if any(_EXCLUDED.search(value) or re.search(r'\b(?:غير|لم|دون)\b', value)
           for value in (name, source)):
        return False
    measured = _SERVICE_UNIT.match(numerator)
    population = _SERVICE_UNIT.match(denominator)
    return bool(measured and population and population['count'] in ('اجمالي', 'مجموع')
                and _APPROVED_MATRIX.fullmatch(numerator[measured.end():].strip())
                and _TOTAL_SUFFIX.fullmatch(denominator[population.end():].strip()))


def compliance_measure(row):
    """Use the label and both sides of the actual ratio, never guides or owners."""
    name, formula, source = (_text(row.get(key)) for key in ('name', 'formula', 'source'))
    # Framework pairs use slashes in ordinary prose. Requiring quantitative
    # operands below prevents a list of codes from becoming a measurement.
    sides = re.split(r'\s*(?:÷|/|مقسوم(?:ا)? علي|divided by)\s*', _FRAMEWORK_SLASH.sub(' ', formula))
    if len(sides) != 2:
        return ComplianceMeasure()
    numerator, denominator = sides
    if (not re.search(r'عدد|اجمالي|مجموع|\b(?:count|number|sum|total)\b', numerator)
            or not re.search(r'عدد|اجمالي|مجموع|كل |\b(?:count|number|all|total)\b', denominator)):
        return ComplianceMeasure()

    # Count the control itself. A service or account associated with a
    # control remains a service or account in both arithmetic operands.
    generic_control_label = (_GENERIC_COMPLIANCE.fullmatch(name) and _CONTROL_EVIDENCE.search(source)
                             and not (_EXCLUDED.search(source) or re.search(r'\b(?:غير|لم|دون)\b', source)))
    controls = (_CONTROL.search(name) or generic_control_label) and all(_COUNT_CONTROLS.match(side) for side in sides)
    if (controls and _POSITIVE_CONTROL.search(numerator) and not _NEGATIVE_CONTROL.search(numerator)
            and not any(_FINDING.search(side) for side in sides)):
        subject = 'controls'
    elif (all(_FINDING.search(text) for text in (name, numerator, denominator))
          and all(_CLOSURE.search(text) for text in (name, numerator))
          and not any(_CONTROL.search(side) for side in sides)):
        subject = 'findings'
    else:
        subject = ''

    named = _frameworks(name)
    source_codes = _frameworks(source)
    cohorts = frozenset()
    if (subject and named and named == _frameworks(numerator) == _frameworks(denominator)
            and not any(_EXCLUDED.search(value) for value in (name, numerator, denominator, source))
            and (not source_codes or named <= source_codes)):
        cohorts = named

    if not subject and _cloud_residency(name, numerator, denominator, source):
        subject = 'cloud_data_residency'
    if not subject and _cloud_service_responsibility(name, numerator, denominator, source):
        subject = 'cloud_service_responsibility'

    families = []
    numerator_unit = _counted_population(numerator)
    if numerator_unit and numerator_unit == _counted_population(denominator) and not any(
            _CONTROL.search(side) for side in sides):
        for family, (label, property_pattern, populations) in _OPERATIONAL.items():
            if numerator_unit in populations and re.search(label, name) and re.search(property_pattern, numerator):
                families.append(family)
    return ComplianceMeasure(cohorts, subject, families[0] if len(families) == 1 else '')


def distinct_compliance_rows(first, second, left, right):
    """Different wording, targets and evidence owners cannot separate the same measure."""
    if any(_text(first.get(key)) == _text(second.get(key)) for key in ('name', 'formula')):
        return False
    return bool((left.subject and right.subject and left.subject != right.subject)
                or (left.framework_cohorts and right.framework_cohorts
                    and left.framework_cohorts.isdisjoint(right.framework_cohorts)))


def awareness_outcome(row):
    """Differentiate course completion by people from clicks on simulated messages."""
    name, formula = (_text(row.get(field)) for field in ('name', 'formula'))
    sides = re.split(r'\s*(?:÷|/|مقسوم(?:ا)? علي|divided by)\s*', formula)
    if len(sides) != 2:
        return ''
    num, den = sides
    if not (re.search(r'عدد|اجمالي|مجموع|\b(?:number|count|total)\b', num)
            and re.search(r'عدد|اجمالي|مجموع|\b(?:number|count|total)\b', den)):
        return ''
    course = r'تدريب|تدرب|دور[ةات]|training|course'
    complete = r'اكمل|اكمال|اتم|اتمام|استكمل|استكمال|complet'
    click = r'نقر|ضغط|click'
    scam = r'تصيد|phish'
    simulation = r'محاكا|simulat'
    people = r'موظف|عاملين|عاملون|متدرب|مستهدفين|employees?|personnel|trainees?'
    message = r'رسائل|رسال[ةات]|messages?|e-?mails?'

    def counts(text, noun):
        # The first counted unit must be this population. A named register,
        # subject or recipient later in the operand cannot change its unit.
        count = re.search(r'(?:عدد|اجمالي|مجموع|\b(?:number of|count of|total))\s+', text)
        return bool(count and re.match(r'(?:ال|the )?(?:' + noun + ')', text[count.end():]))

    if any(_EXCLUDED.search(value) or re.search(r'لم\s+|غير\s+|\bnot\b', value)
           for value in (name, num, den)):
        return ''
    if (re.search(course, name) and re.search(complete, name)
            and re.search(course, num) and re.search(complete, num) and not re.search(complete, den)
            and all(counts(side, people) for side in sides)):
        return 'training_completion'
    if (re.search(click, name) and re.search(scam, name)
            and re.search(click, num) and re.search(scam, num) and not re.search(click, den)
            and re.search(simulation, num) and re.search(simulation, den)
            and re.search(r'مسلم|مرسل|مستلم|deliver|sent|receiv', den)
            and all(counts(side, message) for side in sides)):
        return 'simulation_clicks'
    return ''
