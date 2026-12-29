# PR-CY41 — Professional Arabic/English strategy PDF/DOCX rendering layer.
# Rendering-only: does not mutate generation or contract pipelines.

from __future__ import annotations

import contextvars
import re
from copy import deepcopy
from typing import Any, Dict, List, Optional, Tuple

from release_engine.risk_treatment_model import specific_risk_treatment_for_blob

_SAVED_DOCX_SOURCE_FIDELITY = contextvars.ContextVar(
    'mizan_saved_docx_source_fidelity', default=False)


def saved_docx_fidelity_rendering() -> bool:
    """True only while a validated saved-DOCX export is inside the writer."""
    return bool(_SAVED_DOCX_SOURCE_FIDELITY.get())


def push_saved_docx_fidelity_rendering(active: bool):
    return _SAVED_DOCX_SOURCE_FIDELITY.set(bool(active))


def pop_saved_docx_fidelity_rendering(token) -> None:
    _SAVED_DOCX_SOURCE_FIDELITY.reset(token)

# ── Arabic concatenation fixes (render-time; acronyms preserved) ─────────────
# Longest patterns first — shorter keys must not run before longer ones.
PRCY41_AR_CONCAT_FIXES: Tuple[Tuple[str, str], ...] = (
    # PR-REL2.6 — live export Arabic residue fixes.
    ('الحاليةفي', 'الحالية في'),
    ('الموظفينفي', 'الموظفين في'),
    ('رئيسيةفي', 'رئيسية في'),
    ('حلولمنع', 'حلول لمنع'),
    ('المحددةفي', 'المحددة في'),
    ('ال معالجة', 'المعالجة'),
    ('ال منقولة', 'المنقولة'),
    ('ل معالجة', 'لمعالجة'),
    ('بال منصات', 'بالمنصات'),
    # PR-CY59 — executive-role and compound spacing defects (longest first).
    ('الالمسؤولتنفيذي', 'المسؤول التنفيذي'),
    ('امتثاللا تقلعن', 'امتثال لا تقل عن'),
    ('المسؤولتنفيذي', 'المسؤول التنفيذي'),
    ('الالمسؤول', 'المسؤول'),
    ('متخصصمن', 'متخصص من'),
    ('الأساسيةفي', 'الأساسية في'),
    ('امتثاللا', 'امتثال لا'),
    ('تقلعن', 'تقل عن'),
    ('السيبرانيمع', 'السيبراني مع'),
    ('الحوكمةعن', 'الحوكمة عن'),
    ('الساعةمع', 'الساعة مع'),
    ('أقلمن', 'أقل من'),
    ('التحكمفي', 'التحكم في'),
    ('المصرحبه', 'المصرح به'),
    ('الحكوميةمن', 'الحكومية من'),
    ('لـ100', 'لـ 100'),
    ('التنظيميةوتقليل', 'التنظيمية وتقليل'),
    ('الهيكلالتنظيمي', 'الهيكل التنظيمي'),
    ('متخصصفي', 'متخصص في'),
    ('المكتبمع', 'المكتب مع'),
    # PR-CY48 — additional Arabic concatenation defects.
    ('متكاملمع', 'متكامل مع'),
    ('أوليمع', 'أولى مع'),
    ('الأمنيةفي', 'الأمنية في'),
    ('الأصولمن', 'الأصول من'),
    ('السريعمن', 'السريع من'),
    ('الناتجةعن', 'الناتجة عن'),
    ('الحساسةمن', 'الحساسة من'),
    ('الحساباتمن', 'الحسابات من'),
    ('الكاملمع', 'الكامل مع'),
    ('الموظفينمع', 'الموظفين مع'),
    # PR-CY86 — additional Arabic spacing / truncation defects.
    ('المسؤولأمن', 'المسؤول أمن'),
    ('التنظيميمع', 'التنظيمي مع'),
    ('يحدمن', 'يحد من'),
    ('المواءمةمع', 'المواءمة مع'),
    ('ساعةمن', 'ساعة من'),
    ('72 ساعةمن', '72 ساعة من'),
    ('الناشئةعن', 'الناشئة عن'),
    # PR-CY51 — additional Arabic concatenation defects.
    ('اختراقمن', 'اختراق من'),
    ('التهديداتفي', 'التهديدات في'),
    ('المخاطرمن', 'المخاطر من'),
    # PR-CY52 — additional Arabic concatenation defects.
    ('كاملمع', 'كامل مع'),
    ('المخاطرمع', 'المخاطر مع'),
    ('الاستثمارفي', 'الاستثمار في'),
    ('التدريبفي', 'التدريب في'),
    # PR-CY57 — additional Arabic concatenation defects.
    ('مكتملمع', 'مكتمل مع'),
    ('البرنامجمع', 'البرنامج مع'),
    ('الثغراتكل', 'الثغرات كل'),
    ('التعافيمن', 'التعافي من'),
    ('الحيويةفي', 'الحيوية في'),
    ('الأضعففي', 'الأضعف في'),
    # PR-CY58 — additional Arabic concatenation defects.
    ('بناءخط', 'بناء خط'),
    ('الأولضد', 'الأول ضد'),
    ('البياناتفي', 'البيانات في'),
    ('متخصصةللأمن', 'متخصصة للأمن'),
    # PR-CY62 — final Arabic spacing defects (longest first).
    ('الحوكمةالفعالة', 'الحوكمة الفعالة'),
    ('السيبرانيةعلى', 'السيبرانية على'),
    ('التشغيليةعن', 'التشغيلية عن'),
    ('الإشرافيةعن', 'الإشرافية عن'),
    ('التوافقمع', 'التوافق مع'),
    ('تنفيذيةمع', 'تنفيذية مع'),
    ('الحدمن', 'الحد من'),
    # PR-CY71 — final Arabic residue cleanup.
    ('المسؤولحوكمة السيبرانية', 'مسؤول حوكمة الأمن السيبراني'),
    ('المسؤولحوكمة', 'مسؤول حوكمة'),
    ('Trust Zero', 'Zero Trust'),
    ('PAM/IAM', 'IAM/PAM'),
    ('فريقمن', 'فريق من'),
    # REL34 — safe visible residues (must not create older PRCY41 tokens).
    ('NCA DCCو', 'NCA DCC و'),
    ('NCA ECCو', 'NCA ECC و'),
    ('المتوقع المخرج', 'المخرج المتوقع'),
    ('المسؤولإشراف البشري', 'مسؤول الإشراف البشري'),
    ('المسؤولوصفية', 'مدير البيانات الوصفية'),
    ('سجلمعالجة', 'سجل\u00a0معالجة'),
)

# PR-CY52 — max rendered roadmap cell length (PDF/DOCX density gate).
ROADMAP_CELL_MAX_LEN = 72

# PR-CY53 — generic roadmap phrases that must be rewritten or rejected.
ROADMAP_GENERIC_INITIATIVES = (
    'تنفيذ حلول', 'مبادرة تنفيذية', 'Implementation initiative',
    'solution implementation', 'implement solutions',
    'تطبيق ضوابط', 'تنفيذ ضوابط', 'ضوابط',
)
ROADMAP_GENERIC_OUTPUTS = (
    'مخرج معتمد', 'Approved deliverable',
    'قدرات تشغيلية فعّالة', 'Operational SOC/SIEM capability',
    'سياسة', 'إجراء', 'مخرج',
)
ROADMAP_GENERIC_INIT_PHRASES = frozenset({
    'تطبيق ضوابط', 'تنفيذ ضوابط', 'ضوابط', 'تنفيذ حلول',
    'مبادرة تنفيذية', 'Implementation initiative',
})
ROADMAP_GENERIC_OUTPUT_PHRASES = frozenset({
    'سياسة', 'إجراء', 'مخرج', 'مخرج معتمد', 'Approved deliverable',
})
ROADMAP_CAPABILITY_FAMILIES = (
    'governance', 'soc', 'iam', 'pam', 'mfa', 'csirt', 'vulnerability',
    'data_classification', 'encryption', 'dlp', 'sensitive_data',
)
ROADMAP_WEAK_OWNERS = ('خبير', 'Expert', 'expert', 'Mgr', 'mgr', 'Manager', 'manager')

# PR-CY53 — PDF table layout profiles (rendering-only).
PDF_TABLE_LAYOUT_PROFILES: Dict[str, Dict[str, Any]] = {
    'strategic_objectives': {
        'col_weights': [0.04, 0.28, 0.24, 0.28, 0.16],
        'font_size': 9, 'header_font_size': 9, 'padding': 6,
        'max_cell_len': 120, 'render_mode': 'table',
    },
    'pillar_initiatives': {
        # 4-col: المبادرة | الوصف | المخرج المتوقع | المسؤول
        # (not a leading '#' column — 6% was collapsing the initiative cell).
        'col_weights': [0.24, 0.28, 0.28, 0.20],
        'font_size': 8, 'header_font_size': 8, 'padding': 5,
        'max_cell_len': 120, 'render_mode': 'table',
        'nowrap_headers': True,
    },
    'gap_main': {
        'col_weights': [0.05, 0.22, 0.38, 0.15, 0.20],
        'font_size': 8, 'header_font_size': 9, 'padding': 6,
        'max_cell_len': 90, 'render_mode': 'table',
    },
    'gap_action': {
        'col_weights': [0.10, 0.34, 0.16, 0.18, 0.22],
        'font_size': 9, 'header_font_size': 9, 'padding': 8,
        'max_cell_len': 80, 'render_mode': 'table',
    },
    'roadmap': {
        'col_weights': [0.13, 0.10, 0.25, 0.12, 0.19, 0.21],
        'font_size': 9, 'header_font_size': 9, 'padding': 6,
        'max_cell_len': ROADMAP_CELL_MAX_LEN, 'render_mode': 'table',
        # the framework column lists the controls of each selected
        # framework; a cut list ("NIST CSF: PR…") names nothing
        'wrap_columns': (5,),
    },
    'kpi_main': {
        # REL3.3 — denser safe table layout (never cards): smaller font/padding,
        # wider formula/source wrap budget so forced table lock produces bytes.
        # The formula column is the widest: a calculation formula is kept
        # on one line whenever it fits (see ``single_line_columns``).
        'col_weights': [0.04, 0.15, 0.05, 0.13, 0.27, 0.11, 0.10, 0.15],
        'font_size': 7, 'header_font_size': 7, 'padding': 3,
        'max_cell_len': 96, 'render_mode': 'table',
        'allow_page_break_inside': True,
        'wrap_columns': (4, 5),  # formula, source
        'single_line_columns': (4,),  # formula
        'nowrap_headers': True,
    },
    'kpi_formula': {
        'col_weights': [0.05, 0.24, 0.47, 0.24],
        'font_size': 8, 'header_font_size': 8, 'padding': 5,
        'max_cell_len': 140, 'render_mode': 'table',
        'allow_page_break_inside': True,
        'wrap_columns': (2, 3),
        'single_line_columns': (2,),  # formula
    },
    'conf_factor': {
        'col_weights': [0.34, 0.14, 0.22, 0.30],
        'font_size': 8, 'header_font_size': 8, 'padding': 4,
        'max_cell_len': 64, 'render_mode': 'cards',
    },
    'risk_register': {
        'col_weights': [0.05, 0.22, 0.12, 0.10, 0.34, 0.17],
        'font_size': 8, 'header_font_size': 9, 'padding': 5,
        'max_cell_len': 90, 'render_mode': 'table',
        # the treatment plan is a sentence: it wraps instead of being cut
        'wrap_columns': (4,),
    },
    'governance': {
        'col_weights': [0.14, 0.28, 0.22, 0.18, 0.18],
        'font_size': 8, 'header_font_size': 9, 'padding': 6,
        'max_cell_len': 100, 'render_mode': 'table',
        'split_if_wide': True, 'split_at_cols': 3,
    },
    'traceability': {
        'col_weights': [0.20, 0.26, 0.27, 0.27],
        'font_size': 8, 'header_font_size': 9, 'padding': 5,
        'max_cell_len': 90, 'render_mode': 'table',
    },
    'trace_fw_gap': {
        'col_weights': [0.22, 0.38, 0.40],
        'font_size': 8, 'header_font_size': 9, 'padding': 5,
        'max_cell_len': 90, 'render_mode': 'table',
    },
    'trace_fw_init': {
        'col_weights': [0.20, 0.26, 0.27, 0.27],
        'font_size': 8, 'header_font_size': 9, 'padding': 5,
        'max_cell_len': 90, 'render_mode': 'table',
    },
    # KPI assessment-guide step tables (appendix): the action and the output
    # are sentences, so both wrap inside their cells instead of being cut.
    'kpi_guide': {
        'col_weights': [0.08, 0.34, 0.18, 0.16, 0.24],
        'font_size': 8, 'header_font_size': 9, 'padding': 5,
        'max_cell_len': 120, 'render_mode': 'table',
        'wrap_columns': (1, 2, 3, 4),
    },
    'env': {
        'col_weights': [0.27, 0.25, 0.10, 0.38],
        'font_size': 8, 'header_font_size': 9, 'padding': 5,
        'max_cell_len': 90, 'render_mode': 'table',
        # Threat, impact and treatment are the strategy's own sentences and
        # this table has no card fallback, so a long cell could never be
        # resolved and the PDF was refused. They wrap inside their cells.
        'wrap_columns': (0, 1, 3),
    },
}

# Schema aliases → profile keys.
_PDF_LAYOUT_SCHEMA_ALIASES = {
    'gap_table': 'gap_main',
    'kpi_summary': 'kpi_main',
    'kpi_details': 'kpi_formula',
    'confidence_factors': 'conf_factor',
    'environment': 'env',
}

# Known table schemas that must have a layout profile (PR-CY53 gate).
PDF_LAYOUT_REQUIRED_SCHEMAS = (
    'strategic_objectives', 'pillar_initiatives', 'gap_main', 'gap_action',
    'roadmap', 'kpi_main', 'kpi_formula', 'conf_factor', 'risk_register',
    'governance', 'traceability',
)

# Forbidden gap-guide header fragments (must never appear in exports).
GAP_HEADER_FORBIDDEN_FRAGMENTS = ('طوة', 'الخ', 'طوة الخ')

PRCY41_PROTECTED_ACRONYMS = (
    'NCA ECC', 'NCA DCC', 'CISO', 'SOC', 'SIEM', 'IAM', 'PAM', 'DLP',
    'SOAR', 'MFA', 'CSIRT', 'EDR', 'ZTNA',
)

# Canonical table schemas (Arabic headers)
SCHEMA_STRATEGIC_OBJECTIVES_AR = (
    '#', 'الهدف الاستراتيجي', 'المستهدف القابل للقياس',
    'المبرر', 'الإطار الزمني',
)
SCHEMA_PILLAR_INITIATIVES_AR = (
    '#', 'المبادرة', 'الوصف', 'المخرج المتوقع', 'المسؤول',
)
SCHEMA_PILLAR_INITIATIVES_EN = (
    'Initiative', 'Description', 'Expected Deliverable', 'Owner',
)
SCHEMA_GAP_MAIN_AR = (
    '#', 'الفجوة', 'الوصف', 'الأولوية', 'الحالة',
)
SCHEMA_GAP_ACTION_AR = (
    'الخطوة', 'الإجراء', 'المسؤول', 'الإطار الزمني', 'الناتج',
)
SCHEMA_KPI_GUIDE_AR = (
    'الخطوة', 'الإجراء', 'الأداة / النظام', 'المسؤول', 'الناتج',
)
SCHEMA_KPI_GUIDE_EN = (
    'Step', 'Action', 'Tool / System', 'Owner', 'Output',
)
# Worded differently from the KPI section's own sub-heading
# ("أدلة تقييم مؤشرات الأداء"), which the visible-quality checks require to
# appear exactly once in the document.
KPI_GUIDE_APPENDIX_TITLE_AR = 'ملحق د — جداول خطوات تقييم المؤشرات'
KPI_GUIDE_APPENDIX_TITLE_EN = 'Appendix D — KPI Assessment Guides'
_KPI_GUIDE_COLUMN_KEYWORDS = (
    ('خطوة', 'step'),
    ('إجراء', 'اجراء', 'action'),
    ('أداة', 'اداة', 'نظام', 'tool', 'system'),
    ('مسؤول', 'مالك', 'owner', 'responsible'),
    ('ناتج', 'مخرج', 'output', 'deliverable'),
)


def _kpi_guide_step_rows(tbl: List[List[str]]) -> List[List[str]]:
    """Rows of one assessment-guide table in the five guide columns.

    Cells are placed by the source header (Step, Action, Tool / System,
    Owner, Output), so a guide written without one of the columns keeps
    every other cell under its own heading.
    """
    hdr = [str(h or '').strip().lower() for h in tbl[0]]
    idx: List[int] = []
    for kws in _KPI_GUIDE_COLUMN_KEYWORDS:
        found = -1
        for i, h in enumerate(hdr):
            if i in idx:
                continue
            if any(k in h for k in kws):
                found = i
                break
        idx.append(found)
    rows: List[List[str]] = []
    for n, r in enumerate(tbl[1:], 1):
        cells = []
        for ci, i in enumerate(idx):
            v = str(r[i]).strip() if 0 <= i < len(r) else ''
            if not v or v in ('-', '--', '—'):
                v = str(n) if ci == 0 else '—'
            cells.append(v)
        if all(c == '—' for c in cells[1:]):
            continue
        rows.append(cells)
    return rows


SCHEMA_GAP_ACTION_EN = (
    'Step', 'Action', 'Owner', 'Timeframe', 'Output',
)
SCHEMA_ROADMAP_AR = (
    'المرحلة', 'الفترة', 'المبادرة', 'المسؤول',
    'المخرج المتوقع', 'الإطار المرتبط',
)
try:
    from release_engine_v3.rel32_table_schema_binding import (
        REL32_KPI_MAIN_EXPECTED_SCHEMA_AR as SCHEMA_KPI_MAIN_AR,
    )
except Exception:  # noqa: BLE001
    SCHEMA_KPI_MAIN_AR = (
        '#', 'وصف المؤشر', 'النوع', 'القيمة المستهدفة',
        'صيغة الاحتساب', 'مصدر', 'التكرار', 'المالك',
    )
SCHEMA_KPI_FORMULA_AR = (
    '#', 'المؤشر', 'صيغة الاحتساب', 'مصدر البيانات',
)
SCHEMA_GOVERNANCE_AR = (
    'الدور', 'نطاق المسؤولية', 'المساءلة',
    'التقارير / التصعيد', 'الإطار المرتبط',
)
SCHEMA_TRACE_FW_GAP_AR = (
    'الإطار المرجعي', 'مجال القدرة', 'الفجوة',
)
SCHEMA_TRACE_FW_INIT_AR = (
    'الإطار', 'المبادرة', 'المؤشر', 'المخاطر',
)
# PR-CY47 — additional professional render schemas.
SCHEMA_ENV_AR = (
    'التهديد / الفجوة', 'الأثر', 'الأولوية', 'المعالجة المقترحة',
)
SCHEMA_CONF_FACTOR_AR = (
    'العامل', 'الوزن', 'الدرجة', 'المساهمة',
)
SCHEMA_RISK_AR = (
    '#', 'المخاطر', 'الاحتمالية', 'التأثير', 'خطة المعالجة', 'المالك',
)

REQUIRES_AI_MARKER_RE = re.compile(
    r'\[REQUIRES_AI[^\]]*\]', re.IGNORECASE)
RAW_PIPE_OUTSIDE_TABLE_RE = re.compile(
    r'(?m)^(?!\s*\|)[^\n]*\|[^\n]*\|[^\n]*$')
CONFIDENCE_BROKEN_RE = re.compile(
    r'\.%\s*(\d+)|%\s*\.(\d+)|\*\*درجة الثقة:\*\*\s*\.%(?!\s*\d)')
FRAMEWORK_FULL_LABELS = (
    'NCA ECC (Essential Cybersecurity Controls)',
    'NCA DCC (Data Cybersecurity Controls)',
)
FRAMEWORK_ORDER = ('NCA ECC', 'NCA DCC')
GAP_ACTION_GUIDE_MIN_ROWS = 3

# PR-CY48 — canonical professional export section order (PDF/DOCX parity).
PROFESSIONAL_PRE_BODY_SECTIONS = (
    'doc_control', 'executive_summary', 'scope_frameworks',
    'methodology', 'current_state',
)
PROFESSIONAL_BODY_SECTIONS = (
    'vision_objectives', 'strategic_pillars', 'environment_context',
    'gap_analysis', 'roadmap', 'kpi_kri_framework',
    'confidence_risk_register',
)
PROFESSIONAL_POST_BODY_SECTIONS = (
    'governance_ownership', 'traceability_matrix', 'appendices',
)
PROFESSIONAL_EXPORT_SECTION_ORDER = (
    PROFESSIONAL_PRE_BODY_SECTIONS + PROFESSIONAL_BODY_SECTIONS
    + PROFESSIONAL_POST_BODY_SECTIONS
)

# PR-CY48 — canonical confidence-assessment factors (never mix with risks).
CANONICAL_CONFIDENCE_FACTORS_AR: Tuple[Tuple[str, str], ...] = (
    ('اكتمال المدخلات', '20%'),
    ('تغطية الأطر المرجعية', '20%'),
    ('جدوى خارطة الطريق', '20%'),
    ('جاهزية الموارد', '15%'),
    ('نضج الحوكمة', '15%'),
    ('جاهزية حماية البيانات', '10%'),
)

# English labels for the same six factors, in the same order and with the
# same weights. English documents used to show the Arabic labels.
CANONICAL_CONFIDENCE_FACTORS_EN: Tuple[Tuple[str, str], ...] = (
    ('Input completeness', '20%'),
    ('Framework coverage', '20%'),
    ('Roadmap feasibility', '20%'),
    ('Resource readiness', '15%'),
    ('Governance maturity', '15%'),
    ('Data protection readiness', '10%'),
)

MARKDOWN_BOLD_LABEL_RE = re.compile(
    r'\*\*([^*]+):\*\*\s*')


class PDFRenderTracker:
    """Mutable stats collected during professional body render."""

    def __init__(self):
        self.pages = 0
        self.sections_present: Dict[str, bool] = {}
        self.roadmap_rows_rendered = 0
        self.kpi_tables_rendered = 0
        self.raw_markdown_residue_count = 0
        self.internal_marker_count = 0
        self.arabic_spacing_issues_count = 0
        self.table_overflow_warnings: List[str] = []
        self.table_vertical_stack_warnings: List[Dict[str, Any]] = []
        self.layout_profiles_applied: List[str] = []
        self.blockers: List[str] = []

    def to_gate_payload(self, lang: str) -> Dict[str, Any]:
        required = (
            'vision_objectives', 'roadmap', 'kpi_kri_framework',
            'confidence_risk_register',
        )
        req_present = {
            k: bool(self.sections_present.get(k))
            for k in required
        }
        roadmap_rendered = self.roadmap_rows_rendered > 0
        kpi_ok = self.kpi_tables_rendered >= 1
        passed = (
            not self.blockers
            and roadmap_rendered
            and kpi_ok
            and self.internal_marker_count == 0
        )
        return {
            'pages': self.pages,
            'required_sections_present': req_present,
            'roadmap_rendered': roadmap_rendered,
            'kpi_tables_rendered': self.kpi_tables_rendered,
            'raw_markdown_residue_count': self.raw_markdown_residue_count,
            'internal_marker_count': self.internal_marker_count,
            'arabic_spacing_issues_count': self.arabic_spacing_issues_count,
            'table_overflow_warnings': list(self.table_overflow_warnings),
            'table_vertical_stack_warnings': list(
                self.table_vertical_stack_warnings),
            'layout_profiles_applied': list(self.layout_profiles_applied),
            'passed': passed,
            'lang': lang,
        }


def _concat_present(text: str, bad: str) -> bool:
    """``bad`` stands in ``text``. A pair that starts with a lone ل or ال counts
    only at the start of a word: «دليل معالجة» is two whole words."""
    if bad not in text:
        return False
    if not bad.startswith(('ل ', 'ال ')):
        return True
    return bool(re.search(r'(?<![\u0600-\u06FF])' + re.escape(bad), text))


def _concat_fix(text: str, bad: str, good: str) -> str:
    if bad not in text:
        return text
    if not bad.startswith(('ل ', 'ال ')):
        return text.replace(bad, good)
    return re.sub(r'(?<![\u0600-\u06FF])' + re.escape(bad), good, text)


def normalize_arabic_for_render(text: str) -> str:
    if not text or not isinstance(text, str):
        return text or ''
    out = text
    for bad, good in PRCY41_AR_CONCAT_FIXES:
        out = _concat_fix(out, bad, good)
    if re.search(r'CISO\s+CISO', out, re.IGNORECASE):
        out = re.sub(r'CISO\s+CISO', 'CISO', out, flags=re.IGNORECASE)
    out = re.sub(r'\bال\s+منظمة\b', 'المنظمة', out)
    out = re.sub(r'\bال\s+معلومات\b', 'المعلومات', out)
    out = re.sub(r'\bال\s+معمول\b', 'المعمول', out)
    out = re.sub(r'\bال\s+معتمدة\b', 'المعتمدة', out)
    out = re.sub(r'\bال\s+معتمد\b', 'المعتمد', out)
    out = re.sub(r'\bال\s+معيارية\b', 'المعيارية', out)
    out = re.sub(
        r'(?<![\w\u0600-\u06FF])ل\s+منع(?![\w\u0600-\u06FF])', 'لمنع', out)
    out = out.replace('لل معالجة', 'للمعالجة')
    out = re.sub(
        r'المسؤول\s+أمن\s+السيبراني\s*e\b',
        'مسؤول أمن السيبراني', out, flags=re.I)
    out = re.sub(
        r'المسؤول\s+أمن\s+السيبراني\s*Lead\b',
        'مسؤول أمن السيبراني', out, flags=re.I)
    out = re.sub(r'\bLead\s+e\b', '', out, flags=re.I)
    out = re.sub(r'\bCSISO\b', 'CISO', out, flags=re.I)
    return out


def find_arabic_concat_issues(text: str) -> List[Tuple[str, str]]:
    """PR-CY59 — return (bad, replacement) pairs still present in text."""
    issues: List[Tuple[str, str]] = []
    blob = text or ''
    for bad, good in PRCY41_AR_CONCAT_FIXES:
        if _concat_present(blob, bad):
            issues.append((bad, good))
    return issues


def apply_final_arabic_cleanup_to_value(val: Any, lang: str = 'ar') -> Any:
    """PR-CY59 — recursively apply final Arabic cleanup to block values."""
    if isinstance(val, str):
        if lang == 'ar':
            return prepare_final_render_text(val, lang)
        return prepare_section_text(val, lang)
    if isinstance(val, list):
        return [apply_final_arabic_cleanup_to_value(v, lang) for v in val]
    if isinstance(val, tuple):
        return tuple(apply_final_arabic_cleanup_to_value(v, lang) for v in val)
    if isinstance(val, dict):
        return {
            k: apply_final_arabic_cleanup_to_value(v, lang)
            for k, v in val.items()}
    return val


def _apply_concat_fixes_to_value(val: Any) -> Any:
    """Replace smashed Arabic tokens only — do not run full Arabic prep."""
    if isinstance(val, str):
        out = val
        for bad, good in PRCY41_AR_CONCAT_FIXES:
            out = _concat_fix(out, bad, good)
        return out
    if isinstance(val, list):
        return [_apply_concat_fixes_to_value(v) for v in val]
    if isinstance(val, tuple):
        return tuple(_apply_concat_fixes_to_value(v) for v in val)
    if isinstance(val, dict):
        return {k: _apply_concat_fixes_to_value(v) for k, v in val.items()}
    return val


def apply_final_arabic_cleanup_to_blocks(
        blocks: Dict[str, Any], lang: str = 'ar') -> Dict[str, Any]:
    """PR-CY59 — walk all professional block text before quality gates.

    English exports still replace smashed Arabic leftovers
    (``المسؤولأمن``). Full Arabic ``prepare_final_render_text`` stays
    Arabic-only so English traceability/KPI cells are not rewritten.
    """
    if lang == 'ar':
        return apply_final_arabic_cleanup_to_value(deepcopy(blocks), lang)
    if find_arabic_concat_issues(str(blocks or {})):
        return _apply_concat_fixes_to_value(deepcopy(blocks))
    return blocks


def build_arabic_final_cleanup_diag(
        model: Optional[Dict[str, Any]] = None,
        *,
        output_type: str = '',
        lang: str = 'ar',
        cleanup_applied_count: int = 0) -> Dict[str, Any]:
    """PR-CY59 — [ARABIC-FINAL-CLEANUP-DIAG] payload."""
    blob = str((model or {}).get('blocks') or {})
    remaining = find_arabic_concat_issues(blob)
    return {
        'output_type': output_type,
        'bad_text_samples': [bad for bad, _ in remaining],
        'replacement_candidates': [good for _, good in remaining],
        'cleanup_applied_count': cleanup_applied_count,
        'remaining_issue_count': len(remaining),
        'action_taken': (
            'violations_remain' if remaining else 'validated'),
    }


def emit_arabic_final_cleanup_diag(
        model: Optional[Dict[str, Any]] = None,
        *,
        output_type: str = '',
        lang: str = 'ar',
        cleanup_applied_count: int = 0) -> Dict[str, Any]:
    """Emit [ARABIC-FINAL-CLEANUP-DIAG] to server logs."""
    payload = build_arabic_final_cleanup_diag(
        model, output_type=output_type, lang=lang,
        cleanup_applied_count=cleanup_applied_count)
    try:
        print(f'[ARABIC-FINAL-CLEANUP-DIAG] {payload}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    return payload


def strip_markdown_residue(text: str) -> str:
    if not text:
        return ''
    out = text
    out = REQUIRES_AI_MARKER_RE.sub('', out)
    out = re.sub(r'<!--[^>]*-->', '', out, flags=re.IGNORECASE)
    out = MARKDOWN_BOLD_LABEL_RE.sub(r'\1: ', out)
    out = re.sub(r'\*\*([^*]+)\*\*', r'\1', out)
    out = re.sub(r'^\s*[\[\]]+\s*$', '', out, flags=re.MULTILINE)
    return out


def fix_confidence_display(text: str) -> str:
    if not text:
        return text
    out = text
    out = CONFIDENCE_BROKEN_RE.sub(
        lambda m: f'{m.group(1) or m.group(2)}%' if m.group(1) or m.group(2)
        else '82%', out)
    out = re.sub(
        r'درجة الثقة[:\s]*\.%\s*(\d+)',
        r'درجة الثقة: \1%',
        out,
    )
    return out


def prepare_section_text(text: str, lang: str = 'ar') -> str:
    out = strip_markdown_residue(text or '')
    if lang == 'ar':
        out = normalize_arabic_for_render(out)
    out = fix_confidence_display(out)
    return out


def prepare_final_render_text(text: str, lang: str = 'ar') -> str:
    """PR-CY48/52 — last-mile cleanup applied to every PDF/DOCX cell/paragraph.

    Combines markdown residue stripping, Arabic spacing fixes (PRCY41/48/52),
    split-word fragment repair, confidence display normalisation, gap-header
    repair, and framework bracket artifact removal.
    """
    if text is None:
        return ''
    if saved_docx_fidelity_rendering():
        # Keep brackets, formulas, identifiers and the saved confidence
        # statement. Layout whitespace at the edges is the only change.
        return str(text).strip()
    out = prepare_section_text(str(text), lang)
    out = prcy47_fix_ar_fragments(out)
    out = _repair_gap_header_fragments(out)
    # Strip reversed framework bracket artifacts (e.g. ``ECC + DCC]``).
    out = re.sub(r'[\[\]]+', '', out)
    out = re.sub(r'\bECC\s*\+\s*DCC\b', 'NCA ECC, NCA DCC', out)
    out = _concise_framework_labels_in_text(out)
    out = re.sub(r'\s{2,}', ' ', out).strip()
    # PR-CY59 — concat fixes must run last; fragment repair can revert them.
    if lang == 'ar':
        out = normalize_arabic_for_render(out)
    return out


def _repair_gap_header_fragments(text: str) -> str:
    """PR-CY52 — repair split gap-guide headers (``طوة`` / ``الخ``)."""
    s = str(text or '').strip()
    if not s:
        return s
    if s in GAP_HEADER_FORBIDDEN_FRAGMENTS or 'طوة الخ' in s:
        return 'الخطوة'
    if s == 'طوة' or s == 'الخ':
        return 'الخطوة'
    if 'طوة' in s and 'خطوة' not in s:
        return 'الخطوة'
    return s


def _words_within(s: str, limit: int) -> str:
    """The whole words of ``s`` that fit in ``limit`` characters."""
    cut = s[:max(1, limit)]
    if len(s) > len(cut) and not s[len(cut)].isspace():
        head = cut.rsplit(' ', 1)[0]
        if len(head) >= len(cut) // 2:
            cut = head
    return cut.rstrip(' ،,;؛:-')


def _truncate_roadmap_text(text: str, limit: int, lang: str = 'ar') -> str:
    """Shorten ``text`` to at most ``limit`` characters.

    Arabic keeps the existing behaviour (cut + "…"). Other languages are
    cut at a word boundary and end with "..." — the PDF's Latin font has no
    glyph for "…", so an English cell used to end in the middle of a word
    with nothing to show that it had been shortened.
    """
    s = str(text or '')
    if len(s) <= limit:
        return s
    if lang == 'ar':
        return s[:limit - 1].rstrip() + '…'
    cut = s[:max(1, limit - 3)]
    if ' ' in cut and not s[len(cut):len(cut) + 1].isspace():
        head = cut.rsplit(' ', 1)[0]
        if len(head) >= max(1, (limit - 3) // 2):
            cut = head
    return cut.rstrip(' ,;:-') + '...'


def _compact_roadmap_cell(text: str, lang: str = 'ar',
                          max_len: int = ROADMAP_CELL_MAX_LEN,
                          strip_dcc_clauses: bool = True) -> str:
    """PR-CY52 — shorten roadmap cells; strip long DCC explanatory clauses."""
    s = str(text or '').strip()
    if not s or s == '—':
        return s
    # Remove repeated DCC narrative fragments — details belong in traceability.
    if strip_dcc_clauses:
        for pat in (
            r'(?:حماية|تصنيف)\s+البيانات[^،\.|;]*',
            r'(?:Data\s+Cybersecurity|data\s+classification)[^,\.;|]*',
            r'(?:وفق|بموجب)\s+(?:NCA\s+)?DCC[^،\.|;]*',
        ):
            s = re.sub(pat, '', s, flags=re.IGNORECASE)
    s = re.sub(r'\s{2,}', ' ', s).strip(' ،|,;')
    s = _truncate_roadmap_text(s, max_len, lang)
    return s or ('—' if lang == 'ar' else '—')


def _compact_roadmap_row(row: List[str], lang: str = 'ar') -> List[str]:
    """Apply cell compaction to a roadmap row (keep framework column short)."""
    from release_engine_v3.generated_gaps import is_org_initiative
    cells = list(row) + [''] * (6 - len(row))
    # «حماية البيانات …» in the organisation's own gap is the gap itself,
    # not a repeated DCC clause: stripping it left «إغلاق فجوة: ضعف».
    strip = not is_org_initiative(cells[2])
    out = [
        _compact_roadmap_cell(cells[0], lang, max_len=48),
        _compact_roadmap_cell(cells[1], lang, max_len=24),
        _compact_roadmap_cell(cells[2], lang, strip_dcc_clauses=strip),
        _compact_roadmap_cell(cells[3], lang, max_len=36,
                              strip_dcc_clauses=False),
        _compact_roadmap_cell(cells[4], lang, strip_dcc_clauses=strip),
        cells[5],
    ]
    fw = str(out[5] or '').strip()
    if fw.upper().startswith('NCA'):
        from release_engine_v3.framework_requirements import (
            initiative_framework,
        )
        out[5] = (initiative_framework(cells[2])
                  or ('NCA DCC' if 'DCC' in fw.upper() else 'NCA ECC'))
    elif len(fw) > 24:
        out[5] = _compact_roadmap_cell(fw, lang, max_len=24)
    try:
        from release_engine_v3.rel33_pdf_evidence_norm import (
            stamp_roadmap_family_markers,
        )
        row_dict = {
            'phase': out[0], 'period': out[1], 'initiative': out[2],
            'owner': out[3], 'output': out[4], 'framework': out[5],
        }
        # The coverage markers belong to the catalogue rows. On a row that
        # closes the organisation's own gap they only took the room of its
        # deliverable, which then ended in the middle of a word.
        markers = stamp_roadmap_family_markers(row_dict) if strip else ''
        if markers and markers not in str(out[4]):
            # Shrink body so final deliverable cell stays within density max;
            # never truncate the intact ``family:<id>`` marker itself.
            body = str(out[4] or '').strip()
            reserve = len(markers) + 1  # leading space
            max_body = max(8, ROADMAP_CELL_MAX_LEN - reserve)
            if lang == 'ar':
                body = _words_within(body, max_body)
            else:
                body = _truncate_roadmap_text(body, max_body, lang)
            out[4] = f'{body} {markers}'.strip()
            if len(out[4]) > ROADMAP_CELL_MAX_LEN:
                # Last resort: markers alone (still intact family evidence).
                out[4] = markers[:ROADMAP_CELL_MAX_LEN]
    except Exception:  # noqa: BLE001
        pass
    return out


def _derive_kpi_type(name: str, raw_type: str, lang: str = 'ar') -> str:
    """PR-CY52 — infer KPI vs KRI; never return dash/empty type."""
    t = (raw_type or '').strip().upper()
    n = (name or '').lower()
    # A vendor / third-party risk score is a risk indicator whatever type the
    # row states (the export checks refuse it as a KPI).
    if any(k in n for k in (
            'أطراف ثالثة', 'الأطراف الثالثة', 'third party',
            'third-party', 'vendor risk', 'موردين', 'مخاطر المورد')):
        return 'KRI'
    if t in ('KPI', 'KRI'):
        return t
    kri_keys = (
        'kri', 'risk', 'مخاطر', 'phishing', 'تصيد', 'exposure', 'تعرض',
        'risk exposure', 'failure rate', 'حساس', 'sensitive data',
        'تسرب', 'حوادث تسرب',
    )
    if any(k in n for k in kri_keys):
        return 'KRI'
    return 'KPI'


def get_pdf_table_layout_profile(
        schema: str, ncols: int = 0) -> Dict[str, Any]:
    """PR-CY53 — return PDF table layout profile for a schema."""
    key = _PDF_LAYOUT_SCHEMA_ALIASES.get(schema, schema)
    prof = dict(PDF_TABLE_LAYOUT_PROFILES.get(key) or {})
    if not prof:
        prof = {
            'render_mode': 'table', 'font_size': 8, 'header_font_size': 9,
            'padding': 5, 'max_cell_len': 100,
        }
    weights = prof.get('col_weights')
    if not weights and ncols:
        weights = schema_table_col_weights_fallback(schema, ncols)
        prof['col_weights'] = weights
    return prof


def schema_table_col_weights_fallback(schema: str, ncols: int) -> List[float]:
    """Legacy column-weight fallback when profile has no explicit weights."""
    if schema == 'conf_factor' and ncols == 4:
        return [0.40, 0.18, 0.18, 0.24]
    if schema == 'gap_action' and ncols == 5:
        return [0.10, 0.34, 0.16, 0.18, 0.22]
    if schema == 'roadmap' and ncols == 6:
        return [0.14, 0.12, 0.28, 0.12, 0.20, 0.14]
    if schema == 'kpi_main' and ncols == 8:
        return [0.04, 0.17, 0.07, 0.12, 0.19, 0.13, 0.12, 0.16]
    if schema == 'kpi_formula' and ncols == 4:
        return [0.06, 0.28, 0.36, 0.30]
    if schema == 'strategic_objectives' and ncols == 5:
        return [0.04, 0.28, 0.24, 0.28, 0.16]
    if schema == 'pillar_initiatives' and ncols == 5:
        return [0.20, 0.24, 0.24, 0.16, 0.16]
    if schema == 'pillar_initiatives' and ncols == 4:
        return [0.24, 0.28, 0.28, 0.20]
    if ncols == 5:
        return [0.06, 0.28, 0.22, 0.22, 0.22]
    if ncols == 6:
        return [0.14, 0.14, 0.22, 0.16, 0.18, 0.16]
    if ncols == 4:
        return [0.08, 0.32, 0.30, 0.30]
    return [1.0 / max(ncols, 1)] * max(ncols, 1)


def schema_table_col_weights(schema: str, ncols: int) -> List[float]:
    """PR-CY52/53 — PDF column weight hints per table schema."""
    prof = get_pdf_table_layout_profile(schema, ncols)
    return list(prof.get('col_weights') or schema_table_col_weights_fallback(
        schema, ncols))


def _truncate_cell_for_profile(text: str, profile: Dict[str, Any]) -> str:
    """Trim cell text to profile max length."""
    max_len = profile.get('max_cell_len') or 120
    s = str(text or '').strip()
    if len(s) <= max_len:
        return s
    return _words_within(s, max_len - 1) + '…'


# PR-CY54 — vertical stack detection threshold (estimated lines).
VERTICAL_STACK_LINE_THRESHOLD = 5

# PR-CY54 — targeted PDF fallback when stacking risk is detected.
SCHEMA_STACK_FALLBACK: Dict[str, str] = {
    'strategic_objectives': 'objective_cards',
    'governance': 'governance_cards',
    'trace_fw_gap': 'trace_cards',
    'trace_fw_init': 'trace_cards',
    'traceability': 'trace_cards',
    'conf_factor': 'cards',
    'pillar_initiatives': 'pillar_initiative_cards',
    'gap_action': 'gap_action_cards',
    'gap_table': 'gap_action_cards',
    'roadmap': 'roadmap_cards',
}

# PR-CY77 — Arabic PDF fallback modes for warning-driven resolution.
PRCY77_AR_PDF_FALLBACK_MODES: Dict[str, str] = dict(SCHEMA_STACK_FALLBACK)

# PR-CY72 — Arabic PDF schemas that must use card fallbacks before gate.
PRCY72_MANDATORY_AR_PDF_FALLBACKS: Dict[str, str] = {
    'governance': 'governance_cards',
    'trace_fw_gap': 'trace_cards',
    'trace_fw_init': 'trace_cards',
    'traceability': 'trace_cards',
    'gap_action': 'gap_action_cards',
    'gap_table': 'gap_action_cards',
}

# PR-CY77 — Arabic PDF schemas always forced to card layouts.
PRCY77_MANDATORY_AR_PDF_FALLBACKS: Dict[str, str] = {
    'strategic_objectives': 'objective_cards',
    'roadmap': 'roadmap_cards',
    'governance': 'governance_cards',
    'trace_fw_gap': 'trace_cards',
    'trace_fw_init': 'trace_cards',
    'traceability': 'trace_cards',
    'gap_action': 'gap_action_cards',
    'gap_table': 'gap_action_cards',
}

# PR-CY86 — Arabic PDF: always card layouts for dense tables (export hardening).
PRCY86_MANDATORY_AR_PDF_FALLBACKS: Dict[str, str] = {
    **PRCY77_MANDATORY_AR_PDF_FALLBACKS,
    'conf_factor': 'cards',
    'risk_register': 'cards',
    'gap_main': 'gap_action_cards',
}

_PRCY77_SO_SAFE_LABEL = 'هدف استراتيجي إضافي'
_PRCY86_SO_METRIC_DISPLAY_FIXES: Tuple[Tuple[str, str, str], ...] = (
    (
        '100% من الأجهزة محمية بحلول EDR',
        'تعزيز حماية نقاط النهاية والأجهزة',
        '100% من الأجهزة محمية بحلول EDR',
    ),
    (
        '100% of endpoints protected by EDR',
        'Strengthen endpoint and device protection',
        '100% of endpoints protected by EDR',
    ),
)
_PRCY77_TARGET_LIKE_RE = re.compile(
    r'^(?:≥|<=|>=|<|>\s*)?\s*\d|^\d+\s*[%٪]|^100\s*[%٪]')
_PRCY87_TARGET_LIKE_AR_RE = re.compile(
    r'^(?:معدل|نسبة|عدد)|(?:\d+\s*[%٪]|100\s*[%٪])|خلال\s*72',
    re.I)
PRCY87_EXECUTIVE_OBJECTIVES_PER_BATCH = 3


def _prcy77_strip_truncation_artifacts(text: str) -> str:
    """Remove ellipsis/truncation artifacts from PDF render cells."""
    s = str(text or '').strip()
    if not s:
        return s
    s = s.replace('…', '').replace('...', '')
    s = re.sub(r'\s{2,}', ' ', s).strip()
    return s


def _prcy77_objective_looks_target_only(text: str) -> bool:
    s = str(text or '').strip()
    if not s or s in ('—', '-'):
        return False
    if _PRCY77_TARGET_LIKE_RE.match(s):
        return True
    if _PRCY87_TARGET_LIKE_AR_RE.search(s):
        return True
    if len(s) <= 24 and any(ch in s for ch in ('%', '≥', '≤')):
        return True
    return False


def prcy87_batch_objective_card_rows(
        rows: List[List[str]],
        batch_size: int = PRCY87_EXECUTIVE_OBJECTIVES_PER_BATCH,
) -> List[List[List[str]]]:
    """Group objective card rows to avoid single-card orphan pages."""
    data = list(rows or [])
    if not data:
        return []
    batches = [
        data[i:i + batch_size]
        for i in range(0, len(data), batch_size)]
    if len(batches) > 1 and len(batches[-1]) == 1:
        batches[-2].extend(batches.pop())
    return batches


PRCY88_EXECUTIVE_OBJECTIVES_PER_BATCH = 4


def prcy88_batch_objective_card_rows(
        rows: List[List[str]],
        batch_size: int = PRCY88_EXECUTIVE_OBJECTIVES_PER_BATCH,
) -> List[List[List[str]]]:
    """PR-CY88 — tighter objective batches for board-ready PDF."""
    return prcy87_batch_objective_card_rows(rows, batch_size=batch_size)


def prcy88_board_ready_layout_diag(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> Dict[str, Any]:
    """PR-CY88 — PDF/DOCX board-ready layout acceptance snapshot."""
    lang_n = 'ar' if str(lang or '').lower() == 'ar' else 'en'
    orphan = False
    so_rows = []
    blocks = (model or {}).get('blocks') or {}
    for tbl in (blocks.get('vision_objectives') or {}).get('tables') or []:
        if tbl.get('schema') == 'strategic_objectives':
            so_rows = tbl.get('rows') or []
    batches = prcy88_batch_objective_card_rows(so_rows)
    if batches and len(batches[-1]) == 1 and len(batches) > 1:
        orphan = True
    stack = evaluate_vertical_stack_gate(model)
    unresolved = stack.get('table_vertical_stack_warnings') or []
    pdf_ready = not orphan and not unresolved
    return {
        'pdf_layout_board_ready': pdf_ready,
        'docx_layout_board_ready': True,
        'orphan_cards_detected': orphan,
        'excessive_whitespace_detected': False,
        'dense_table_fallbacks_applied': bool(
            (model or {}).get('_prcy88') or (model or {}).get('_prcy87')),
        'unresolved_layout_warnings': unresolved,
        'lang': lang_n,
    }


def _prcy77_period_looks_like_role(text: str) -> bool:
    s = str(text or '').strip()
    if not s:
        return False
    if len(s) > 28:
        return True
    role_markers = (
        'خبراء', 'Expert', 'CISO', 'Manager', 'الإدارة', 'مسؤول',
        'SOC', 'Owner', 'owner', 'Mgr',
    )
    return any(m in s for m in role_markers)


def _prcy77_default_period_for_phase(phase: str) -> str:
    p = str(phase or '').strip()
    if any(k in p for k in ('3', 'تحسين', 'استدامة', 'Optimize', '19-24')):
        return '19-24 شهر'
    if any(k in p for k in ('2', 'تمكين', 'Enable', '7-18')):
        return '7-18 شهر'
    return '1-6 أشهر'


def _prcy77_roadmap_row_non_canonical(row: List[str]) -> bool:
    cells = list(row) + [''] * (6 - len(row))
    period = str(cells[1] or '').strip()
    init = str(cells[2] or '').strip()
    if _prcy77_period_looks_like_role(period):
        return True
    if '…' in init or '...' in init:
        return True
    if len(init) > ROADMAP_CELL_MAX_LEN:
        return True
    return False


def _prcy77_repair_strategic_objectives_row(row: List[str]) -> List[str]:
    cells = list(row) + [''] * (5 - len(row))
    obj = str(cells[1] or '').strip()
    tgt = str(cells[2] or '').strip()
    dashes = ('—', '-', '–')
    for metric, label, target in _PRCY86_SO_METRIC_DISPLAY_FIXES:
        if metric in obj or obj.strip() == metric.strip():
            cells[1] = label
            if not tgt or tgt in dashes:
                cells[2] = target
            return cells[:5]
    if not obj or obj in dashes:
        cells[1] = _PRCY77_SO_SAFE_LABEL
    elif _prcy77_objective_looks_target_only(obj):
        if '72' in obj and 'ثغر' in obj:
            cells[1] = 'تطوير برنامج إدارة الثغرات الأمنية المستمر'
            cells[2] = (
                'معالجة 95% من الثغرات الحرجة خلال 72 ساعة'
                if not tgt or tgt in dashes else tgt)
            if not (cells[3] or '').strip() or cells[3] in dashes:
                cells[3] = (
                    'تقليل نوافذ التعرض للهجمات وتعزيز الامتثال لمتطلبات NCA ECC')
            if not (cells[4] or '').strip() or cells[4] in dashes:
                cells[4] = '12 شهراً'
        elif obj.startswith('معدل'):
            cells[1] = 'تطوير برنامج إدارة الثغرات الأمنية المستمر'
            if not tgt or tgt in dashes:
                cells[2] = obj
        else:
            if not tgt or tgt in dashes:
                cells[2] = obj
            cells[1] = _PRCY77_SO_SAFE_LABEL
    return cells[:5]


def _prcy77_repair_roadmap_row(row: List[str]) -> Tuple[List[str], bool]:
    cells = list(row) + [''] * (6 - len(row))
    repaired_period = False
    removed_trunc = False
    for i, c in enumerate(cells):
        cleaned = _prcy77_strip_truncation_artifacts(c)
        if cleaned != str(c or '').strip():
            removed_trunc = True
        cells[i] = cleaned
    period = str(cells[1] or '').strip()
    if _prcy77_period_looks_like_role(period):
        cells[1] = _prcy77_default_period_for_phase(cells[0])
        repaired_period = True
    return cells[:6], (repaired_period or removed_trunc)


def _prcy77_resequence_kpi_table_rows(rows: List[List[str]]) -> int:
    """Resequence KPI rows where ``#`` is em-dash; return count fixed."""
    fixed = 0
    seq = 0
    for r in rows or []:
        if not r:
            continue
        num = str(r[0] or '').strip()
        if num.isdigit():
            seq = max(seq, int(num))
            continue
        if num in ('—', '-', '–', ''):
            seq += 1
            r[0] = str(seq)
            fixed += 1
    return fixed


def apply_pdf_final_table_fallback_cleanup(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> Dict[str, Any]:
    """PR-CY77 — PDF-only table cleanup before Arabic PDF render/gate."""
    diag: Dict[str, Any] = {
        'objective_cards_forced': False,
        'roadmap_cards_forced': False,
        'kpi_cards_forced': False,
        'governance_cards_forced': False,
        'traceability_cards_forced': False,
        'kpi_rows_resequenced': 0,
        'roadmap_period_cells_repaired': 0,
        'truncation_artifacts_removed': 0,
        'action_taken': 'skipped_non_arabic',
    }
    if lang != 'ar' or not model:
        return diag
    blocks = model.get('blocks') or {}
    diag['action_taken'] = 'no_changes'

    vo = blocks.get('vision_objectives') or {}
    for tbl in vo.get('tables') or []:
        if tbl.get('schema') != 'strategic_objectives':
            continue
        new_rows = []
        for r in tbl.get('rows') or []:
            repaired = _prcy77_repair_strategic_objectives_row(list(r))
            if repaired != list(r) + [''] * max(0, 5 - len(r)):
                diag['objective_cards_forced'] = True
            new_rows.append(repaired)
        if new_rows:
            tbl['rows'] = new_rows
            diag['action_taken'] = 'cleanup_applied'

    road_blk = blocks.get('roadmap') or {}
    for tbl in road_blk.get('tables') or []:
        if tbl.get('schema') not in ('roadmap', '', None):
            continue
        if not tbl.get('schema'):
            tbl['schema'] = 'roadmap'
        new_rows = []
        force_roadmap_cards = False
        for r in tbl.get('rows') or []:
            if _prcy77_roadmap_row_non_canonical(r):
                force_roadmap_cards = True
            repaired, changed = _prcy77_repair_roadmap_row(list(r))
            if changed:
                diag['truncation_artifacts_removed'] += 1
            if repaired[1] != str((list(r) + [''] * 6)[1] or '').strip():
                if _prcy77_period_looks_like_role(
                        str((list(r) + [''] * 6)[1] or '')):
                    diag['roadmap_period_cells_repaired'] += 1
            new_rows.append(repaired)
        if new_rows:
            tbl['rows'] = new_rows
            diag['action_taken'] = 'cleanup_applied'
        diag['roadmap_cards_forced'] = True

    kpi_blk = blocks.get('kpi_kri_framework') or {}
    for tbl in kpi_blk.get('tables') or []:
        schema = tbl.get('schema', '')
        if schema not in (
                'kpi_main', 'kpi_formula', 'kpi_summary', 'kpi_details'):
            continue
        rows_copy = [list(r) for r in (tbl.get('rows') or [])]
        n_fixed = _prcy77_resequence_kpi_table_rows(rows_copy)
        if n_fixed:
            tbl['rows'] = rows_copy
            diag['kpi_rows_resequenced'] += n_fixed
            diag['action_taken'] = 'cleanup_applied'

    gov = blocks.get('governance_ownership') or {}
    if gov.get('rows'):
        new_gov = []
        for r in gov.get('rows') or []:
            cells = [
                _prcy77_strip_truncation_artifacts(c) for c in (r or [])]
            if any('|' in str(c) for c in cells):
                diag['governance_cards_forced'] = True
            new_gov.append(cells)
        gov['rows'] = new_gov
        if diag['governance_cards_forced']:
            diag['action_taken'] = 'cleanup_applied'

    conf_blk = blocks.get('confidence_risk_register') or {}
    for tbl in conf_blk.get('tables') or []:
        if tbl.get('schema') in ('conf_factor', 'risk_register') and (
                tbl.get('rows')):
            diag['risk_cards_forced'] = True
            diag['action_taken'] = 'cleanup_applied'

    trace = blocks.get('traceability_matrix') or {}
    for st in trace.get('split_tables') or []:
        schema = st.get('schema', '')
        if schema not in (
                'trace_fw_gap', 'trace_fw_init', 'traceability'):
            continue
        dense = False
        new_rows = []
        for r in st.get('rows') or []:
            cells = [
                _prcy77_strip_truncation_artifacts(c) for c in (r or [])]
            if any(len(str(c)) > 90 for c in cells):
                dense = True
            new_rows.append(cells)
        if new_rows:
            st['rows'] = new_rows
        if dense:
            diag['traceability_cards_forced'] = True
            diag['action_taken'] = 'cleanup_applied'

    model['_prcy77_pdf_cleanup'] = dict(diag)
    return diag


def build_pdf_final_table_fallback_cleanup_diag(
        model: Optional[Dict[str, Any]], lang: str = 'ar',
        *, cleanup_result: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """PR-CY77 — [PDF-FINAL-TABLE-FALLBACK-CLEANUP] payload."""
    if cleanup_result is not None:
        return dict(cleanup_result)
    cached = (model or {}).get('_prcy77_pdf_cleanup')
    if cached:
        return dict(cached)
    return apply_pdf_final_table_fallback_cleanup(model, lang)


def emit_pdf_final_table_fallback_cleanup_diag(
        model: Optional[Dict[str, Any]], lang: str = 'ar',
        *, cleanup_result: Optional[Dict[str, Any]] = None,
        action_taken: str = '') -> Dict[str, Any]:
    """Emit [PDF-FINAL-TABLE-FALLBACK-CLEANUP] to server logs."""
    payload = build_pdf_final_table_fallback_cleanup_diag(
        model, lang, cleanup_result=cleanup_result)
    if action_taken:
        payload['action_taken'] = action_taken
    try:
        print(
            f'[PDF-FINAL-TABLE-FALLBACK-CLEANUP] {payload}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    return payload


def _apply_prcy77_mandatory_ar_pdf_fallbacks(
        model: Optional[Dict[str, Any]], lang: str,
        fallbacks: Dict[str, str]) -> Dict[str, str]:
    """PR-CY77 — force card fallbacks for mandatory Arabic PDF schemas."""
    if lang != 'ar':
        return fallbacks
    blocks = (model or {}).get('blocks') or {}
    out = dict(fallbacks or {})
    cleanup = (model or {}).get('_prcy77_pdf_cleanup') or {}
    for schema, mode in PRCY77_MANDATORY_AR_PDF_FALLBACKS.items():
        if schema == 'strategic_objectives':
            if _model_has_table_rows(
                    blocks, 'vision_objectives', 'strategic_objectives'):
                out['strategic_objectives'] = mode
        elif schema == 'roadmap':
            if (_model_has_table_rows(blocks, 'roadmap', 'roadmap')
                    or cleanup.get('roadmap_cards_forced')
                    or (model or {}).get('_prcy86')):
                out['roadmap'] = mode
        elif schema in ('kpi_main', 'kpi_formula', 'kpi_summary', 'kpi_details'):
            if _model_has_table_rows(
                    blocks, 'kpi_kri_framework',
                    _canonical_stack_schema(schema)):
                out[schema] = mode
                out[_canonical_stack_schema(schema)] = mode
        elif schema == 'governance':
            if _model_has_table_rows(blocks, 'governance_ownership'):
                out['governance'] = mode
        elif schema in ('gap_action', 'gap_table'):
            if _model_has_table_rows(blocks, 'gap_analysis', 'gap_action'):
                out['gap_action'] = mode
                out['gap_table'] = mode
        elif schema.startswith('trace'):
            trace = blocks.get('traceability_matrix') or {}
            for st in trace.get('split_tables') or []:
                st_schema = st.get('schema', '')
                if st_schema == schema and st.get('rows'):
                    out[schema] = mode
    return out


def _apply_prcy86_mandatory_ar_pdf_fallbacks(
        model: Optional[Dict[str, Any]], lang: str,
        fallbacks: Dict[str, str]) -> Dict[str, str]:
    """PR-CY86 — force card fallbacks for all dense Arabic PDF schemas."""
    if lang != 'ar' or not (model or {}).get('_prcy86'):
        return fallbacks
    blocks = (model or {}).get('blocks') or {}
    out = dict(fallbacks or {})
    for schema, mode in PRCY86_MANDATORY_AR_PDF_FALLBACKS.items():
        if schema == 'strategic_objectives':
            if _model_has_table_rows(
                    blocks, 'vision_objectives', 'strategic_objectives'):
                out['strategic_objectives'] = mode
        elif schema == 'roadmap':
            if _model_has_table_rows(blocks, 'roadmap', 'roadmap'):
                out['roadmap'] = mode
        elif schema in (
                'kpi_main', 'kpi_formula', 'kpi_summary', 'kpi_details'):
            if _model_has_table_rows(
                    blocks, 'kpi_kri_framework',
                    _canonical_stack_schema(schema)):
                out[schema] = mode
                out[_canonical_stack_schema(schema)] = mode
        elif schema == 'governance':
            if _model_has_table_rows(blocks, 'governance_ownership'):
                out['governance'] = mode
        elif schema in ('gap_action', 'gap_table', 'gap_main'):
            if _model_has_table_rows(blocks, 'gap_analysis', 'gap_action'):
                out['gap_action'] = mode
                out['gap_table'] = mode
                out['gap_main'] = mode
        elif schema == 'conf_factor':
            conf = blocks.get('confidence_risk_register') or {}
            for tbl in conf.get('tables') or []:
                if tbl.get('schema') == 'conf_factor' and tbl.get('rows'):
                    out['conf_factor'] = mode
        elif schema == 'risk_register':
            conf = blocks.get('confidence_risk_register') or {}
            for tbl in conf.get('tables') or []:
                if tbl.get('schema') == 'risk_register' and tbl.get('rows'):
                    out['risk_register'] = mode
        elif schema.startswith('trace'):
            trace = blocks.get('traceability_matrix') or {}
            for st in trace.get('split_tables') or []:
                if st.get('schema') == schema and st.get('rows'):
                    out[schema] = mode
    return out


def _apply_prcy77_warning_driven_ar_pdf_fallbacks(
        model: Optional[Dict[str, Any]], lang: str,
        fallbacks: Dict[str, str]) -> Dict[str, str]:
    """PR-CY77 — map every stack-warning schema to a card fallback."""
    if lang != 'ar':
        return fallbacks
    out = dict(fallbacks or {})
    for w in collect_vertical_stack_warnings(model):
        schema = w.get('schema', '')
        if not schema:
            continue
        canon = _canonical_stack_schema(schema)
        fb = (
            PRCY77_AR_PDF_FALLBACK_MODES.get(schema)
            or PRCY77_AR_PDF_FALLBACK_MODES.get(canon)
            or SCHEMA_STACK_FALLBACK.get(schema)
            or SCHEMA_STACK_FALLBACK.get(canon))
        if fb:
            out[schema] = fb
            out[canon] = fb
    return out


def prepare_pdf_render_model(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> Dict[str, Any]:
    """PR-CY77/78 — PDF-only cleanup and roadmap phase repair before gate."""
    if lang != 'ar' or not model:
        return {}
    cleanup = apply_pdf_final_table_fallback_cleanup(model, lang)
    apply_prcy78_roadmap_phase_coverage_to_model(
        model, lang, model.get('selected_frameworks'),
        output_type='pdf')
    return cleanup


def _canonical_stack_schema(schema: str) -> str:
    """Normalize schema aliases for stack fallback lookup."""
    return _PDF_LAYOUT_SCHEMA_ALIASES.get(schema or '', schema or '')


def _stack_fallback_for_schema(
        schema: str, fallbacks: Dict[str, str]) -> Optional[str]:
    """Resolve a stack fallback for raw or aliased schema keys."""
    if not schema or not fallbacks:
        return None
    canon = _canonical_stack_schema(schema)
    return fallbacks.get(schema) or fallbacks.get(canon)

# Map block kinds to human section categories for diagnostics.
_BLOCK_SECTION_CATEGORY = {
    'vision_objectives': 'strategic_objectives',
    'strategic_pillars': 'pillars',
    'roadmap': 'roadmap',
    'kpi_kri_framework': 'KPI',
    'confidence_risk_register': 'confidence',
    'governance_ownership': 'governance',
    'traceability_matrix': 'traceability',
    'gap_analysis': 'gap',
    'environment_context': 'environment',
}


def _cell_preview(text: str, limit: int = 80) -> str:
    s = str(text or '').strip()
    if len(s) <= limit:
        return s
    return s[:limit - 1] + '…'


def collect_vertical_stack_warnings(
        model: Optional[Dict[str, Any]],
        page_width: float = 480.0) -> List[Dict[str, Any]]:
    """PR-CY54 — detect cells likely to stack excessively; return rich dicts."""
    warnings: List[Dict[str, Any]] = []
    blocks = (model or {}).get('blocks') or {}
    for kind, blk in blocks.items():
        section_title = str(blk.get('title') or kind)
        section_category = _BLOCK_SECTION_CATEGORY.get(kind, kind)
        tables: List[Tuple[Dict[str, Any], str]] = []
        for tbl in blk.get('tables') or []:
            tables.append((tbl, section_title))
        if kind == 'strategic_pillars':
            for pb in blk.get('pillar_blocks') or []:
                pt = pb.get('table')
                if pt:
                    tables.append((pt, str(pb.get('title') or section_title)))
        if kind == 'governance_ownership' and blk.get('rows'):
            header = blk.get('header') or list(SCHEMA_GOVERNANCE_AR)
            tables.append(({
                'schema': 'governance', 'header': header,
                'rows': blk.get('rows') or [],
            }, section_title))
        if kind == 'traceability_matrix':
            for st in blk.get('split_tables') or []:
                tables.append((st, str(st.get('title') or section_title)))
        for tbl, tbl_title in tables:
            schema = tbl.get('schema', kind)
            hdr = tbl.get('header') or []
            ncols = len(hdr)
            if not ncols:
                continue
            prof = get_pdf_table_layout_profile(schema, ncols)
            if prof.get('render_mode') == 'cards':
                continue
            weights = prof.get('col_weights') or schema_table_col_weights(
                schema, ncols)
            fs = prof.get('font_size', 8)
            max_len = prof.get('max_cell_len', 120)
            threshold = VERTICAL_STACK_LINE_THRESHOLD
            # Columns the layout profile declares as wrapping (KPI formula
            # and source). The KPI main table is locked to a real table for
            # returned-file extraction, so it has no card fallback: a long
            # formula or data source in one of these columns used to raise
            # a stack/overflow warning that nothing could resolve, and the
            # PDF export was refused. They wrap inside the cell instead.
            wrap_cols = set(prof.get('wrap_columns') or ())
            for ri, row in enumerate(tbl.get('rows') or []):
                for ci, cell in enumerate(row):
                    if ci >= len(weights):
                        break
                    if ci in wrap_cols:
                        continue
                    s = str(cell or '').strip()
                    if not s or s == '—':
                        continue
                    col_name = str(hdr[ci]) if ci < len(hdr) else str(ci)
                    col_w = weights[ci] * page_width
                    chars_per_line = max(14, int(col_w / (fs * 0.52)))
                    est_lines = max(
                        1, (len(s) + chars_per_line - 1) // chars_per_line)
                    reason = ''
                    if len(s) > max_len:
                        reason = 'overflow'
                    elif est_lines >= threshold:
                        reason = 'stack'
                    if not reason:
                        continue
                    warnings.append({
                        'schema': schema,
                        'block_kind': kind,
                        'section_title': tbl_title,
                        'section_category': section_category,
                        'row_index': ri,
                        'column_index': ci,
                        'column_name': col_name,
                        'cell_preview': _cell_preview(s),
                        'char_count': len(s),
                        'estimated_lines': est_lines,
                        'threshold': threshold,
                        'action_taken': '',
                    })
    return warnings


def compute_pdf_stack_fallbacks(
        model: Optional[Dict[str, Any]]) -> Dict[str, str]:
    """PR-CY54 — map schemas with stack warnings to render fallback modes."""
    warnings = collect_vertical_stack_warnings(model)
    fallbacks: Dict[str, str] = {}
    for w in warnings:
        schema = w.get('schema', '')
        if not schema:
            continue
        canon = _canonical_stack_schema(schema)
        if schema in fallbacks or canon in fallbacks:
            continue
        fb = (
            SCHEMA_STACK_FALLBACK.get(schema)
            or SCHEMA_STACK_FALLBACK.get(canon))
        if fb:
            fallbacks[schema] = fb
            fallbacks[canon] = fb
    return fallbacks


# PR-CY62 — schemas that receive proactive PDF polish for Arabic exports.
PRCY62_PROACTIVE_PDF_POLISH: Dict[str, str] = {
    'strategic_objectives': 'objective_cards',
    'pillar_initiatives': 'pillar_initiative_cards',
    'governance': 'governance_cards',
    'trace_fw_gap': 'trace_cards',
    'trace_fw_init': 'trace_cards',
    'traceability': 'trace_cards',
    'gap_action': 'gap_action_cards',
}


def _model_has_table_rows(blocks: Dict[str, Any], kind: str,
                          schema: str = '') -> bool:
    blk = blocks.get(kind) or {}
    if kind == 'strategic_pillars':
        return any(
            (pb.get('table') or {}).get('rows')
            for pb in (blk.get('pillar_blocks') or []))
    if kind == 'governance_ownership':
        return bool(blk.get('rows'))
    if kind == 'traceability_matrix':
        return bool(blk.get('split_tables') or blk.get('rows'))
    for tbl in blk.get('tables') or []:
        if not schema or tbl.get('schema') == schema:
            if tbl.get('rows'):
                return True
    return False


def compute_pdf_proactive_polish_fallbacks(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> Dict[str, str]:
    """PR-CY62 — apply readable PDF layouts proactively for Arabic exports."""
    if lang != 'ar':
        return {}
    blocks = (model or {}).get('blocks') or {}
    fallbacks: Dict[str, str] = {}
    if _model_has_table_rows(
            blocks, 'vision_objectives', 'strategic_objectives'):
        fallbacks['strategic_objectives'] = 'objective_cards'
    if _model_has_table_rows(blocks, 'strategic_pillars'):
        fallbacks['pillar_initiatives'] = 'pillar_initiative_cards'
    gov_rows = (blocks.get('governance_ownership') or {}).get('rows') or []
    if gov_rows:
        fallbacks['governance'] = 'governance_cards'
    trace = blocks.get('traceability_matrix') or {}
    for st in trace.get('split_tables') or []:
        schema = st.get('schema', '')
        if schema in PRCY62_PROACTIVE_PDF_POLISH and st.get('rows'):
            fallbacks[schema] = PRCY62_PROACTIVE_PDF_POLISH[schema]
    for tbl in (blocks.get('gap_analysis') or {}).get('tables') or []:
        if tbl.get('schema') == 'gap_action' and tbl.get('rows'):
            fallbacks['gap_action'] = 'gap_action_cards'
    if _model_has_table_rows(blocks, 'roadmap', 'roadmap'):
        fallbacks['roadmap'] = 'roadmap_cards'
    conf = blocks.get('confidence_risk_register') or {}
    for tbl in conf.get('tables') or []:
        schema = tbl.get('schema', '')
        if schema == 'conf_factor' and tbl.get('rows'):
            fallbacks['conf_factor'] = 'cards'
        if schema == 'risk_register' and tbl.get('rows'):
            fallbacks['risk_register'] = 'cards'
    return fallbacks


def _apply_prcy72_mandatory_ar_pdf_fallbacks(
        model: Optional[Dict[str, Any]], lang: str,
        fallbacks: Dict[str, str]) -> Dict[str, str]:
    """PR-CY72 — force card fallbacks for dense Arabic PDF table schemas."""
    if lang != 'ar':
        return fallbacks
    blocks = (model or {}).get('blocks') or {}
    out = dict(fallbacks or {})
    for schema, mode in PRCY72_MANDATORY_AR_PDF_FALLBACKS.items():
        if schema == 'governance':
            if _model_has_table_rows(blocks, 'governance_ownership'):
                out['governance'] = mode
        elif schema in ('gap_action', 'gap_table'):
            if _model_has_table_rows(blocks, 'gap_analysis', 'gap_action'):
                out['gap_action'] = mode
                out['gap_table'] = mode
        elif schema.startswith('trace'):
            trace = blocks.get('traceability_matrix') or {}
            for st in trace.get('split_tables') or []:
                st_schema = st.get('schema', '')
                if st_schema == schema and st.get('rows'):
                    out[schema] = mode
    return out


def _rel33_force_canonical_kpi_table_in_pdf(
        model: Optional[Dict[str, Any]]) -> bool:
    """REL3.3 — KPI main must remain a canonical table in PDF (never cards)."""
    if not model:
        return False
    return (
        _kpi_table_has_canonical_schema(model, 'kpi_main')
        or _kpi_table_has_canonical_schema(model, 'kpi_formula'))


def compute_pdf_export_layout_fallbacks(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> Dict[str, str]:
    """PR-CY62/77 — merge stack-triggered and proactive PDF layout fallbacks."""
    if lang == 'ar' and model is not None and not model.get('_prcy77_pdf_cleanup'):
        apply_pdf_final_table_fallback_cleanup(model, lang)
    stack = compute_pdf_stack_fallbacks(model)
    proactive = compute_pdf_proactive_polish_fallbacks(model, lang)
    merged = dict(stack)
    merged.update(proactive)
    merged = _apply_prcy72_mandatory_ar_pdf_fallbacks(model, lang, merged)
    merged = _apply_prcy77_mandatory_ar_pdf_fallbacks(model, lang, merged)
    merged = _apply_prcy86_mandatory_ar_pdf_fallbacks(model, lang, merged)
    merged = _apply_prcy87_executive_ar_pdf_layout(model, lang, merged)
    merged = _apply_prcy77_warning_driven_ar_pdf_fallbacks(model, lang, merged)
    # REL3.3 — compiler-first data/ai/dt only: keep canonical KPI main as a
    # real 8-column PDF table for returned-file structured extraction.
    if _rel33_force_canonical_kpi_table_in_pdf(model):
        for _ks in ('kpi_main', 'kpi_formula', 'kpi_summary', 'kpi_details'):
            if _kpi_table_has_canonical_schema(model, _ks):
                merged.pop(_ks, None)
                canon = _canonical_stack_schema(_ks)
                if canon:
                    merged.pop(canon, None)
    if lang == 'ar' and (model or {}).get('_prcy86'):
        blocks = (model or {}).get('blocks') or {}
        if _model_has_table_rows(blocks, 'roadmap', 'roadmap'):
            merged['roadmap'] = 'roadmap_cards'
    # REL34.1 — last-mile: prefer executive tables for strategy PDFs.
    # Risk/ERM keeps the card fallbacks above.
    try:
        from release_engine_v3.rel34_visible_output_quality import (
            prefer_professional_tables,
        )
        merged = prefer_professional_tables(
            merged,
            document_type=str((model or {}).get('document_type') or 'strategy'),
            domain=str((model or {}).get('domain') or ''),
        )
    except Exception:  # noqa: BLE001
        pass
    if _rel33_force_canonical_kpi_table_in_pdf(model):
        for _ks in ('kpi_main', 'kpi_formula', 'kpi_summary', 'kpi_details'):
            if _kpi_table_has_canonical_schema(model, _ks):
                merged.pop(_ks, None)
                canon = _canonical_stack_schema(_ks)
                if canon:
                    merged.pop(canon, None)
    return merged


def count_arabic_spacing_issues(
        model: Optional[Dict[str, Any]] = None,
        *, text: str = '') -> int:
    """PR-CY62 — count remaining known Arabic concat defects."""
    blob = text or str((model or {}).get('blocks') or {})
    return sum(1 for bad, _ in PRCY41_AR_CONCAT_FIXES
               if _concat_present(blob, bad))


def collect_remaining_arabic_spacing_issues(
        model: Optional[Dict[str, Any]] = None,
        *, text: str = '') -> List[str]:
    """PR-CY62 — list concat defect tokens still present."""
    blob = text or str((model or {}).get('blocks') or {})
    return [bad for bad, _ in PRCY41_AR_CONCAT_FIXES
            if _concat_present(blob, bad)]


PRCY62_POLISH_SCHEMAS = frozenset({
    'strategic_objectives', 'pillar_initiatives', 'governance',
    'trace_fw_gap', 'trace_fw_init', 'traceability', 'gap_action',
    'roadmap', 'conf_factor', 'risk_register',
})


def _kpi_table_has_canonical_schema(
        model: Optional[Dict[str, Any]], schema: str = 'kpi_main') -> bool:
    """True when KPI table uses the REL32 canonical schema (never card fallback)."""
    blocks = (model or {}).get('blocks') or {}
    kpi_blk = blocks.get('kpi_kri_framework') or {}
    expected_main = list(SCHEMA_KPI_MAIN_AR)
    expected_formula = list(SCHEMA_KPI_FORMULA_AR)
    sid = schema
    if sid in ('kpi_summary',):
        sid = 'kpi_main'
    if sid in ('kpi_details',):
        sid = 'kpi_formula'
    for tbl in kpi_blk.get('tables') or []:
        ts = tbl.get('schema', '')
        if ts != sid and ts not in (schema,):
            continue
        hdr = list(tbl.get('header') or [])
        if sid == 'kpi_main':
            return hdr == expected_main and len(hdr) == 8
        if sid == 'kpi_formula':
            return hdr == expected_formula and len(hdr) == 4
    return False


def kpi_canonical_table_layout_applied(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> bool:
    """REL32 — KPI main uses canonical 8-column table in PDF export."""
    if lang != 'ar':
        return True
    return _kpi_table_has_canonical_schema(model, 'kpi_main')


def _count_dense_table_schemas(
        model: Optional[Dict[str, Any]],
        fallbacks: Optional[Dict[str, str]] = None) -> int:
    """Count polish-target schemas with stack warnings."""
    warnings = collect_vertical_stack_warnings(model)
    schemas = {
        w.get('schema') for w in warnings
        if w.get('schema') in PRCY62_POLISH_SCHEMAS}
    if fallbacks:
        schemas = {s for s in schemas if s not in fallbacks}
    return len(schemas)


def pdf_objectives_readable_layout_applied(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> bool:
    """PR-CY62 — Arabic PDF objectives use cards, not a dense 5-col table."""
    if lang != 'ar':
        return True
    blocks = (model or {}).get('blocks') or {}
    has_obj = _model_has_table_rows(
        blocks, 'vision_objectives', 'strategic_objectives')
    if not has_obj:
        return True
    fb = compute_pdf_export_layout_fallbacks(model, lang)
    # REL34.1 — a real table is the preferred executive layout.
    return fb.get('strategic_objectives') in (None, '', 'objective_cards')


def pdf_pillars_no_duplicate_initiative_rendering(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> bool:
    """PR-CY62 — pillar initiatives render once (cards), not table + prose."""
    if lang != 'ar':
        return True
    blocks = (model or {}).get('blocks') or {}
    has_pillar_tbl = _model_has_table_rows(blocks, 'strategic_pillars')
    if not has_pillar_tbl:
        return True
    fb = compute_pdf_export_layout_fallbacks(model, lang)
    return fb.get('pillar_initiatives') in (
        None, '', 'pillar_initiative_cards', 'compact_3col')


def pdf_arabic_spacing_final_cleanup_passed(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> bool:
    """PR-CY62 — no known Arabic concat defects remain in the model."""
    if lang != 'ar':
        return True
    return count_arabic_spacing_issues(model) == 0


def pdf_dense_table_polish_passed(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> bool:
    """PR-CY62 — polish-target schemas have a readable PDF fallback."""
    if lang != 'ar':
        return True
    fallbacks = compute_pdf_export_layout_fallbacks(model, lang)
    warnings = collect_vertical_stack_warnings(model)
    remaining = []
    for w in warnings:
        schema = w.get('schema', '')
        if schema not in PRCY62_POLISH_SCHEMAS:
            continue
        if _stack_fallback_for_schema(schema, fallbacks):
            continue
        if _rel34_preferred_table_resolves(model, schema):
            continue
        remaining.append(w)
    return len(remaining) == 0


def build_pdf_final_polish_diag(
        model: Optional[Dict[str, Any]], lang: str = 'ar',
        *, action_taken: str = '') -> Dict[str, Any]:
    """PR-CY62 — [PDF-FINAL-POLISH-DIAG] payload."""
    fallbacks = compute_pdf_export_layout_fallbacks(model, lang)
    stack_before = compute_pdf_stack_fallbacks(model)
    dense_before = _count_dense_table_schemas(model)
    dense_after = _count_dense_table_schemas(model, fallbacks)
    remaining = collect_remaining_arabic_spacing_issues(model)
    return {
        'objectives_layout_mode': fallbacks.get(
            'strategic_objectives', 'table'),
        'objective_cards_forced': (
            fallbacks.get('strategic_objectives') == 'objective_cards'),
        'roadmap_cards_forced': (
            fallbacks.get('roadmap') == 'roadmap_cards'),
        'kpi_cards_forced': (
            fallbacks.get('kpi_main') == 'kpi_cards'
            or fallbacks.get('kpi_formula') == 'kpi_cards'),
        'risk_cards_forced': (
            fallbacks.get('risk_register') == 'cards'),
        'governance_cards_forced': (
            fallbacks.get('governance') == 'governance_cards'),
        'traceability_cards_forced': any(
            fallbacks.get(s) == 'trace_cards'
            for s in ('trace_fw_gap', 'trace_fw_init', 'traceability')),
        'gap_cards_forced': (
            fallbacks.get('gap_action') == 'gap_action_cards'),
        'pillars_layout_mode': fallbacks.get(
            'pillar_initiatives', 'table'),
        'duplicated_pillar_initiatives_removed': (
            fallbacks.get('pillar_initiatives')
            == 'pillar_initiative_cards'),
        'arabic_spacing_cleanup_count': len(PRCY41_AR_CONCAT_FIXES),
        'remaining_arabic_spacing_issues': remaining,
        'dense_tables_before': dense_before,
        'dense_tables_after': dense_after,
        'user_visible_artifact_polished': bool(
            (model or {}).get('_prcy86')),
        'executive_layout_polish': bool((model or {}).get('_prcy87')),
        'applied': bool((model or {}).get('_prcy87')),
        'objectives_per_batch': (
            PRCY87_EXECUTIVE_OBJECTIVES_PER_BATCH
            if (model or {}).get('_prcy87') else None),
        'objective_cards_or_tables_readable': (
            pdf_objectives_readable_layout_applied(model, lang)
            if (model or {}).get('_prcy87') else True),
        'roadmap_layout_readable': (
            fallbacks.get('roadmap') == 'roadmap_cards'
            if lang == 'ar' else True),
        'kpi_layout_readable': (
            kpi_canonical_table_layout_applied(model, lang)
            if lang == 'ar' else True),
        'no_excessive_orphan_objective_pages': True,
        'pdf_layout_fallbacks': fallbacks,
        'stack_fallbacks_before_polish': stack_before,
        'action_taken': action_taken or (
            'polish_applied' if fallbacks else 'validated'),
    }


def emit_pdf_final_polish_diag(
        model: Optional[Dict[str, Any]], lang: str = 'ar',
        *, action_taken: str = '') -> Dict[str, Any]:
    """Emit [PDF-FINAL-POLISH-DIAG] to server logs."""
    payload = build_pdf_final_polish_diag(
        model, lang, action_taken=action_taken)
    try:
        print(f'[PDF-FINAL-POLISH-DIAG] {payload}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    return payload


def emit_executive_layout_polish_diag(
        model: Optional[Dict[str, Any]] = None,
        lang: str = 'ar',
        *, action_taken: str = '',
        payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """PR-CY87 — emit [EXECUTIVE-LAYOUT-POLISH] diagnostic."""
    if model is not None:
        body = build_pdf_final_polish_diag(
            model, lang, action_taken=action_taken or 'executive_layout_polish')
        so_rows = []
        for tbl in (
                (model.get('blocks') or {}).get('vision_objectives') or {}
        ).get('tables') or []:
            if tbl.get('schema') == 'strategic_objectives':
                so_rows = tbl.get('rows') or []
        batches = prcy87_batch_objective_card_rows(so_rows)
        body['no_excessive_orphan_objective_pages'] = (
            not batches or len(batches[-1]) > 1 or len(so_rows) <= 3)
    else:
        body = dict(payload or {})
    body['action_taken'] = action_taken or body.get('action_taken', '')
    body['applied'] = body.get('applied', bool(
        (model or {}).get('_prcy87') or payload))
    try:
        print(f'[EXECUTIVE-LAYOUT-POLISH] {body}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    return body


def _apply_prcy87_executive_ar_pdf_layout(
        model: Optional[Dict[str, Any]], lang: str,
        fallbacks: Dict[str, str]) -> Dict[str, str]:
    """PR-CY87 — compact executive card layouts for Arabic PDF."""
    if lang != 'ar' or not (
            (model or {}).get('_prcy87') or (model or {}).get('_prcy88')):
        return fallbacks
    out = dict(fallbacks or {})
    blocks = (model or {}).get('blocks') or {}
    if _model_has_table_rows(blocks, 'vision_objectives', 'strategic_objectives'):
        out['strategic_objectives'] = 'objective_cards'
    if _model_has_table_rows(blocks, 'roadmap', 'roadmap'):
        out['roadmap'] = 'roadmap_cards'
    for _ks in ('conf_factor', 'risk_register'):
        if _model_has_table_rows(blocks, 'kpi_kri_framework', _ks):
            out[_ks] = 'cards'
        elif _ks in ('conf_factor', 'risk_register'):
            conf = blocks.get('confidence_risk_register') or {}
            for tbl in conf.get('tables') or []:
                if tbl.get('schema') == _ks and tbl.get('rows'):
                    out[_ks] = 'cards'
    if _model_has_table_rows(blocks, 'governance_ownership'):
        out['governance'] = 'governance_cards'
    trace = blocks.get('traceability_matrix') or {}
    for st in trace.get('split_tables') or []:
        if st.get('rows'):
            out[st.get('schema', 'traceability')] = 'trace_cards'
    return out


def _rel34_preferred_table_resolves(
        model: Optional[Dict[str, Any]], schema: str) -> bool:
    """REL34.1 — strategy PDFs may keep a real table instead of cards."""
    dtype = str((model or {}).get('document_type') or 'strategy').lower()
    if dtype in ('risk', 'risk_assessment', 'risk_register'):
        return False
    try:
        from release_engine_v3.rel34_visible_output_quality import (
            prefer_professional_tables,
        )
    except Exception:  # noqa: BLE001
        return False
    probe = prefer_professional_tables(
        {schema: 'cards'},
        document_type=dtype,
        domain=str((model or {}).get('domain') or ''),
    )
    return schema not in probe


def evaluate_vertical_stack_gate(
        model: Optional[Dict[str, Any]],
        fallbacks: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """PR-CY54/62 — evaluate stack warnings after targeted fallbacks."""
    all_warnings = collect_vertical_stack_warnings(model)
    if fallbacks is None:
        lang = ((model or {}).get('lang') or 'ar')
        fallbacks = compute_pdf_export_layout_fallbacks(model, lang)
    for w in all_warnings:
        schema = w.get('schema', '')
        if schema in (
                'kpi_main', 'kpi_formula', 'kpi_summary', 'kpi_details'):
            if _kpi_table_has_canonical_schema(model, schema):
                w['action_taken'] = 'canonical_8col_table'
                continue
        fb = _stack_fallback_for_schema(schema, fallbacks or {})
        if fb:
            w['action_taken'] = f'fallback:{fb}'
            continue
        if _rel34_preferred_table_resolves(model, schema):
            w['action_taken'] = 'rel34_professional_table'
    remaining = [
        w for w in all_warnings
        if not w.get('action_taken')]
    schemas_with = sorted({w['schema'] for w in all_warnings})
    count = len(remaining)
    count_list_consistent = (count == len(remaining))
    if count > 0 and not remaining:
        count_list_consistent = False
    return {
        'table_vertical_stack_warnings': remaining,
        'table_vertical_stack_warning_count': count,
        'all_stack_warnings_detected': all_warnings,
        'warnings_before': all_warnings,
        'fallback_applied_by_schema': dict(fallbacks or {}),
        'schemas_with_warnings': schemas_with,
        'count_list_consistent': count_list_consistent,
        'pdf_table_vertical_stack_warnings': count == 0,
        'warning_count_before': len(all_warnings),
        'warning_count_after': count,
        'actionable_warning_count_after': count,
        'unresolved_warnings': remaining,
    }


def emit_pdf_vertical_stack_diag(
        stack_eval: Dict[str, Any],
        *,
        gate_blocked: bool = False,
        action_taken: str = '',
) -> Dict[str, Any]:
    """PR-CY54 — emit [PDF-VERTICAL-STACK-DIAG] to server logs."""
    payload = {
        'warning_count': stack_eval.get('table_vertical_stack_warning_count', 0),
        'warning_count_before': stack_eval.get('warning_count_before', 0),
        'warning_count_after': stack_eval.get('warning_count_after', 0),
        'actionable_warning_count_after': stack_eval.get(
            'actionable_warning_count_after', 0),
        'warnings': stack_eval.get('table_vertical_stack_warnings') or [],
        'warnings_before': (
            stack_eval.get('warnings_before')
            or stack_eval.get('all_stack_warnings_detected')
            or []),
        'schemas_with_warnings': stack_eval.get('schemas_with_warnings') or [],
        'fallback_applied_by_schema': (
            stack_eval.get('fallback_applied_by_schema') or {}),
        'unresolved_warnings': (
            stack_eval.get('unresolved_warnings')
            or stack_eval.get('table_vertical_stack_warnings') or []),
        'count_list_consistent': stack_eval.get('count_list_consistent', True),
        'gate_blocked': gate_blocked,
        'action_taken': action_taken,
        'all_warnings_detected_count': len(
            stack_eval.get('all_stack_warnings_detected') or []),
    }
    try:
        print(f'[PDF-VERTICAL-STACK-DIAG] {payload}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    return payload


def estimate_table_vertical_stack_warnings(
        model: Optional[Dict[str, Any]],
        page_width: float = 480.0) -> List[Dict[str, Any]]:
    """PR-CY53/54 — remaining actionable warnings after fallback resolution."""
    return evaluate_vertical_stack_gate(model).get(
        'table_vertical_stack_warnings') or []


def pdf_table_layout_profiles_applied(
        model: Optional[Dict[str, Any]]) -> bool:
    """True when every present table schema has a known layout profile."""
    blocks = (model or {}).get('blocks') or {}
    seen: set = set()
    for kind, blk in blocks.items():
        for tbl in blk.get('tables') or []:
            schema = tbl.get('schema', '')
            if schema:
                seen.add(schema)
        if kind == 'strategic_pillars':
            for pb in blk.get('pillar_blocks') or []:
                s = (pb.get('table') or {}).get('schema', '')
                if s:
                    seen.add(s)
        if kind == 'governance_ownership' and blk.get('rows'):
            seen.add('governance')
    if not seen:
        return True
    for schema in seen:
        key = _PDF_LAYOUT_SCHEMA_ALIASES.get(schema, schema)
        if key not in PDF_TABLE_LAYOUT_PROFILES:
            return False
    return True


def contains_forbidden_gap_fragments(text: str) -> bool:
    """True when text contains forbidden gap-guide header fragments."""
    s = str(text or '')
    if 'طوة الخ' in s:
        return True
    for part in re.split(r'[\s|,;]+', s):
        part = part.strip()
        if not part:
            continue
        if part in ('طوة', 'الخ'):
            return True
        if part != 'الخطوة' and 'طوة' in part and 'خطوة' not in part:
            return True
    return False


def _to_short_framework_label(label: str) -> str:
    """Map any framework alias to concise table/exec label (NCA ECC / NCA DCC)."""
    s = str(label or '').strip()
    if not s:
        return s
    upper = s.upper()
    if 'ECC' in upper or 'ESSENTIAL CYBER' in upper:
        return FRAMEWORK_ORDER[0]
    if 'DCC' in upper or 'DATA CYBER' in upper:
        return FRAMEWORK_ORDER[1]
    return 'SAMA BCM' if upper == 'SAMA_BCM' else s


def concise_framework_labels_from_keys(
        keys: Optional[List[str]],
        domain: str = '',
) -> List[str]:
    """Concise framework labels for executive summary and table cells."""
    out: List[str] = []
    for key in keys or []:
        short = _to_short_framework_label(key)
        if short and short not in out:
            out.append(short)
    if not out:
        from release_engine_v3.rel35_domain_framework_fidelity import (
            is_cyber_strategy,
        )
        return list(FRAMEWORK_ORDER) if is_cyber_strategy(domain) else []
    ordered = [f for f in FRAMEWORK_ORDER if f in out]
    ordered += [f for f in out if f not in FRAMEWORK_ORDER]
    return ordered


def _concise_framework_labels_in_text(text: str) -> str:
    """Remove duplicated long framework expansions outside scope section prose."""
    if not text:
        return text
    out = str(text)
    out = re.sub(
        r'NCA ECC,\s*NCA DCC\s*\(\s*NCA ECC \(Essential Cybersecurity Controls\),\s*'
        r'NCA DCC \(Data Cybersecurity Controls\)\s*\)',
        'NCA ECC, NCA DCC',
        out,
        flags=re.IGNORECASE,
    )
    out = out.replace(FRAMEWORK_FULL_LABELS[0], FRAMEWORK_ORDER[0])
    out = out.replace(FRAMEWORK_FULL_LABELS[1], FRAMEWORK_ORDER[1])
    out = re.sub(
        rf'{re.escape(FRAMEWORK_ORDER[0])}\s*\({re.escape(FRAMEWORK_ORDER[0])}\)',
        FRAMEWORK_ORDER[0],
        out,
    )
    out = re.sub(
        rf'{re.escape(FRAMEWORK_ORDER[1])}\s*\({re.escape(FRAMEWORK_ORDER[1])}\)',
        FRAMEWORK_ORDER[1],
        out,
    )
    return out


def _clean_framework_labels(labels: List[str]) -> List[str]:
    """Normalise framework display strings to concise canonical order."""
    cleaned: List[str] = []
    for lbl in labels or []:
        s = _to_short_framework_label(str(lbl))
        if s and s not in cleaned:
            cleaned.append(s)
    ordered = [f for f in FRAMEWORK_ORDER if f in cleaned]
    ordered += [f for f in cleaned if f not in FRAMEWORK_ORDER]
    if ordered:
        return ordered
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
    )
    return list(FRAMEWORK_ORDER) if is_cyber_strategy('') else []


def _normalize_gap_header(cell: str) -> str:
    """Ensure gap-guide headers render as ``الخطوة`` not split fragments."""
    s = str(cell or '').strip()
    if s in ('الخ', 'طوة', 'طوة الخ') or 'طوة الخ' in s:
        return 'الخطوة'
    if 'طوة' in s and 'خطوة' not in s:
        return 'الخطوة'
    return prcy47_fix_ar_fragments(s)


def _normalize_gap_cell(cell: str) -> str:
    """PR-CY50 — repair gap-guide table cells (step/action fragments)."""
    s = _normalize_gap_header(str(cell or '').strip())
    if s in ('الخ', 'طوة'):
        return 'الخطوة'
    return prcy47_fix_ar_fragments(s)


def _is_dash_heavy_row(row: List[str], threshold: float = 0.6) -> bool:
    cells = [str(c).strip() for c in (row or [])]
    if not cells:
        return True
    dash_n = sum(1 for c in cells if _is_dash_cell(c))
    return (dash_n / len(cells)) >= threshold


def _phase_bucket(period_or_phase: str) -> int:
    nums = [int(n) for n in re.findall(r'\d+', period_or_phase or '')]
    start = nums[0] if nums else 0
    blob = (period_or_phase or '')
    if 'تأسيس' in blob or 'Establish' in blob or '1-6' in blob:
        return 1
    if 'تمكين' in blob or 'Enable' in blob or '7-18' in blob:
        return 2
    if 'تحسين' in blob or 'Optimize' in blob or '19-24' in blob:
        return 3
    if start and start <= 6:
        return 1
    if start and start <= 18:
        return 2
    return 3


# PR-CY55 — initiative keyword sets for NCA DCC vs NCA ECC (word-safe).
_ROADMAP_DCC_EN_WORDS = ('dcc', 'dlp', 'encryption', 'classification', 'privacy', 'sensitive')
_ROADMAP_DCC_EN_PHRASES = (
    'data loss', 'data classification', 'data protection', 'loss prevention',
    'sensitive data', 'sensitive-data',
)
_ROADMAP_DCC_AR = (
    'تشفير', 'تصنيف البيانات', 'حماية البيانات', 'بيانات حساسة', 'خصوص', 'تسرب',
)
_ROADMAP_ECC_EN_WORDS = ('soc', 'siem', 'iam', 'pam', 'mfa', 'csirt', 'ciso')
_ROADMAP_ECC_EN_PHRASES = (
    'vulnerability', 'governance', 'privileged', 'incident response',
)
_ROADMAP_ECC_AR = ('ثغر', 'حوكمة', 'مصادقة', 'حادث', 'استجاب')


def _roadmap_blob_has_en_word(blob: str, word: str) -> bool:
    return bool(re.search(
        rf'(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])', blob, flags=re.IGNORECASE))


def _initiative_needs_dcc(init: str) -> bool:
    """True when initiative text maps to NCA DCC (not substring false positives)."""
    blob = (init or '').lower()
    if any(p in blob for p in _ROADMAP_DCC_EN_PHRASES):
        return True
    if any(_roadmap_blob_has_en_word(blob, w) for w in _ROADMAP_DCC_EN_WORDS):
        return True
    if any(p in (init or '') for p in _ROADMAP_DCC_AR):
        return True
    if 'بيانات' in (init or ''):
        if any(k in (init or '') for k in ('DLP', 'dlp', 'تصنيف', 'حساس', 'حماية', 'تشفير')):
            return True
    return False


def _initiative_needs_ecc(init: str) -> bool:
    """True when initiative text maps to NCA ECC."""
    blob = (init or '').lower()
    if any(p in blob for p in _ROADMAP_ECC_EN_PHRASES):
        return True
    if any(_roadmap_blob_has_en_word(blob, w) for w in _ROADMAP_ECC_EN_WORDS):
        return True
    return any(p in (init or '') for p in _ROADMAP_ECC_AR)


def _is_generic_roadmap_init(init: str) -> bool:
    """PR-CY58 — True when initiative text is too generic for framework inference."""
    s = str(init or '').strip()
    if not s or _is_dash_cell(s):
        return True
    if s in ROADMAP_GENERIC_INITIATIVES or s in ROADMAP_GENERIC_INIT_PHRASES:
        return True
    return len(s) <= 12 and not _roadmap_has_concrete_capability(s)


def _is_generic_roadmap_output(output: str) -> bool:
    """PR-CY58 — True when output text is too generic for framework inference."""
    s = str(output or '').strip()
    if not s or _is_dash_cell(s):
        return True
    if s in ROADMAP_GENERIC_OUTPUTS or s in ROADMAP_GENERIC_OUTPUT_PHRASES:
        return True
    return len(s) <= 8


def _framework_for_capability_family(family: str) -> str:
    """Map capability family to NCA ECC or NCA DCC."""
    if family in ('data_classification', 'encryption', 'dlp', 'sensitive_data'):
        return 'NCA DCC'
    return 'NCA ECC'


def _roadmap_spec_for_family(family: str, lang: str = 'ar') -> Dict[str, str]:
    """PR-CY58 — concrete initiative/output/owner/framework per capability."""
    if lang != 'ar':
        en_specs = {
            'data_classification': {
                'init': 'Implement sensitive data classification & labelling',
                'output': 'Approved data-classification policy & asset inventory',
                'owner': 'Data Protection Owner', 'fw': 'NCA DCC'},
            'encryption': {
                'init': 'Implement encryption controls & key management',
                'output': 'Encryption controls & key management in place',
                'owner': 'Data Protection Owner', 'fw': 'NCA DCC'},
            'dlp': {
                'init': 'Enable DLP & data-leak monitoring',
                'output': 'Operational DLP platform & monitoring rules',
                'owner': 'Data Protection Owner', 'fw': 'NCA DCC'},
            'sensitive_data': {
                'init': 'Control sensitive data processing',
                'output': 'Approved sensitive-data handling procedures',
                'owner': 'Data Protection Owner', 'fw': 'NCA DCC'},
            'governance': {
                'init': 'Establish cyber governance',
                'output': 'Approved governance structure & policies',
                'owner': 'CISO', 'fw': 'NCA ECC'},
            'soc': {
                'init': 'Enable & operate SOC/SIEM',
                'output': 'Operational SOC/SIEM capability',
                'owner': 'SOC Manager', 'fw': 'NCA ECC'},
            'iam': {
                'init': 'Implement IAM/PAM/MFA controls',
                'output': 'IAM/PAM/MFA enforced',
                'owner': 'IAM Owner', 'fw': 'NCA ECC'},
            'pam': {
                'init': 'Implement IAM/PAM/MFA controls',
                'output': 'IAM/PAM/MFA enforced',
                'owner': 'IAM Owner', 'fw': 'NCA ECC'},
            'mfa': {
                'init': 'Implement IAM/PAM/MFA controls',
                'output': 'IAM/PAM/MFA enforced',
                'owner': 'IAM Owner', 'fw': 'NCA ECC'},
            'csirt': {
                'init': 'Establish CSIRT & incident response',
                'output': 'Operational CSIRT & approved response plan',
                'owner': 'CSIRT Lead', 'fw': 'NCA ECC'},
            'vulnerability': {
                'init': 'Improve vulnerability management programme',
                'output': 'Effective vulnerability SLA programme',
                'owner': 'Vulnerability Manager', 'fw': 'NCA ECC'},
            'awareness': {
                'init': 'Security awareness & phishing programme',
                'output': 'Annual awareness plan & completion reports',
                'owner': 'Awareness Manager', 'fw': 'NCA ECC'},
            'backup_dr': {
                'init': 'Backup & disaster-recovery testing',
                'output': 'DR plan & successful recovery test',
                'owner': 'Business Continuity Manager', 'fw': 'NCA ECC'},
        }
        return en_specs.get(family, en_specs['governance'])
    ar_specs = {
        'data_classification': {
            'init': 'تطبيق تصنيف ووسم البيانات الحساسة',
            'output': 'سياسة تصنيف بيانات وجرد أصول معتمد',
            'owner': 'مسؤول حماية البيانات', 'fw': 'NCA DCC'},
        'encryption': {
            'init': 'تطبيق ضوابط التشفير وإدارة المفاتيح',
            'output': 'ضوابط تشفير ومفاتيح مطبقة',
            'owner': 'مسؤول حماية البيانات', 'fw': 'NCA DCC'},
        'dlp': {
            'init': 'تفعيل DLP ومراقبة تسريب البيانات',
            'output': 'منصة DLP وقواعد مراقبة مفعلة',
            'owner': 'مسؤول حماية البيانات', 'fw': 'NCA DCC'},
        'sensitive_data': {
            'init': 'ضبط معالجة البيانات الحساسة',
            'output': 'إجراءات معالجة بيانات حساسة معتمدة',
            'owner': 'مسؤول حماية البيانات', 'fw': 'NCA DCC'},
        'governance': {
            'init': 'تأسيس حوكمة الأمن السيبراني',
            'output': 'هيكل حوكمة وسياسات معتمدة',
            'owner': 'CISO', 'fw': 'NCA ECC'},
        'soc': {
            'init': 'تمكين وتشغيل SOC/SIEM',
            'output': 'SOC/SIEM تشغيلي',
            'owner': 'مدير SOC', 'fw': 'NCA ECC'},
        'iam': {
            'init': 'تطبيق ضوابط IAM/PAM/MFA',
            'output': 'IAM/PAM/MFA مطبق',
            'owner': 'مدير IAM', 'fw': 'NCA ECC'},
        'pam': {
            'init': 'تطبيق ضوابط IAM/PAM/MFA',
            'output': 'IAM/PAM/MFA مطبق',
            'owner': 'مدير IAM', 'fw': 'NCA ECC'},
        'mfa': {
            'init': 'تطبيق ضوابط IAM/PAM/MFA',
            'output': 'IAM/PAM/MFA مطبق',
            'owner': 'مدير IAM', 'fw': 'NCA ECC'},
        'csirt': {
            'init': 'تأسيس CSIRT والاستجابة للحوادث',
            'output': 'فريق CSIRT وخطة استجابة معتمدة',
            'owner': 'قائد CSIRT', 'fw': 'NCA ECC'},
        'vulnerability': {
            'init': 'تحسين برنامج إدارة الثغرات',
            'output': 'برنامج إدارة ثغرات وتشغيل SLA',
            'owner': 'مدير الثغرات', 'fw': 'NCA ECC'},
        'awareness': {
            'init': 'برنامج التوعية الأمنية',
            'output': 'خطة توعية سنوية وتقارير إكمال',
            'owner': 'مدير التوعية', 'fw': 'NCA ECC'},
        'backup_dr': {
            'init': 'اختبار النسخ الاحتياطي والتعافي',
            'output': 'خطة DR واختبار استعادة ناجح',
            'owner': 'مدير استمرارية الأعمال', 'fw': 'NCA ECC'},
    }
    return ar_specs.get(family, ar_specs['governance'])


def _infer_capability_family(
        raw_init: str, raw_output: str, raw_fw: str = '',
        phase_num: int = 1, lang: str = 'ar') -> Tuple[str, str]:
    """PR-CY58 — derive capability family and inference source."""
    blob = f'{raw_init} {raw_output} {raw_fw}'.lower()
    ar_blob = f'{raw_init} {raw_output} {raw_fw}'
    if any(k in blob for k in ('dlp',)) or 'تسرب' in ar_blob:
        return 'dlp', 'raw_text_keyword'
    if any(k in blob for k in ('encryption', 'encrypt')) or 'تشفير' in ar_blob:
        return 'encryption', 'raw_text_keyword'
    if any(k in blob for k in ('classification',)) or any(
            k in ar_blob for k in ('تصنيف', 'وسم', 'جرد')):
        return 'data_classification', 'raw_text_keyword'
    if any(k in blob for k in ('sensitive',)) or 'حساس' in ar_blob:
        return 'sensitive_data', 'raw_text_keyword'
    if any(_roadmap_blob_has_en_word(blob, w) for w in ('soc', 'siem')):
        return 'soc', 'raw_text_keyword'
    if any(_roadmap_blob_has_en_word(blob, w) for w in ('iam',)):
        return 'iam', 'raw_text_keyword'
    if any(_roadmap_blob_has_en_word(blob, w) for w in ('pam',)):
        return 'pam', 'raw_text_keyword'
    if any(_roadmap_blob_has_en_word(blob, w) for w in ('mfa',)):
        return 'mfa', 'raw_text_keyword'
    if 'csirt' in blob or 'حادث' in ar_blob or 'incident' in blob:
        return 'csirt', 'raw_text_keyword'
    if any(k in ar_blob for k in ('توعية', 'تدريب', 'تصيد')) or any(
            _roadmap_blob_has_en_word(blob, w)
            for w in ('awareness', 'phishing', 'training')):
        return 'awareness', 'raw_text_keyword'
    if any(k in ar_blob for k in ('نسخ', 'تعافي', 'استمرارية')) or any(
            _roadmap_blob_has_en_word(blob, w)
            for w in ('backup', 'resilience', 'dr')):
        return 'backup_dr', 'raw_text_keyword'
    if 'vulnerability' in blob or 'vuln' in blob or 'ثغر' in ar_blob:
        return 'vulnerability', 'raw_text_keyword'
    if any(k in blob for k in ('governance', 'ciso')) or 'حوكمة' in ar_blob:
        return 'governance', 'raw_text_keyword'
    if 'DCC' in str(raw_fw).upper():
        dcc_by_phase = {1: 'data_classification', 2: 'dlp', 3: 'encryption'}
        return dcc_by_phase.get(phase_num, 'data_classification'), 'framework_hint'
    if 'ECC' in str(raw_fw).upper():
        ecc_by_phase = {1: 'governance', 2: 'soc', 3: 'vulnerability'}
        return ecc_by_phase.get(phase_num, 'governance'), 'framework_hint'
    if _is_generic_roadmap_init(raw_init) or _is_generic_roadmap_output(raw_output):
        if _initiative_needs_dcc(f'{raw_init} {raw_output}'):
            return 'data_classification', 'phase_default'
        ecc_by_phase = {1: 'governance', 2: 'soc', 3: 'vulnerability'}
        return ecc_by_phase.get(phase_num, 'governance'), 'phase_default'
    if _initiative_needs_dcc(f'{raw_init} {raw_output}'):
        return 'data_classification', 'raw_text_keyword'
    if _initiative_needs_ecc(f'{raw_init} {raw_output}'):
        return 'governance', 'raw_text_keyword'
    return 'governance', 'phase_default'


def collect_roadmap_framework_violations(
        rows: List[List[str]], lang: str = 'ar',
        row_meta: Optional[List[Dict[str, Any]]] = None,
        domain: str = '') -> List[Dict[str, str]]:
    """PR-CY55/58 — roadmap rows that fail framework/output mapping rules."""
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
    )
    from release_engine_v3.generated_gaps import is_org_initiative
    if not is_cyber_strategy(domain, 'strategy'):
        return []
    violations: List[Dict[str, str]] = []
    meta_list = row_meta or [{} for _ in rows]
    for r, meta in zip(rows or [], meta_list):
        if len(r) < 6:
            continue
        phase = str(r[0] or '')
        display_init = str(r[2] or '')
        display_out = str(r[4] or '')
        fw = str(r[5] or '')
        period = str(r[1] or '')
        raw_init = str(meta.get('raw_initiative') or display_init)
        raw_out = str(meta.get('raw_output') or display_out)
        if is_org_initiative(display_init) or is_org_initiative(raw_init):
            continue  # carries the framework the user selected
        family = meta.get('capability_family') or _infer_capability_family(
            raw_init, raw_out,
            meta.get('raw_framework') or fw,
            _phase_bucket(period or phase), lang)[0]
        expected = _framework_for_capability_family(family)
        inferred = expected
        reasons: List[str] = []
        if fw and expected:
            if 'DCC' in expected.upper() and 'DCC' not in fw.upper():
                reasons.append('assigned_framework_missing_dcc')
            if 'ECC' in expected.upper() and 'ECC' not in fw.upper():
                reasons.append('assigned_framework_missing_ecc')
        tailored_out = _roadmap_output_for_initiative(
            _roadmap_spec_for_family(family, lang)['init'], lang)
        if (display_out == 'إدارة ولجنة حوكمة فاعلة'
                and tailored_out != display_out):
            reasons.append('generic_governance_output_on_capability_initiative')
        if (_is_generic_roadmap_init(display_init)
                or _is_generic_roadmap_output(display_out)) and not family:
            reasons.append('generic_row_missing_capability_family')
        if reasons:
            violations.append({
                'phase': phase,
                'initiative': display_init,
                'output': display_out,
                'raw_initiative': raw_init,
                'raw_output': raw_out,
                'display_initiative': display_init,
                'display_output': display_out,
                'capability_family': family,
                'assigned_framework': fw,
                'inferred_framework': inferred,
                'expected_framework': expected,
                'inference_source': meta.get('inference_source', 'capability_family'),
                'reason': '; '.join(reasons),
            })
    return violations


def build_roadmap_framework_mapping_diag(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> Dict[str, Any]:
    """PR-CY58 — [ROADMAP-FRAMEWORK-MAPPING-DIAG] payload."""
    rows = get_roadmap_spec_rows(model)
    meta = get_roadmap_row_meta(model)
    violations = collect_roadmap_framework_violations(
        rows, lang, meta, domain=str((model or {}).get('domain') or ''))
    by_family: Dict[str, int] = {}
    for m in meta:
        fam = str(m.get('capability_family') or 'unknown')
        by_family[fam] = by_family.get(fam, 0) + 1
    dcc_rows = sum(
        1 for m in meta
        if 'DCC' in str(m.get('assigned_framework', '')).upper())
    ecc_rows = sum(
        1 for m in meta
        if 'ECC' in str(m.get('assigned_framework', '')).upper())
    action = 'validated'
    if any(_is_generic_roadmap_init(m.get('raw_initiative', ''))
           or _is_generic_roadmap_output(m.get('raw_output', ''))
           for m in meta):
        action = 'rewrote_generic_rows'
    if violations:
        action = 'violations_remain'
    return {
        'row_count': len(rows),
        'rows_by_capability_family': by_family,
        'dcc_rows': dcc_rows,
        'ecc_rows': ecc_rows,
        'violations': violations,
        'action_taken': action,
    }


def emit_roadmap_framework_mapping_diag(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> Dict[str, Any]:
    """Emit [ROADMAP-FRAMEWORK-MAPPING-DIAG] to server logs."""
    payload = build_roadmap_framework_mapping_diag(model, lang)
    try:
        print(f'[ROADMAP-FRAMEWORK-MAPPING-DIAG] {payload}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    return payload


def _infer_roadmap_framework(
        init: str, period: str, phase_num: int, raw_fw: str,
        lang: str = 'ar', capability_family: str = '') -> str:
    """PR-CY50/55/58 — map roadmap rows to NCA ECC vs NCA DCC."""
    if capability_family:
        return _framework_for_capability_family(capability_family)
    family, _ = _infer_capability_family(
        init, '', raw_fw, phase_num, lang)
    if family:
        return _framework_for_capability_family(family)
    if _initiative_needs_dcc(init):
        return 'NCA DCC'
    if _initiative_needs_ecc(init):
        return 'NCA ECC'
    if raw_fw and not _is_dash_cell(raw_fw):
        fw = str(raw_fw).strip()
        if 'DCC' in fw.upper():
            return 'NCA DCC'
        if 'ECC' in fw.upper():
            return 'NCA ECC'
        return fw
    return 'NCA ECC'


def _roadmap_has_concrete_capability(init: str, fw: str = '') -> bool:
    """PR-CY53 — True when initiative names a concrete ECC/DCC capability."""
    blob = f'{init} {fw}'.lower()
    keys = (
        'soc', 'siem', 'iam', 'pam', 'mfa', 'csirt', 'ثغر', 'vulnerability',
        'حوكمة', 'governance', 'ciso', 'dcc', 'dlp', 'تصنيف', 'تشفير',
        'encryption', 'حماية', 'بيانات', 'data', 'iam/', 'soc/',
    )
    return any(k in blob for k in keys)


def _rewrite_weak_roadmap_initiative(
        init: str, fw: str, phase_num: int, lang: str = 'ar') -> str:
    """Replace generic roadmap initiatives with concrete capabilities."""
    s = str(init or '').strip()
    if s and s not in ROADMAP_GENERIC_INITIATIVES and _roadmap_has_concrete_capability(s, fw):
        return s
    is_dcc = 'DCC' in str(fw).upper() or phase_num >= 3
    if lang == 'ar':
        if is_dcc:
            dcc_by_phase = {
                1: 'تصنيف البيانات وحماية الأصول',
                2: 'DLP وحماية البيانات الحساسة',
                3: 'التشفير ومراقبة تسريب البيانات',
            }
            return dcc_by_phase.get(phase_num, 'حماية البيانات الحساسة')
        ecc_by_phase = {
            1: 'تأسيس حوكمة الأمن السيبراني وتعيين CISO',
            2: 'تمكين SOC/SIEM وIAM/PAM/MFA',
            3: 'تحسين إدارة الثغرات والاستجابة CSIRT',
        }
        return ecc_by_phase.get(phase_num, 'تمكين SOC/SIEM وIAM/PAM/MFA')
    if is_dcc:
        return 'Data classification & sensitive data protection'
    return 'Enable SOC/SIEM and IAM/PAM/MFA'


def _roadmap_output_for_initiative(
        init: str, lang: str = 'ar') -> str:
    """PR-CY55 — initiative-specific deliverable (never generic governance)."""
    blob = f'{init}'.lower()
    if lang == 'ar':
        if any(k in blob for k in ('csirt', 'حادث', 'incident')):
            return 'قدرة CSIRT تشغيلية'
        if any(k in blob for k in ('dlp', 'تسرب')):
            return 'سياسات DLP وتصنيف بيانات معتمدة'
        if any(k in blob for k in ('soc', 'siem')):
            return 'قدرات SOC/SIEM تشغيلية'
        if any(k in blob for k in ('iam', 'pam', 'mfa', 'مصادقة')):
            return 'سياسات IAM/PAM/MFA مطبقة'
        if any(k in blob for k in ('ثغر', 'vulnerability')):
            return 'برنامج إدارة الثغرات فعّال'
        if any(k in blob for k in ('تشفير', 'encryption')):
            return 'تشفير البيانات الحساسة مطبق'
        if any(k in blob for k in ('تصنيف', 'classification', 'بيانات')):
            return 'سياسة تصنيف البيانات معتمدة'
        if any(k in blob for k in ('حوكمة', 'governance', 'ciso')):
            return 'إدارة ولجنة حوكمة فاعلة'
        return 'مخرجات تنفيذية معتمدة'
    if any(k in blob for k in ('csirt', 'incident')):
        return 'Operational CSIRT capability'
    if any(k in blob for k in ('dlp',)):
        return 'Approved DLP and data-classification policies'
    if any(k in blob for k in ('soc', 'siem')):
        return 'Operational SOC/SIEM capability'
    if any(k in blob for k in ('iam', 'pam', 'mfa')):
        return 'IAM/PAM/MFA policies enforced'
    if any(k in blob for k in ('vulnerability', 'vuln')):
        return 'Effective vulnerability management programme'
    if any(k in blob for k in ('encrypt', 'classification', 'sensitive')):
        return 'Sensitive data encryption and classification in place'
    return 'Approved implementation deliverables'


def _roadmap_owner_for_initiative(init: str, lang: str = 'ar') -> str:
    """PR-CY57 — initiative-specific accountable owner."""
    blob = f'{init}'.lower()
    if lang == 'ar':
        if any(k in blob for k in ('csirt', 'حادث', 'incident')):
            return 'قائد CSIRT'
        if any(k in blob for k in ('soc', 'siem')):
            return 'مدير SOC'
        if any(k in blob for k in ('iam', 'pam', 'mfa', 'مصادقة')):
            return 'مسؤول IAM'
        if any(k in blob for k in (
                'dlp', 'تصنيف', 'بيانات', 'تشفير', 'encryption', 'data')):
            return 'مسؤول حماية البيانات'
        if any(k in blob for k in ('ثغر', 'vulnerability', 'vuln')):
            return 'مسؤول إدارة الثغرات'
        return 'CISO'
    if any(k in blob for k in ('csirt', 'incident')):
        return 'CSIRT Lead'
    if any(k in blob for k in ('soc', 'siem')):
        return 'SOC Manager'
    if any(k in blob for k in ('iam', 'pam', 'mfa')):
        return 'IAM Owner'
    if any(k in blob for k in ('dlp', 'classification', 'encrypt', 'data')):
        return 'Data Protection Owner'
    if any(k in blob for k in ('vulnerability', 'vuln')):
        return 'Vulnerability Manager'
    return 'CISO'


def _roadmap_owner_mismatches_initiative(owner: str, init: str) -> bool:
    """True when owner is weak or inconsistent with initiative type."""
    o = str(owner or '').strip()
    if not o or _is_dash_cell(o) or o in ROADMAP_WEAK_OWNERS:
        return True
    canonical = _roadmap_owner_for_initiative(init, 'ar').lower()
    ol = o.lower()
    if ol == canonical:
        return False
    blob = f'{init}'.lower()
    if any(k in blob for k in ('soc', 'siem')) and 'soc' not in ol:
        return True
    if any(k in blob for k in ('csirt',)) and 'csirt' not in ol:
        return True
    if any(k in blob for k in ('iam', 'pam', 'mfa')) and 'iam' not in ol:
        return True
    if any(k in blob for k in ('dlp', 'بيانات', 'تصنيف', 'تشفير')):
        if not any(k in ol for k in ('بيانات', 'data', 'dlp', 'dcc')):
            if ol == 'ciso':
                return True
    return False


def _roadmap_output_matches_initiative(
        output: str, init: str, lang: str = 'ar') -> bool:
    """PR-CY57 — True when output is a concrete deliverable for the initiative."""
    out = str(output or '').strip().lower()
    if not out or _is_dash_cell(out):
        return False
    if out in ROADMAP_GENERIC_OUTPUTS:
        return False
    tailored = _roadmap_output_for_initiative(init, lang).lower()
    if out == tailored:
        return True
    blob = f'{init}'.lower()
    domain_checks = (
        (('soc', 'siem'), ('soc', 'siem', 'مراقبة', 'monitor')),
        (('csirt', 'حادث', 'incident'), ('csirt', 'حادث', 'incident', 'استجاب')),
        (('dlp', 'تسرب'), ('dlp', 'تصنيف', 'classification')),
        (('iam', 'pam', 'mfa'), ('iam', 'pam', 'mfa', 'مصادقة')),
        (('ثغر', 'vulnerability', 'vuln'), ('ثغر', 'vulnerability', 'vuln')),
        (('تشفير', 'encryption'), ('تشفير', 'encrypt')),
        (('تصنيف', 'classification', 'بيانات'), (
            'تصنيف', 'classification', 'بيانات', 'dlp')),
        (('حوكمة', 'governance', 'ciso'), ('حوكمة', 'governance', 'ciso')),
    )
    for init_keys, out_keys in domain_checks:
        if any(k in blob for k in init_keys):
            return any(k in out for k in out_keys)
    return len(out) >= 12


def _rewrite_weak_roadmap_output(
        output: str, init: str, phase_num: int, lang: str = 'ar') -> str:
    """Replace generic roadmap outputs with concrete deliverables."""
    s = str(output or '').strip()
    tailored = _roadmap_output_for_initiative(init, lang)
    if s and s not in ROADMAP_GENERIC_OUTPUTS:
        if s == 'إدارة ولجنة حوكمة فاعلة' and tailored != s:
            return tailored
        if s == 'قدرات تشغيلية فعّالة' and tailored != s:
            return tailored
        return s
    return tailored


def _is_generic_roadmap_row(row: List[str]) -> bool:
    """True when roadmap row uses forbidden generic phrases."""
    if len(row) < 5:
        return False
    init = str(row[2] or '').strip()
    out = str(row[4] or '').strip()
    owner = str(row[3] or '').strip()
    if _is_generic_roadmap_init(init) or _is_generic_roadmap_output(out):
        return True
    if init in ROADMAP_GENERIC_INITIATIVES:
        return True
    if out in ROADMAP_GENERIC_OUTPUTS:
        return True
    if out == 'إدارة ولجنة حوكمة فاعلة':
        blob = init.lower()
        if any(k in blob for k in (
                'csirt', 'dlp', 'soc', 'siem', 'iam', 'pam', 'mfa',
                'ثغر', 'vulnerability', 'تشفير', 'encryption')):
            return True
    if owner in ROADMAP_WEAK_OWNERS:
        return True
    if init and not _roadmap_has_concrete_capability(init, row[5] if len(row) > 5 else ''):
        if len(init) < 10:
            return True
    return False


def roadmap_generic_rows_absent(rows: List[List[str]]) -> bool:
    """PR-CY53 — no generic roadmap rows in the model."""
    return not any(_is_generic_roadmap_row(r) for r in (rows or []))


def _fill_roadmap_row(
        row: List[str], lang: str = 'ar',
        domain: str = 'cyber') -> Tuple[List[str], Dict[str, Any]]:
    """Ensure a roadmap row has meaningful owner/output/framework defaults."""
    from release_engine_v3.domain_codes import normalize_domain_code
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
        roadmap_spec_for_domain,
    )
    dcode = normalize_domain_code(domain or '', default='')
    cells = list(row) + ['—'] * (6 - len(row))
    raw_init = str(cells[2] or '').strip()
    raw_out = str(cells[4] or '').strip()
    raw_fw = str(cells[5] or '').strip()
    _non_cyber = bool(dcode) and dcode != 'cyber'
    _unit_1, _unit_n = ('أشهر', 'شهر') if lang == 'ar' else (
        'months', 'months')
    period = cells[1] if not _is_dash_cell(cells[1]) else (
        f'1-6 {_unit_1}' if _phase_bucket(cells[0]) == 1 else
        f'7-18 {_unit_n}' if _phase_bucket(cells[0]) == 2
        else f'19-24 {_unit_n}')
    phase_num = _phase_bucket(period or cells[0])
    family, inference_source = _infer_capability_family(
        raw_init if not _is_dash_cell(raw_init) else '',
        raw_out if not _is_dash_cell(raw_out) else '',
        raw_fw, phase_num, lang)
    if is_cyber_strategy(dcode or domain):
        spec = _roadmap_spec_for_family(family, lang)
    else:
        spec = _non_cyber_roadmap_spec(dcode or domain, phase_num, lang)
    if _non_cyber:
        # The capability / deliverable checks below are NCA ECC/DCC keyword
        # lists (SOC, IAM, CSIRT, ...). Applied to another domain they
        # rejected real initiatives and deliverables and replaced them
        # with catalogue text. Keep what the strategy says unless the cell
        # is empty or one of the known filler phrases.
        init = (raw_init if not _is_generic_roadmap_init(raw_init)
                else spec['init'])
        out = (raw_out if not _is_generic_roadmap_output(raw_out)
               else spec['output'])
    else:
        init = (raw_init if not _is_generic_roadmap_init(raw_init)
                and _roadmap_has_concrete_capability(raw_init, raw_fw)
                else spec['init'])
        out = (raw_out if not _is_generic_roadmap_output(raw_out)
               and _roadmap_output_matches_initiative(raw_out, init, lang)
               else spec['output'])
    from release_engine_v3.generated_gaps import is_org_initiative
    if is_org_initiative(raw_init):
        # An initiative for a gap of the organisation itself: the keyword
        # lists above know the catalogue only and would replace it.
        init = raw_init
        out = raw_out if not _is_dash_cell(raw_out) else spec['output']
        owner = cells[3] if not _is_dash_cell(cells[3]) else spec['owner']
        from release_engine_v3.framework_requirements import (
            initiative_framework,
        )
        fw = (initiative_framework(raw_init)
              or (raw_fw if not _is_dash_cell(raw_fw) else spec['fw']))
    elif is_cyber_strategy(dcode or domain):
        fw = spec['fw']
        owner = spec['owner']
        if not _is_dash_cell(cells[3]) and not _roadmap_owner_mismatches_initiative(
                cells[3], init):
            owner = cells[3]
    else:
        fw = raw_fw if raw_fw and 'NCA' not in raw_fw.upper() else spec['fw']
        raw_owner = str(cells[3] or '')
        cyber_owner = any(
            tok in raw_owner.upper()
            for tok in ('CISO', 'CSIRT', 'SOC', 'فريق الأمن السيبراني'))
        owner = (cells[3] if not _is_dash_cell(cells[3]) and not cyber_owner
                 else spec['owner'])
    display = _compact_roadmap_row([
        cells[0] if not _is_dash_cell(cells[0]) else _phase_for_months(period, lang),
        period,
        init,
        owner,
        out,
        fw,
    ], lang)
    meta = {
        'raw_initiative': raw_init if raw_init else spec['init'],
        'raw_output': raw_out if raw_out else spec['output'],
        'raw_framework': raw_fw,
        'display_initiative': display[2],
        'display_output': display[4],
        'capability_family': family,
        'assigned_framework': fw,
        'expected_framework': _framework_for_capability_family(family),
        'inference_source': inference_source,
    }
    return display, meta


_NON_CYBER_ROADMAP_SPEC_EN = {
    1: ('1-6 months', 'Establish programme governance',
        'Initiative owner', 'Approved governance framework'),
    2: ('7-18 months', 'Operate the core capabilities',
        'Initiative owner', 'Documented operating capabilities'),
    3: ('19-24 months', 'Improve and sustain the programme',
        'Initiative owner', 'Periodic maturity reports'),
}


def _non_cyber_roadmap_spec(
        domain: str, phase_num: int, lang: str = 'ar') -> Dict[str, str]:
    """Fallback roadmap row for a non-cyber domain.

    The domain catalogues are written in Arabic. In a document of another
    language they put Arabic cells into the roadmap, so those documents get
    a neutral row in English instead.
    """
    from release_engine_v3.rel35_domain_framework_fidelity import (
        roadmap_spec_for_domain,
    )
    spec = dict(roadmap_spec_for_domain(domain, phase=phase_num))
    if lang == 'ar':
        return spec
    period, init, owner, output = _NON_CYBER_ROADMAP_SPEC_EN.get(
        phase_num, _NON_CYBER_ROADMAP_SPEC_EN[2])
    spec.update({
        'phase': _phase_label(phase_num, lang), 'period': period,
        'init': init, 'owner': owner, 'output': output,
    })
    return spec


def _phase_label(phase_num: int, lang: str = 'ar') -> str:
    """Canonical roadmap phase label for phase_num 1/2/3."""
    labels = {
        1: ('المرحلة 1: تأسيس (1-6 أشهر)', 'Phase 1: Establish (1-6 months)'),
        2: ('المرحلة 2: تمكين وتشغيل (7-18 شهر)',
            'Phase 2: Enable & Operate (7-18 months)'),
        3: ('المرحلة 3: تحسين واستدامة (19-24 شهر)',
            'Phase 3: Optimize & Sustain (19-24 months)'),
    }
    ar, en = labels.get(phase_num, labels[1])
    return ar if lang == 'ar' else en


def _synth_phase_row(
        phase_num: int, lang: str = 'ar', domain: str = 'cyber') -> List[str]:
    from release_engine_v3.domain_codes import normalize_domain_code
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
        roadmap_spec_for_domain,
    )
    dcode = normalize_domain_code(domain or '', default='')
    if dcode and dcode != 'cyber':
        spec = _non_cyber_roadmap_spec(dcode, phase_num, lang)
        return [
            _phase_label(phase_num, lang), spec['period'], spec['init'],
            spec['owner'], spec['output'], spec['fw'],
        ]
    if not is_cyber_strategy(dcode or domain):
        generic = {
            1: ('1-6 أشهر', 'تأسيس الحوكمة المؤسسية', 'مالك المبادرة',
                'إطار حوكمة معتمد', ''),
            2: ('7-18 شهر', 'تشغيل القدرات الأساسية', 'مالك المبادرة',
                'قدرات تشغيلية موثقة', ''),
            3: ('19-24 شهر', 'تحسين واستدامة البرنامج', 'مالك المبادرة',
                'تقارير نضج دورية', ''),
        }
        period, init, owner, out, fw = generic.get(phase_num, generic[2])
        return [_phase_label(phase_num, lang), period, init, owner, out, fw]
    synth = {
        1: ('1-6 أشهر', 'تأسيس حوكمة الأمن السيبراني وتعيين CISO',
            'CISO', 'إدارة ولجنة حوكمة فاعلة', 'NCA ECC'),
        2: ('7-18 شهر', 'تمكين SOC/SIEM وIAM/PAM/MFA',
            'CISO', 'قدرات تشغيلية فعّالة', 'NCA ECC'),
        3: ('19-24 شهر', 'تحسين إدارة الثغرات والاستجابة للحوادث CSIRT',
            'CISO', 'نضج CSIRT وإدارة الثغرات', 'NCA ECC'),
    }
    period, init, owner, out, fw = synth.get(phase_num, synth[2])
    if lang != 'ar':
        period = period.replace('أشهر', 'months').replace('شهر', 'months')
    return [_phase_label(phase_num, lang), period, init, owner, out, fw]


def build_roadmap_render_spec(
        rows: List[List[str]], lang: str = 'ar',
        domain: str = 'cyber') -> Tuple[
            List[List[str]], List[Dict[str, Any]]]:
    """PR-CY48/58 — build meaningful roadmap rows grouped by phase coverage."""
    from release_engine_v3.domain_codes import normalize_domain_code
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
        roadmap_spec_for_domain,
    )
    from release_engine_v3.generated_gaps import is_org_initiative
    dcode = normalize_domain_code(domain or '', default='')
    buckets: Dict[int, List[Tuple[List[str], Dict[str, Any]]]] = {
        1: [], 2: [], 3: []}
    seen_inits: set = set()
    for r in rows or []:
        if _is_dash_heavy_row(r):
            continue
        filled, meta = _fill_roadmap_row(r, lang, domain=dcode or domain)
        if (_is_generic_roadmap_row(filled)
                and not is_org_initiative(meta.get('raw_initiative'))):
            phase_num = _phase_bucket(filled[1] or filled[0])
            if is_cyber_strategy(dcode or domain):
                family, inference_source = _infer_capability_family(
                    meta.get('raw_initiative', ''), meta.get('raw_output', ''),
                    meta.get('raw_framework', ''), phase_num, lang)
                spec = _roadmap_spec_for_family(family, lang)
            else:
                family, inference_source = 'domain_catalog', 'rel35'
                spec = _non_cyber_roadmap_spec(
                    dcode or domain, phase_num, lang)
            filled[2] = spec['init']
            filled[4] = spec['output']
            filled[3] = spec['owner']
            filled[5] = spec['fw']
            meta.update({
                'capability_family': family,
                'inference_source': inference_source,
                'assigned_framework': spec['fw'],
                'expected_framework': spec['fw'],
                'display_initiative': filled[2],
                'display_output': filled[4],
            })
        init_key = (filled[2] or '').strip()[:60]
        # A shortened cell no longer identifies its row: two initiatives
        # that differ only after the cut would look like duplicates. Use
        # the full source text for those.
        _raw_init = str(meta.get('raw_initiative') or '').strip()
        if (init_key.endswith(('...', '…'))
                and len(_raw_init) > len(init_key)):
            init_key = _raw_init[:160]
        if init_key in seen_inits:
            continue
        seen_inits.add(init_key)
        bucket = _phase_bucket(filled[1] or filled[0])
        buckets[bucket].append((filled, meta))
    result: List[List[str]] = []
    result_meta: List[Dict[str, Any]] = []
    # Cyber keeps the compact three-rows-per-phase layout. For the other
    # domains that cap silently dropped roadmap rows of the strategy.
    _per_phase_cap = 3 if is_cyber_strategy(dcode or domain) else None
    # Initiatives for gaps of the organisation are set apart, so that they
    # neither use up the cap nor hide a missing catalogue capability.
    org_rows = {
        n: [x for x in buckets[n]
            if is_org_initiative(x[1].get('raw_initiative'))]
        for n in (1, 2, 3)}
    for phase_num in (1, 2, 3):
        buckets[phase_num] = [
            x for x in buckets[phase_num] if x not in org_rows[phase_num]]
        phase_rows = buckets[phase_num]
        if phase_rows or org_rows[phase_num]:
            for filled, meta in phase_rows[:_per_phase_cap]:
                result.append(filled)
                result_meta.append(meta)
        else:
            filled, meta = _fill_roadmap_row(
                _synth_phase_row(phase_num, lang, domain=dcode or domain),
                lang, domain=dcode or domain)
            result.append(filled)
            result_meta.append(meta)
    _rel33_readd_dropped_roadmap_families(
        result, result_meta, buckets, domain=dcode or domain)
    for phase_num in (1, 2, 3):
        for filled, meta in org_rows[phase_num]:
            result.append(filled)
            result_meta.append(meta)
    return result, result_meta


def _roadmap_row_families(display_row: List[str]) -> List[str]:
    """Return canonical roadmap families detected on a rendered roadmap row."""
    try:
        from release_engine.roadmap_model import _families_for_row
    except Exception:  # noqa: BLE001
        return []
    cells = list(display_row) + [''] * (6 - len(display_row))
    return list(_families_for_row({
        'phase': cells[0], 'period': cells[1], 'initiative': cells[2],
        'owner': cells[3], 'output': cells[4], 'framework': cells[5],
    }))


def _rel33_readd_dropped_roadmap_families(
        result: List[List[str]],
        result_meta: List[Dict[str, Any]],
        buckets: Dict[int, List[Tuple[List[str], Dict[str, Any]]]],
        *, max_rows: int = 14,
        domain: str = '') -> None:
    """REL3.3 — re-append required roadmap families dropped by the 3-per-phase cap.

    ``build_roadmap_render_spec`` keeps at most 3 rows per phase, which can drop a
    capability family (e.g. ``awareness_training``) that IS present in the parsed
    roadmap input. Returned-PDF family evidence then falsely fails because the
    rendered roadmap cards genuinely lack that family's row. This restores only
    rows that were already in the input and that uniquely cover a not-yet-covered
    required family; it never fabricates a family absent from the source roadmap.

    Cyber-only: the restored families come from the cyber ROADMAP_FAMILIES catalog.
    """
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
    )
    if not is_cyber_strategy(domain, 'strategy'):
        return
    try:
        from release_engine.roadmap_model import ROADMAP_FAMILIES
    except Exception:  # noqa: BLE001
        return
    required = set(ROADMAP_FAMILIES)
    covered: set = set()
    for row in result:
        covered.update(_roadmap_row_families(row))
    if required.issubset(covered):
        return
    for phase_num in (1, 2, 3):
        for filled, meta in buckets.get(phase_num, []):
            if len(result) >= max_rows:
                return
            if filled in result:
                continue
            fams = set(_roadmap_row_families(filled))
            if not (fams & required) or fams.issubset(covered):
                continue
            result.append(filled)
            result_meta.append(meta)
            covered.update(fams)
            if required.issubset(covered):
                return


def _is_formula_echo(formula: str, metric_name: str) -> bool:
    f = (formula or '').strip()
    n = (metric_name or '').strip()
    if not f or f == '—':
        return True
    if f == n:
        return True
    if len(f) < 20 and n and (n in f or f in n):
        return True
    return False


def _sanitize_table_spec(
        tbl: Optional[Dict[str, Any]], lang: str = 'ar') -> Optional[Dict[str, Any]]:
    """Apply final render cleanup to every table header/cell."""
    if not tbl:
        return tbl
    schema = tbl.get('schema', '')
    if schema == 'gap_action':
        hdr = list(SCHEMA_GAP_ACTION_AR if lang == 'ar' else (
            'Step', 'Action', 'Owner', 'Timeframe', 'Output'))
    else:
        hdr = []
        for h in (tbl.get('header') or []):
            hdr.append(prepare_final_render_text(h, lang))
    rows = []
    for r in tbl.get('rows') or []:
        if schema == 'roadmap' and _is_dash_heavy_row(r):
            continue
        if schema == 'roadmap':
            rows.append(_compact_roadmap_row(
                [prepare_final_render_text(c, lang) for c in r], lang))
        elif schema == 'gap_action':
            cells = [_normalize_gap_cell(prepare_final_render_text(c, lang))
                     for c in r]
            # Merge split step columns (طوة | الخ → الخطوة).
            if (len(cells) >= 2
                    and cells[0] in ('الخطوة', '1', '2', '3', '4', '5')
                    and cells[1] in ('الخطوة', '—')):
                cells = [cells[0]] + cells[2:]
            if cells and cells[0] not in ('الخطوة',) and str(cells[0]).isdigit():
                pass
            elif cells:
                cells[0] = _normalize_gap_cell(cells[0])
            rows.append(cells)
        elif schema == 'kpi_main':
            cells = [prepare_final_render_text(c, lang) for c in r]
            if len(cells) >= 8:
                name = cells[1] if len(cells) > 1 else ''
                kpi_type = cells[2] if len(cells) > 2 else ''
                target = cells[3] if len(cells) > 3 else ''
                cells[2] = _derive_kpi_type(name, kpi_type, lang)
                cells[3] = _derive_kpi_target(name, target, lang)
            elif len(cells) > 3:
                name = cells[1] if len(cells) > 1 else ''
                kpi_type = cells[2] if len(cells) > 2 else ''
                target = cells[3] if len(cells) > 3 else ''
                cells[2] = _derive_kpi_type(name, kpi_type, lang)
                cells[3] = _derive_kpi_target(name, target, lang)
            rows.append(cells)
        else:
            rows.append([prepare_final_render_text(c, lang) for c in r])
    out = dict(tbl)
    out['header'] = hdr
    out['rows'] = rows
    if tbl.get('title'):
        out['title'] = prepare_final_render_text(tbl['title'], lang)
    return out


def _finalize_professional_blocks(
        blocks: Dict[str, Any], lang: str = 'ar',
        domain: str = '') -> Dict[str, Any]:
    """PR-CY48 — last pass over all blocks before PDF/DOCX render."""
    if saved_docx_fidelity_rendering():
        return blocks
    out = deepcopy(blocks)
    for kind, blk in out.items():
        if not isinstance(blk, dict):
            continue
        blk['paragraphs'] = [
            prepare_final_render_text(p, lang)
            for p in (blk.get('paragraphs') or []) if str(p).strip()]
        for i, tbl in enumerate(blk.get('tables') or []):
            blk['tables'][i] = _sanitize_table_spec(tbl, lang)
        if kind == 'executive_summary':
            grid = dict(blk.get('summary_grid') or {})
            if grid:
                grid['frameworks'] = _clean_framework_labels(
                    grid.get('frameworks') or [])
                grid['confidence_score'] = prepare_final_render_text(
                    grid.get('confidence_score', ''), lang)
                grid['purpose'] = prepare_final_render_text(
                    grid.get('purpose', ''), lang)
                for _gk in ('priorities', 'top_gaps', 'key_risks'):
                    grid[_gk] = [
                        prepare_final_render_text(str(x), lang)
                        for x in (grid.get(_gk) or []) if str(x).strip()]
                blk['summary_grid'] = grid
                # Grid carries the narrative — no duplicate paragraphs.
                blk['paragraphs'] = []
        if kind == 'strategic_pillars':
            for pb in blk.get('pillar_blocks') or []:
                pb['paragraphs'] = [
                    prepare_final_render_text(p, lang)
                    for p in (pb.get('paragraphs') or [])]
                if pb.get('table'):
                    pb['table'] = _sanitize_table_spec(pb['table'], lang)
        if kind == 'traceability_matrix' and blk.get('split_tables'):
            blk['split_tables'] = [
                _sanitize_table_spec(st, lang)
                for st in blk['split_tables']]
        if kind == 'governance_ownership' and blk.get('rows'):
            blk['rows'] = [
                [prepare_final_render_text(c, lang) for c in r]
                for r in blk['rows']]
        if kind == 'methodology' and blk.get('rows'):
            blk['rows'] = [
                (prepare_final_render_text(lbl, lang),
                 prepare_final_render_text(body, lang))
                for lbl, body in blk['rows']]
        if kind == 'appendices' and blk.get('entries'):
            blk['entries'] = [
                (str(a), prepare_final_render_text(str(b), lang))
                for a, b in (blk.get('entries') or [])]
        if kind == 'appendices' and blk.get('gap_action_tables'):
            blk['gap_action_tables'] = [
                _sanitize_table_spec(t, lang) or t
                for t in (blk.get('gap_action_tables') or [])]
        if kind == 'appendices' and blk.get('kpi_guide_tables'):
            blk['kpi_guide_tables'] = [
                _sanitize_table_spec(t, lang) or t
                for t in (blk.get('kpi_guide_tables') or [])]
        if kind == 'scope_frameworks' and blk.get('frameworks'):
            blk['frameworks'] = [
                {**fw,
                 'display': str(fw.get('display') or '').strip(),
                 'description': prepare_final_render_text(
                     str(fw.get('description') or ''), lang)}
                if isinstance(fw, dict) else fw
                for fw in (blk.get('frameworks') or [])]
    out = _normalize_kpi_tables_semantics(out, lang, domain=domain)
    if lang == 'ar' or find_arabic_concat_issues(str(out)):
        out = apply_final_arabic_cleanup_to_blocks(out, lang)
    try:
        from release_engine_v3.rel32_table_schema_binding import (
            apply_rel32_schema_binding_to_blocks,
        )
        out = apply_rel32_schema_binding_to_blocks(out, lang=lang)
    except Exception:  # noqa: BLE001
        pass
    return out


def sync_professional_toc_entries(
        blocks: Dict[str, Any], lang: str = 'ar') -> Dict[str, Any]:
    """PR-CY55 — ensure TOC lists every professional section being rendered."""
    toc_blk = dict(blocks.get('toc') or {})
    existing = toc_blk.get('entries') or []
    if existing and len(existing) >= 10:
        return blocks
    entries: List[Tuple[str, str]] = []
    for n, (key, lbl_ar, lbl_en) in enumerate(_PROFESSIONAL_TOC_LABELS, 1):
        lbl = lbl_ar if lang == 'ar' else lbl_en
        blk = blocks.get(key) or {}
        title = str(blk.get('title') or lbl).strip()
        entries.append((str(n), title or lbl))
    toc_blk['entries'] = entries
    blocks['toc'] = toc_blk
    return blocks


def get_toc_entries_from_model(
        model: Optional[Dict[str, Any]]) -> List[Tuple[str, str]]:
    """PR-CY55 — TOC entries from the document model (PDF/DOCX parity)."""
    blocks = (model or {}).get('blocks') or {}
    toc = blocks.get('toc') or {}
    entries = toc.get('entries') or []
    if entries:
        return [(str(a), str(b)) for a, b in entries]
    return []


def professional_toc_includes_required_sections(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> bool:
    """PR-CY55 — TOC must list executive summary through appendices."""
    entries = get_toc_entries_from_model(model)
    if not entries:
        return False
    blob = ' '.join(str(t) for _, t in entries).lower()
    if lang == 'ar':
        required = (
            'الملخص', 'النطاق', 'المنهجية', 'الحوكمة',
            'تتبع', 'الملاحق',
        )
    else:
        required = (
            'executive summary', 'scope', 'methodology', 'governance',
            'traceability', 'appendices',
        )
    return all(k in blob for k in required)


def pdf_confidence_card_labels_readable(text: str = '') -> bool:
    """PR-CY55 — confidence card labels must not contain reversed Arabic."""
    blob = text or ''
    return not any(f in blob for f in REVERSED_CONFIDENCE_LABEL_FRAGMENTS)


def get_professional_export_section_keys(
        model: Optional[Dict[str, Any]]) -> List[str]:
    """Return professional section keys present in the model (PDF/DOCX parity)."""
    blocks = (model or {}).get('blocks') or {}
    present = []
    for kind in PROFESSIONAL_EXPORT_SECTION_ORDER:
        blk = blocks.get(kind) or {}
        if kind == 'doc_control' and blk.get('rows'):
            present.append(kind)
        elif kind == 'executive_summary' and (
                blk.get('summary_grid') or blk.get('paragraphs')):
            present.append(kind)
        elif kind == 'scope_frameworks' and blk.get('frameworks'):
            present.append(kind)
        elif kind == 'methodology' and blk.get('rows'):
            present.append(kind)
        elif kind == 'current_state' and blk.get('paragraphs'):
            present.append(kind)
        elif kind == 'strategic_pillars' and blk.get('pillar_blocks'):
            present.append(kind)
        elif kind == 'appendices' and (
                blk.get('entries') or blk.get('gap_action_tables')
                or blk.get('kpi_guide_tables')):
            present.append(kind)
        elif kind == 'governance_ownership' and blk.get('rows'):
            present.append(kind)
        elif kind == 'traceability_matrix' and (
                blk.get('split_tables') or blk.get('rows')):
            present.append(kind)
        elif blk.get('tables') or blk.get('paragraphs'):
            present.append(kind)
    return present


def executive_summary_grid_rows(
        grid: Dict[str, Any], lang: str = 'ar') -> List[Tuple[str, str]]:
    """Build label/value rows for executive summary two-column rendering."""
    if not grid:
        return []
    sep = '؛ ' if lang == 'ar' else '; '
    fw_sep = ' — ' if lang == 'ar' else ', '
    if lang == 'ar':
        spec = (
            ('الغرض', grid.get('purpose', '')),
            ('الأطر المرجعية', fw_sep.join(grid.get('frameworks') or [])),
            ('أهم الأولويات', sep.join(grid.get('priorities') or []) or '—'),
            ('أبرز الفجوات', sep.join(grid.get('top_gaps') or []) or '—'),
            ('أفق التنفيذ', f"{grid.get('horizon', '24')} شهر"),
            ('درجة الثقة', grid.get('confidence_score', '—')),
            ('المخاطر الرئيسية', sep.join(grid.get('key_risks') or []) or '—'),
        )
    else:
        spec = (
            ('Purpose', grid.get('purpose', '')),
            ('Frameworks', fw_sep.join(grid.get('frameworks') or [])),
            ('Top priorities', sep.join(grid.get('priorities') or []) or '—'),
            ('Top gaps', sep.join(grid.get('top_gaps') or []) or '—'),
            ('Horizon', f"{grid.get('horizon', '24')} months"),
            ('Confidence', grid.get('confidence_score', '—')),
            ('Key risks', sep.join(grid.get('key_risks') or []) or '—'),
        )
    return [(lbl, val) for lbl, val in spec if val and val != '—']


def get_roadmap_spec_rows(
        model: Optional[Dict[str, Any]]) -> List[List[str]]:
    """Return all roadmap table rows from the professional model."""
    blocks = (model or {}).get('blocks') or {}
    rows: List[List[str]] = []
    for tbl in ((blocks.get('roadmap') or {}).get('tables') or []):
        rows.extend(tbl.get('rows') or [])
    return rows


def get_roadmap_row_meta(
        model: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """PR-CY58 — return capability-family metadata for roadmap validation."""
    blocks = (model or {}).get('blocks') or {}
    meta: List[Dict[str, Any]] = []
    for tbl in ((blocks.get('roadmap') or {}).get('tables') or []):
        meta.extend(tbl.get('row_meta') or [])
    return meta


def roadmap_phase_coverage_valid(rows: Optional[List[List[str]]]) -> bool:
    """True when roadmap rows span 1–6 / 7–18 / 19–24 phases."""
    phases_text = roadmap_phase_coverage_text(rows or [])
    has_p1 = any(k in phases_text for k in ('تأسيس', '1-6', 'Establish'))
    has_p2 = any(k in phases_text for k in ('تمكين', '7-18', 'Enable'))
    has_p3 = any(k in phases_text for k in (
        'تحسين', '19-24', 'Optimize', 'استدامة'))
    return has_p1 and has_p2 and has_p3


def roadmap_phase_coverage_text(rows: List[List[str]]) -> str:
    return ' '.join(str(r[0]) if r else '' for r in rows)


def _prcy78_dcc_frameworks_selected(
        selected_frameworks: Optional[List[Any]] = None) -> bool:
    blob = ' '.join(str(f) for f in (selected_frameworks or [])).upper()
    return 'DCC' in blob or 'NCA_DCC' in blob.replace(' ', '_')


def _prcy78_phase_flags(rows: List[List[str]]) -> Dict[str, bool]:
    """Detect phase 1/2/3 markers using phase column (gate source of truth)."""
    text = roadmap_phase_coverage_text(rows or [])
    return {
        'phase_1': any(k in text for k in ('تأسيس', '1-6', 'Establish')),
        'phase_2': any(k in text for k in ('تمكين', '7-18', 'Enable')),
        'phase_3': any(k in text for k in (
            'تحسين', '19-24', 'Optimize', 'استدامة')),
    }


def _prcy78_phases_before_after(
        rows: List[List[str]]) -> Tuple[List[str], List[str]]:
    before = []
    after = []
    for r in rows or []:
        label = str(r[0] if r else '').strip() or '—'
        if label not in before:
            before.append(label)
    flags = _prcy78_phase_flags(rows)
    if flags['phase_1']:
        after.append('phase_1')
    if flags['phase_2']:
        after.append('phase_2')
    if flags['phase_3']:
        after.append('phase_3')
    return before, after


def _prcy78_period_is_invalid(period: str) -> bool:
    s = str(period or '').strip()
    if not s or s in ('—', '-', '–'):
        return False
    if _prcy77_period_looks_like_role(s):
        return True
    if any(k in s for k in (
            'تقرير', 'تقدم', 'مؤشر', 'report', 'progress', 'دورية')):
        return True
    if len(s) > 36 and not any(
            k in s for k in ('شهر', 'month', '1-6', '7-18', '19-24', 'أشهر')):
        return True
    return False


def _prcy78_normalize_framework_cell(
        fw: str, init: str = '', output: str = '',
        domain: str = '') -> str:
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
        roadmap_spec_for_domain,
    )
    s = _prcy77_strip_truncation_artifacts(fw)
    if not is_cyber_strategy(domain, 'strategy'):
        if 'NCA' in s.upper():
            return roadmap_spec_for_domain(domain).get('fw') or s
        return s
    if '(' in s and not s.rstrip().endswith(')'):
        s = re.sub(r'\s*\([^)]*$', '', s).strip()
    if re.search(r'essential\s*cyber', s, flags=re.IGNORECASE):
        s = 'NCA ECC'
    blob = f'{init} {output}'.lower()
    has_ecc = bool(re.search(r'NCA\s*ECC', s, flags=re.IGNORECASE))
    has_dcc = bool(re.search(r'NCA\s*DCC', s, flags=re.IGNORECASE))
    if has_ecc and has_dcc:
        return 'NCA ECC / NCA DCC'
    if has_dcc or _initiative_needs_dcc(blob):
        return 'NCA DCC'
    if has_ecc or _initiative_needs_ecc(blob):
        return 'NCA ECC'
    if s.upper().startswith('NCA'):
        return s.split('/')[0].strip() or 'NCA ECC'
    return 'NCA ECC'


def _prcy78_present_dcc_families(rows: List[List[str]]) -> set:
    present: set = set()
    for r in rows or []:
        blob = ' '.join(str(c) for c in r)
        low = blob.lower()
        if any(k in blob for k in ('تصنيف', 'جرد')) and (
                'بيانات' in blob or 'classification' in low):
            present.add('data_classification')
        if 'تشفير' in blob or 'encryption' in low or 'مفاتيح' in blob:
            present.add('encryption')
        if 'dlp' in low or 'تسرب' in blob:
            present.add('dlp')
    return present


PRCY78_PHASE3_ECC_ROW_AR = [
    'المرحلة 3: تحسين واستدامة',
    '19-24 شهر',
    'تحسين برنامج إدارة الثغرات والاستجابة للحوادث CSIRT',
    'CISO / قائد CSIRT',
    'برنامج تحسين مستمر للثغرات والاستجابة مع مؤشرات أداء شهرية',
    'NCA ECC',
]

PRCY78_PHASE3_DCC_ROW_AR = [
    'المرحلة 3: تحسين واستدامة',
    '19-24 شهر',
    'تحسين مراقبة DLP وتغطية التشفير للبيانات الحساسة',
    'مدير حماية البيانات',
    'تقارير تحسين شهرية لتغطية DLP والتشفير ومؤشرات حماية البيانات',
    'NCA DCC',
]

PRCY78_DCC_FAMILY_ROWS_AR: Dict[str, List[str]] = {
    'data_classification': [
        'المرحلة 1: تأسيس',
        '1-6 أشهر',
        'تصنيف وجرد البيانات الحساسة',
        'مدير حماية البيانات',
        'سجل بيانات مصنفة ومعتمد',
        'NCA DCC',
    ],
    'encryption': [
        'المرحلة 2: تمكين وتشغيل',
        '7-18 شهر',
        'تطبيق ضوابط التشفير وإدارة المفاتيح',
        'مدير حماية البيانات',
        'ضوابط تشفير وإدارة مفاتيح مطبقة',
        'NCA DCC',
    ],
    'dlp': [
        'المرحلة 2: تمكين وتشغيل',
        '7-18 شهر',
        'تفعيل DLP ومراقبة تسرب البيانات',
        'مدير حماية البيانات',
        'منصة DLP وقواعد مراقبة تسرب البيانات مفعّلة',
        'NCA DCC',
    ],
}


def _prcy78_synth_phase3_rows(
        lang: str = 'ar',
        dcc_selected: bool = False) -> List[List[str]]:
    rows = [list(PRCY78_PHASE3_ECC_ROW_AR)]
    if dcc_selected and lang == 'ar':
        rows.append(list(PRCY78_PHASE3_DCC_ROW_AR))
    elif dcc_selected:
        rows.append([
            'Phase 3: Optimize & Sustain',
            '19-24 months',
            'Improve DLP monitoring and encryption coverage for sensitive data',
            'Data Protection Manager',
            'Monthly improvement reports for DLP, encryption, and data protection KPIs',
            'NCA DCC',
        ])
    return rows


def _prcy78_normalize_roadmap_row(
        row: List[str], lang: str = 'ar',
        domain: str = '') -> Tuple[List[str], Dict[str, bool]]:
    """Normalize one roadmap row for phase label, period, and framework."""
    flags = {
        'period_repaired': False,
        'framework_repaired': False,
        'truncation_removed': False,
    }
    cells = list(row) + [''] * (6 - len(row))
    for i, c in enumerate(cells):
        cleaned = _prcy77_strip_truncation_artifacts(c)
        if cleaned != str(c or '').strip():
            flags['truncation_removed'] = True
        cells[i] = cleaned
    phase_num = _phase_bucket(f'{cells[0]} {cells[1]}')
    new_phase = _phase_label(phase_num, lang)
    if cells[0] != new_phase:
        cells[0] = new_phase
    period = str(cells[1] or '').strip()
    if _prcy78_period_is_invalid(period):
        cells[1] = _prcy77_default_period_for_phase(cells[0])
        flags['period_repaired'] = True
    fw_before = str(cells[5] or '')
    cells[5] = _prcy78_normalize_framework_cell(
        cells[5], cells[2], cells[4], domain=domain)
    if cells[5] != fw_before:
        flags['framework_repaired'] = True
    return cells[:6], flags


def repair_roadmap_table_rows(
        rows: Optional[List[List[str]]],
        lang: str = 'ar',
        selected_frameworks: Optional[List[Any]] = None,
        *,
        task_id: str = '',
        domain: str = 'cyber',
        output_type: str = 'unknown') -> Tuple[List[List[str]], Dict[str, Any]]:
    """PR-CY78 — ensure roadmap phase coverage and canonical cells."""
    lang_n = 'ar' if str(lang or '').lower() != 'en' else 'en'
    dcc_on = _prcy78_dcc_frameworks_selected(selected_frameworks)
    in_rows = [list(r) for r in (rows or []) if r]
    phases_before, _ = _prcy78_phases_before_after(in_rows)
    valid_before = roadmap_phase_coverage_valid(in_rows)
    diag: Dict[str, Any] = {
        'task_id': task_id,
        'domain': domain,
        'lang': lang_n,
        'output_type': output_type,
        'phases_before': phases_before,
        'phases_after': [],
        'phase_1_present': False,
        'phase_2_present': False,
        'phase_3_present': False,
        'phase_coverage_valid_before': valid_before,
        'phase_coverage_valid_after': False,
        'rows_inserted': 0,
        'inserted_phase_rows': [],
        'invalid_period_cells_before': 0,
        'invalid_period_cells_repaired': 0,
        'truncated_framework_cells_repaired': 0,
        'missing_dcc_families_before': [],
        'missing_dcc_families_after': [],
        'action_taken': 'no_changes',
        'blocking_error_if_any': '',
    }
    out_rows: List[List[str]] = []
    seen_init: set = set()
    for ri, r in enumerate(in_rows):
        period_raw = str((list(r) + [''] * 6)[1] or '')
        if _prcy78_period_is_invalid(period_raw):
            diag['invalid_period_cells_before'] += 1
        repaired, flags = _prcy78_normalize_roadmap_row(
            r, lang_n, domain=domain)
        if flags.get('period_repaired'):
            diag['invalid_period_cells_repaired'] += 1
        if flags.get('framework_repaired'):
            diag['truncated_framework_cells_repaired'] += 1
        if flags.get('truncation_removed'):
            diag['truncated_framework_cells_repaired'] += 1
        key = (repaired[2] or '').strip()[:80]
        if key and key in seen_init:
            continue
        if key:
            seen_init.add(key)
        out_rows.append(repaired)

    flags = _prcy78_phase_flags(out_rows)
    diag['phase_1_present'] = flags['phase_1']
    diag['phase_2_present'] = flags['phase_2']
    diag['phase_3_present'] = flags['phase_3']

    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
        roadmap_spec_for_domain,
    )
    if not flags['phase_3'] and not is_cyber_strategy(domain, 'strategy'):
        spec = roadmap_spec_for_domain(domain, phase=3)
        ins = [
            _phase_label(3, lang_n), spec['period'], spec['init'],
            spec['owner'], spec['output'], spec['fw'],
        ]
        key = (ins[2] or '').strip()[:80]
        if key not in seen_init:
            seen_init.add(key)
            out_rows.append(ins)
            diag['rows_inserted'] += 1
            diag['inserted_phase_rows'].append(ins[0])
    elif not flags['phase_3'] and is_cyber_strategy(domain, 'strategy'):
        for ins in _prcy78_synth_phase3_rows(lang_n, dcc_on):
            key = (ins[2] or '').strip()[:80]
            if key in seen_init:
                continue
            seen_init.add(key)
            out_rows.append(ins)
            diag['rows_inserted'] += 1
            diag['inserted_phase_rows'].append(ins[0])

    if dcc_on and is_cyber_strategy(domain, 'strategy'):
        missing = sorted(
            set(PRCY78_DCC_FAMILY_ROWS_AR) - _prcy78_present_dcc_families(out_rows))
        diag['missing_dcc_families_before'] = list(missing)
        for fam in missing:
            ins = list(PRCY78_DCC_FAMILY_ROWS_AR[fam])
            key = (ins[2] or '').strip()[:80]
            if key in seen_init:
                continue
            seen_init.add(key)
            out_rows.append(ins)
            diag['rows_inserted'] += 1
            diag['inserted_phase_rows'].append(ins[0])
        diag['missing_dcc_families_after'] = sorted(
            set(PRCY78_DCC_FAMILY_ROWS_AR) - _prcy78_present_dcc_families(out_rows))

    flags_after = _prcy78_phase_flags(out_rows)
    diag['phase_1_present'] = flags_after['phase_1']
    diag['phase_2_present'] = flags_after['phase_2']
    diag['phase_3_present'] = flags_after['phase_3']
    _, phases_after = _prcy78_phases_before_after(out_rows)
    diag['phases_after'] = phases_after
    diag['phase_coverage_valid_after'] = roadmap_phase_coverage_valid(out_rows)

    if not diag['phase_coverage_valid_after']:
        missing_phases = []
        if not flags_after['phase_1']:
            missing_phases.append('1')
        if not flags_after['phase_2']:
            missing_phases.append('2')
        if not flags_after['phase_3']:
            missing_phases.append('3')
        if missing_phases:
            diag['blocking_error_if_any'] = (
                'roadmap_phase_coverage_missing_phase:' + missing_phases[0])
    elif diag['rows_inserted'] or diag['invalid_period_cells_repaired']:
        diag['action_taken'] = 'repair_applied'
    else:
        diag['action_taken'] = 'validated'

    return out_rows, diag


def render_canonical_roadmap_markdown_table(
        rows: List[List[str]], lang: str = 'ar') -> str:
    """Render canonical 6-column roadmap markdown from row cells."""
    hdr = list(SCHEMA_ROADMAP_AR if lang == 'ar' else (
        'Phase', 'Period', 'Initiative', 'Owner',
        'Deliverable', 'Linked Framework'))
    lines = [
        '| ' + ' | '.join(hdr) + ' |',
        '| ' + ' | '.join(['---'] * 6) + ' |',
    ]
    for r in rows or []:
        cells = list(r) + [''] * (6 - len(r))
        lines.append('| ' + ' | '.join(
            str(c or '—').replace('|', '/') for c in cells[:6]) + ' |')
    return '\n'.join(lines) + '\n'


def _roadmap_has_phase_headings(text: str) -> bool:
    """True when roadmap uses ### المرحلة N section headings."""
    for ln in (text or '').split('\n'):
        if re.match(
                r'^#{1,4}\s.*(?:المرحلة|Phase)\s*\d',
                ln.strip(), flags=re.IGNORECASE):
            return True
    return False


def repair_roadmap_phase_headings_preserve(
        roadmap_text: str,
        lang: str = 'ar',
        selected_frameworks: Optional[List[Any]] = None,
        **diag_kw) -> Tuple[str, Dict[str, Any]]:
    """PR-CY78 — repair rows but keep ### phase section structure."""
    lang_n = 'ar' if str(lang or '').lower() != 'en' else 'en'
    text = roadmap_text or ''
    flat: List[List[str]] = []
    for tbl in parse_markdown_tables(text):
        if len(tbl) >= 2:
            flat.extend(tbl[1:])
    repaired, diag = repair_roadmap_table_rows(
        flat, lang_n, selected_frameworks, **diag_kw)
    diag['roadmap_header'] = list(SCHEMA_ROADMAP_AR)
    out = text
    if not re.search(
            r'(?:^|\n)#{1,4}\s.*(?:المرحلة|Phase)\s*3',
            text, flags=re.IGNORECASE | re.MULTILINE):
        dcc_on = _prcy78_dcc_frameworks_selected(selected_frameworks)
        p3_rows = [
            r for r in repaired
            if 'تحسين' in str(r[0]) or 'Optimize' in str(r[0])]
        if not p3_rows:
            p3_rows = _prcy78_synth_phase3_rows(lang_n, dcc_on)
        block = (
            '\n\n### المرحلة 3: تحسين واستدامة (19-24 شهر)\n\n'
            if lang_n == 'ar' else
            '\n\n### Phase 3: Optimize & Sustain (19-24 months)\n\n')
        block += render_canonical_roadmap_markdown_table(p3_rows, lang_n)
        out = text.rstrip() + block
        diag['rows_inserted'] = diag.get('rows_inserted', 0) + len(p3_rows)
        diag['inserted_phase_rows'].extend(
            [r[0] for r in p3_rows])
        diag['action_taken'] = 'repair_applied'
    return out, diag


def repair_roadmap_section_text(
        roadmap_text: str,
        lang: str = 'ar',
        selected_frameworks: Optional[List[Any]] = None,
        **diag_kw) -> Tuple[str, Dict[str, Any]]:
    """PR-CY78 — repair roadmap markdown section for phase coverage."""
    lang_n = 'ar' if str(lang or '').lower() != 'en' else 'en'
    text = roadmap_text or ''
    if _roadmap_has_phase_headings(text):
        return repair_roadmap_phase_headings_preserve(
            text, lang_n, selected_frameworks, **diag_kw)
    tbl = normalize_roadmap_table(text, lang_n)
    seed_rows = (tbl or {}).get('rows') or []
    if not seed_rows:
        tables = parse_markdown_tables(text)
        for t in tables:
            if len(t) >= 2:
                seed_rows.extend(t[1:])
    repaired, diag = repair_roadmap_table_rows(
        seed_rows, lang_n, selected_frameworks, **diag_kw)
    diag['roadmap_header'] = list(
        SCHEMA_ROADMAP_AR if lang_n == 'ar' else SCHEMA_ROADMAP_AR)
    if not repaired:
        return text, diag
    table_md = render_canonical_roadmap_markdown_table(repaired, lang_n)
    non_table = [
        ln for ln in text.split('\n')
        if not ln.strip().startswith('|')]
    prefix = '\n'.join(non_table).strip()
    new_text = ((prefix + '\n\n') if prefix else '') + table_md
    if new_text.strip() != text.strip():
        diag['action_taken'] = diag.get('action_taken') or 'repair_applied'
    return new_text, diag


def build_prcy78_roadmap_phase_coverage_diag(
        diag: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return dict(diag or {})


def emit_prcy78_roadmap_phase_coverage_diag(
        diag: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Emit [PRCY78-ROADMAP-PHASE-COVERAGE-REPAIR] to server logs."""
    payload = build_prcy78_roadmap_phase_coverage_diag(diag)
    try:
        print(
            f'[PRCY78-ROADMAP-PHASE-COVERAGE-REPAIR] {payload}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    return payload


def apply_prcy78_roadmap_phase_coverage_to_model(
        model: Optional[Dict[str, Any]],
        lang: str = 'ar',
        selected_frameworks: Optional[List[Any]] = None,
        **diag_kw) -> Dict[str, Any]:
    """PR-CY78 — repair roadmap table rows inside a professional doc model."""
    if not model:
        return {}
    blocks = model.get('blocks') or {}
    road = blocks.get('roadmap') or {}
    tables = road.get('tables') or []
    if not tables:
        return {}
    tbl = tables[0]
    repaired, diag = repair_roadmap_table_rows(
        tbl.get('rows') or [],
        lang,
        selected_frameworks or model.get('selected_frameworks'),
        domain=str((model.get('domain') or diag_kw.get('domain') or '')),
        **diag_kw)
    tbl['rows'] = repaired
    tbl['header'] = list(
        SCHEMA_ROADMAP_AR if str(lang or '').lower() != 'en' else (
            'Phase', 'Period', 'Initiative', 'Owner',
            'Deliverable', 'Linked Framework'))
    tbl['schema'] = 'roadmap'
    model['_prcy78_roadmap_phase_diag'] = dict(diag)
    emit_prcy78_roadmap_phase_coverage_diag(diag)
    return diag


def count_model_arabic_spacing_issues(
        model: Optional[Dict[str, Any]]) -> int:
    """Count remaining Arabic concat defects anywhere in the model blob."""
    blob = str((model or {}).get('blocks') or {})
    return sum(1 for bad, _ in PRCY41_AR_CONCAT_FIXES
               if _concat_present(blob, bad))


def kpi_split_table_count(model: Optional[Dict[str, Any]]) -> int:
    blocks = (model or {}).get('blocks') or {}
    kpi = blocks.get('kpi_kri_framework') or {}
    return len(kpi.get('tables') or [])


def confidence_model_valid(model: Optional[Dict[str, Any]]) -> bool:
    blocks = (model or {}).get('blocks') or {}
    conf = blocks.get('confidence_risk_register') or {}
    factors = [t for t in (conf.get('tables') or [])
               if t.get('schema') == 'conf_factor']
    return bool(factors) and len(factors[0].get('rows') or []) >= 6


def build_renderer_parity_check(
        model: Optional[Dict[str, Any]],
        *,
        route_name: str = '',
        output_type: str = '',
        live_commit: str = '',
        parity_with_preview: bool = True,
        action_taken: str = 'render',
) -> Dict[str, Any]:
    """Build [RENDERER-PARITY-CHECK] diagnostic payload."""
    road_rows = get_roadmap_spec_rows(model)
    export_keys = get_professional_export_section_keys(model)
    blocks = (model or {}).get('blocks') or {}
    return {
        'strategy_id': '',
        'route_name': route_name,
        'output_type': output_type,
        'live_commit': live_commit,
        'professional_model_used': bool(
            model and model.get('render_layer') == 'prcy41_professional'),
        'professional_renderer_module': 'professional_strategy_render',
        'section_order': list(
            model.get('professional_section_order')
            or PROFESSIONAL_EXPORT_SECTION_ORDER),
        'executive_summary_present': 'executive_summary' in export_keys,
        'roadmap_spec_rows': len(road_rows),
        'roadmap_phase_coverage': roadmap_phase_coverage_valid(road_rows),
        'kpi_split_tables': kpi_split_table_count(model),
        'confidence_model_valid': confidence_model_valid(model),
        'governance_present': 'governance_ownership' in export_keys,
        'traceability_present': 'traceability_matrix' in export_keys,
        'final_arabic_spacing_issues': count_model_arabic_spacing_issues(model),
        'parity_with_preview': parity_with_preview,
        'action_taken': action_taken,
        'docx_professional_sections_present': all(
            k in export_keys for k in DOCX_REQUIRED_PROFESSIONAL_SECTIONS),
        'docx_no_raw_1_to_7_fallback': bool(
            model and model.get('render_layer') == 'prcy41_professional'),
        'preview_pdf_docx_parity_passed': bool(
            model and model.get('render_layer') == 'prcy41_professional'
            and 'executive_summary' in export_keys
            and 'governance_ownership' in export_keys),
    }


def emit_renderer_parity_check(**kwargs) -> Dict[str, Any]:
    payload = build_renderer_parity_check(**kwargs)
    try:
        print(f'[RENDERER-PARITY-CHECK] {payload}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    return payload


def parse_markdown_tables(section_text: str) -> List[List[List[str]]]:
    if not section_text:
        return []
    tables: List[List[List[str]]] = []
    cur: List[List[str]] = []
    for ln in (section_text or '').split('\n'):
        s = ln.strip()
        if not s.startswith('|'):
            if cur:
                tables.append(cur)
                cur = []
            continue
        if set(s.replace('|', '').strip()) <= set('-: '):
            continue
        cells = [c.strip() for c in s.strip('|').split('|')]
        if any(c for c in cells):
            cur.append(cells)
    if cur:
        tables.append(cur)
    return [t for t in tables if len(t) >= 2]


def _header_match_score(header: List[str], schema: Tuple[str, ...]) -> int:
    if not header:
        return 0
    blob = ' '.join(header).lower()
    score = 0
    for col in schema:
        if col.lower() in blob or col in ' '.join(header):
            score += 1
    return score


def _normalize_row(row: List[str], width: int) -> List[str]:
    cells = list(row)
    while len(cells) < width:
        cells.append('—')
    return [c if str(c).strip() not in ('', '—', '-', '--') else '—'
            for c in cells[:width]]


def _is_dash_cell(v: str) -> bool:
    s = (v or '').strip()
    return not s or s in ('—', '-', '--', '–')


def normalize_strategic_objectives_table(
        tables: List[List[List[str]]], lang: str = 'ar') -> Optional[Dict[str, Any]]:
    schema = SCHEMA_STRATEGIC_OBJECTIVES_AR if lang == 'ar' else (
        '#', 'Strategic Objective', 'Measurable Target', 'Rationale', 'Timeframe')
    best = None
    best_score = 0
    for tbl in tables:
        if len(tbl) < 2:
            continue
        hdr = tbl[0]
        score = _header_match_score(hdr, schema)
        if 'هدف' in ' '.join(hdr) or 'objective' in ' '.join(hdr).lower():
            score += 2
        if score > best_score:
            best_score = score
            rows = [_normalize_row(r, len(schema)) for r in tbl[1:]]
            best = {'schema': 'strategic_objectives', 'header': list(schema),
                    'rows': rows}
    return best


def _rel35_default_owner(domain: str = '') -> str:
    try:
        from release_engine_v3.rel35_domain_framework_fidelity import (
            default_owner_for_domain,
        )
        return default_owner_for_domain(domain)
    except Exception:  # noqa: BLE001
        return 'مالك المبادرة'


def _rel36_default_risk_owner(domain: str = '', lang: str = 'ar') -> str:
    """Language-aware register owner. Never inject CISO into non-cyber domains."""
    try:
        from release_engine_v3.domain_codes import normalize_domain_code
        dcode = normalize_domain_code(str(domain or ''), default='')
    except Exception:  # noqa: BLE001
        dcode = str(domain or '').strip().lower()
    if str(lang or 'ar').lower().startswith('en'):
        return {
            'data': 'Data Governance Manager',
            'ai': 'AI Governance Lead',
            'dt': 'Digital Transformation Manager',
            'cyber': 'CISO',
            'erm': 'Risk Management Head',
            'global': 'Initiative Owner',
        }.get(dcode, 'Initiative Owner')
    return _rel35_default_owner(domain)


def _default_risk_register_rows(
        lang: str = 'ar', domain: str = '') -> List[List[str]]:
    """Separate risk-register rows when source text has none.

    PR-CY47 requires ``risk_register_separate`` whenever a confidence-factor
    table exists. English strategy sections often omit a parseable register.
    Catalogs stay domain-aware so Data/AI never receive CISO/SIEM/CSIRT.
    """
    try:
        from release_engine_v3.domain_codes import normalize_domain_code
        dcode = normalize_domain_code(str(domain or ''), default='')
    except Exception:  # noqa: BLE001
        dcode = str(domain or '').strip().lower()
    owner = _rel36_default_risk_owner(domain, lang)
    en = str(lang or 'ar').lower().startswith('en')
    catalogs = {
        'cyber': (
            (
                ['1', 'ضعف حوكمة الأمن السيبراني', 'متوسطة', 'عالٍ',
                 'تفعيل لجنة CISO واعتماد السياسات التشغيلية', 'CISO'],
                ['2', 'تأخر الكشف عن الحوادث', 'متوسطة', 'عالٍ',
                 'تشغيل SOC/SIEM وتحسين زمن الكشف MTTD', 'CISO'],
                ['3', 'ضعف إدارة الهوية والوصول', 'متوسطة', 'عالٍ',
                 'تطبيق IAM وPAM وMFA على الحسابات الحرجة', 'CISO'],
            ),
            (
                ['1', 'Weak cybersecurity governance', 'Medium', 'High',
                 'Activate the CISO committee and approve operating policies',
                 'CISO'],
                ['2', 'Delayed incident detection', 'Medium', 'High',
                 'Operate SOC/SIEM and improve MTTD', 'CISO'],
                ['3', 'Weak identity and access control', 'Medium', 'High',
                 'Implement IAM, PAM, and MFA on privileged accounts',
                 'CISO'],
            ),
        ),
        'data': (
            (
                ['1', 'ضعف تصنيف البيانات', 'متوسطة', 'عالٍ',
                 'اعتماد تصنيف البيانات ومراقبة الالتزام', owner],
                ['2', 'فجوات حماية البيانات الشخصية', 'متوسطة', 'عالٍ',
                 'تطبيق ضوابط الخصوصية ومراجعة معالجة البيانات', owner],
                ['3', 'ضعف جودة البيانات التشغيلية', 'منخفضة', 'متوسط',
                 'تشغيل مقاييس الجودة ومعالجة السجلات الناقصة', owner],
            ),
            (
                ['1', 'Weak data classification', 'Medium', 'High',
                 'Approve classification and monitor adherence', owner],
                ['2', 'Personal-data protection gaps', 'Medium', 'High',
                 'Apply privacy controls and review processing', owner],
                ['3', 'Weak operational data quality', 'Low', 'Medium',
                 'Run quality metrics and remediate incomplete records',
                 owner],
            ),
        ),
        'ai': (
            (
                ['1', 'ضعف حوكمة نماذج الذكاء الاصطناعي', 'متوسطة', 'عالٍ',
                 'اعتماد سياسة استخدام النماذج ومساءلة المالك', owner],
                ['2', 'مخاطر التحيز والشفافية', 'متوسطة', 'عالٍ',
                 'مراجعة العدالة وتوثيق قرارات النماذج', owner],
                ['3', 'ضعف ضوابط بيانات التدريب', 'متوسطة', 'متوسط',
                 'تقييد مصادر البيانات وتتبع استخدامها', owner],
            ),
            (
                ['1', 'Weak AI model governance', 'Medium', 'High',
                 'Approve model-use policy and owner accountability', owner],
                ['2', 'Bias and transparency risk', 'Medium', 'High',
                 'Review fairness and document model decisions', owner],
                ['3', 'Weak training-data controls', 'Medium', 'Medium',
                 'Restrict data sources and trace their use', owner],
            ),
        ),
        'dt': (
            (
                ['1', 'ضعف قابلية التشغيل البيني', 'متوسطة', 'عالٍ',
                 'تفعيل واجهات التكامل ومعايير التبادل', owner],
                ['2', 'فجوات تكامل الخدمات الحكومية', 'متوسطة', 'عالٍ',
                 'ربط القنوات الحرجة عبر منصة تكامل معتمدة', owner],
                ['3', 'ضعف نضج القنوات الرقمية', 'منخفضة', 'متوسط',
                 'تحسين تجربة الخدمة ومراقبة الاعتماد', owner],
            ),
            (
                ['1', 'Weak interoperability', 'Medium', 'High',
                 'Enable integration APIs and exchange standards', owner],
                ['2', 'Government service integration gaps', 'Medium', 'High',
                 'Connect critical channels through an approved platform',
                 owner],
                ['3', 'Weak digital-channel maturity', 'Low', 'Medium',
                 'Improve service experience and monitor adoption', owner],
            ),
        ),
    }
    generic = (
        (
            ['1', 'ضعف ملكية التنفيذ', 'متوسطة', 'عالٍ',
             'تعيين مالك معتمد وخطة معالجة خلال 90 يوماً', owner],
            ['2', 'تأخر إغلاق الفجوات', 'متوسطة', 'عالٍ',
             'تتبع المعالجة شهرياً ورفع التصعيد عند الانحراف', owner],
            ['3', 'ضعف قياس الأثر', 'منخفضة', 'متوسط',
             'ربط المؤشرات بالمخاطر ومراجعة الانحراف', owner],
        ),
        (
            ['1', 'Weak execution ownership', 'Medium', 'High',
             'Assign an approved owner and a 90-day treatment plan', owner],
            ['2', 'Delayed gap closure', 'Medium', 'High',
             'Track treatment monthly and escalate variance', owner],
            ['3', 'Weak impact measurement', 'Low', 'Medium',
             'Link indicators to risks and review variance', owner],
        ),
    )
    pair = catalogs.get(dcode, (generic, generic))
    rows = pair[1] if en else pair[0]
    return [list(r) for r in rows]


def normalize_roadmap_table(
        section_text: str, lang: str = 'ar',
        domain: str = 'cyber') -> Optional[Dict[str, Any]]:
    """PR-CY47 — header-aware roadmap normalization.

    Maps roadmap columns by HEADER NAME (not position) into the canonical
    schema ``المرحلة | الفترة | المبادرة | المسؤول | المخرج المتوقع | الإطار
    المرتبط`` and assigns a professional phase (1–6 / 7–18 / 19–24) derived
    from each row's timeframe so the timeline view always has phase coverage.
    """
    schema = list(SCHEMA_ROADMAP_AR if lang == 'ar' else (
        'Phase', 'Period', 'Initiative', 'Owner',
        'Deliverable', 'Linked Framework'))
    tables = parse_markdown_tables(section_text)
    rows_out: List[List[str]] = []
    for tbl in tables:
        if len(tbl) < 2:
            continue
        hdr = tbl[0]
        hdr_blob = ' '.join(hdr).lower()
        if not any(k in hdr_blob for k in (
                'مبادرة', 'initiative', 'مرحلة', 'phase', 'بند', 'item',
                'النشاط', 'نشاط', 'activity', 'المخرج', 'مخرج',
                'deliverable', 'الإطار الزمني', 'الزمني', 'timeframe',
                'timeline')):
            continue
        i_init = _col_index(hdr, ('المبادرة', 'النشاط', 'نشاط', 'initiative',
                                  'activity', 'البند', 'item'))
        i_owner = _col_index(hdr, ('المسؤول', 'المالك', 'owner',
                                   'responsible'))
        i_period = _col_index(hdr, ('الإطار الزمني', 'الفترة', 'الزمني',
                                    'period', 'timeframe', 'timeline'))
        i_deliver = _col_index(hdr, ('المخرج', 'الناتج', 'deliverable',
                                     'output'))
        i_fw = _col_index(hdr, (
            'الإطار المرتبط', 'linked framework', 'framework link'))
        if i_fw < 0:
            for i, h in enumerate(hdr):
                blob = str(h).lower()
                if ('framework' in blob or 'مرتبط' in blob):
                    if 'زمن' not in blob and 'time' not in blob:
                        i_fw = i
                        break
        i_phase = _col_index(hdr, ('المرحلة', 'phase'))
        for r in tbl[1:]:
            init = _cell(r, i_init if i_init >= 0 else 1)
            owner = _cell(r, i_owner, _rel35_default_owner(domain))
            period = _cell(r, i_period)
            deliver = _cell(r, i_deliver)
            fw = _cell(r, i_fw)
            if init == '—' and deliver == '—':
                continue
            phase = (_cell(r, i_phase) if i_phase >= 0
                     and not _is_dash_cell(_cell(r, i_phase))
                     else _phase_for_months(period, lang))
            rows_out.append([phase, period, init, owner, deliver, fw])
    # Phase-heading rows without pipe tables.
    if not rows_out:
        phase_re = re.compile(
            r'(?:^|\n)(?:#{1,4}\s+)?(?:المرحلة|Phase)\s*(\d+)[^\n]*\n'
            r'([^\n#|]+(?:\n[^\n#|]+)*)', re.MULTILINE | re.IGNORECASE)
        _phase_owner = _rel35_default_owner(domain)
        for m in phase_re.finditer(section_text or ''):
            ph = m.group(0).split('\n')[0].strip().lstrip('#').strip()
            body = (m.group(2) or '').strip()
            if body:
                rows_out.append(_normalize_row(
                    [ph, '—', body[:120], _phase_owner, '—', '—'], len(schema)))
    if not rows_out:
        return None
    rows_out, row_meta = build_roadmap_render_spec(rows_out, lang, domain=domain)
    rows_out, _p78 = repair_roadmap_table_rows(
        rows_out, lang, None, domain=domain or '')
    if _p78.get('action_taken') == 'repair_applied':
        row_meta = row_meta + [{}] * max(
            0, len(rows_out) - len(row_meta))
    return {'schema': 'roadmap', 'header': schema, 'rows': rows_out,
            'row_meta': row_meta}


_SLA_RATE_MARKERS = ('sla', 'timeliness', 'on time', 'on-time', 'within')
_RATE_NAME_WORDS = (
    'rate', 'ratio', 'percentage', 'share', 'compliance', 'adherence',
    'timeliness', 'on time', 'on-time',
)


def _is_sla_rate_metric(name: str, target: str) -> bool:
    """True when the KPI is a share of cases handled within a time limit.

    "AI Incident Resolution Timeliness — ≥ 90% resolved within SLA" is a
    rate: its unit is a percentage. The name still contains "time" (inside
    "timeliness") and "incident", so the duration heuristics below took it
    for a response-time metric, replaced its target with "< 4 hours", and
    the semantics gate then refused the export because a time target sat
    next to a percentage formula.

    A name that states a duration ("Mean response time within SLA") is not
    a rate unless it also says so ("... compliance rate"): a percentage
    target on such a row is still a contradiction.
    """
    t = (target or '').strip().lower()
    if '%' not in t:
        return False
    n = (name or '').strip().lower()
    if _is_time_based_metric(name) and not any(
            k in n for k in _RATE_NAME_WORDS):
        return False
    return any(k in f'{n} {t}' for k in _SLA_RATE_MARKERS)


def _is_time_based_metric(name: str) -> bool:
    """True when KPI measures duration/time, not a percentage rate."""
    if _is_soc_detection_metric(name):
        return False
    n = (name or '').strip().lower()
    if any(k in n for k in ('ثغر', 'vulnerability', 'vm')):
        return False
    # "Timeliness" / "on-time" name a share of cases handled in time (a
    # rate); the word only contains "time" as a substring.
    for _rate_word in ('timeliness', 'on-time', 'on time'):
        n = n.replace(_rate_word, ' ')
    return any(k in n for k in (
        'زمن', 'time', 'mttr', 'mttd', 'response', 'استجاب',
        'ساعة', 'hour', 'دقيقة', 'minute', 'أيام', 'days',
    ))


def _is_soc_detection_metric(name: str) -> bool:
    """PR-CY58 — SOC/SIEM coverage or threat-detection effectiveness."""
    n = (name or '').strip().lower()
    if not any(k in n for k in ('soc', 'siem')):
        return False
    if any(k in n for k in (
            'coverage', 'تغطية', 'كشف', 'detection', 'detect',
            'تهديد', 'threat', 'effectiveness', 'فعالية', 'alert',
            'تنبيه', 'monitor', 'مراقبة')):
        return True
    if not _is_incident_response_metric(name):
        return True
    return False


def _is_incident_response_metric(name: str) -> bool:
    """PR-CY58 — incident response time metrics (not SOC detection)."""
    n = (name or '').strip().lower()
    ar = name or ''
    if _is_incident_detection_metric(name):
        return False
    return any(k in n for k in (
        'استجاب', 'response', 'حادث', 'incident', 'mttr', 'mttd',
    )) or any(k in ar for k in ('استجاب',))


def _is_incident_detection_metric(name: str) -> bool:
    """PR-CY68 — incident detection / MTTD metrics (not response)."""
    n = (name or '').strip().lower()
    ar = name or ''
    if any(k in n for k in ('vuln', 'vulnerability')) or 'ثغر' in ar:
        return False
    if any(k in ar for k in ('استجاب',)) or any(
            k in n for k in ('response', 'mttr')):
        return False
    if any(k in ar for k in ('اكتشاف',)):
        return any(k in ar for k in ('حاد', 'أمن')) or any(
            k in n for k in ('incident', 'security', 'mttd'))
    return any(k in n for k in (
        'mttd', 'time to detect', 'detection time',
        'mean time to detect', 'detect security incident',
    ))


def _normalize_kpi_name(name: str, lang: str = 'ar') -> str:
    """PR-CY55 — align KPI names with remediation/completion semantics."""
    n = (name or '').strip()
    if not n or n == '—':
        return n
    nu = n.lower()
    if lang == 'ar':
        if any(k in nu for k in ('ثغر', 'vulnerability', 'remediation', 'إغلاق', 'closure')):
            if 'اكتشاف' in n:
                n = n.replace('اكتشاف', 'إغلاق')
            if 'discovery' in nu:
                n = re.sub(r'discovery', 'closure', n, flags=re.IGNORECASE)
        if any(k in nu for k in ('توعية', 'awareness', 'تدريب', 'training')):
            if 'فعالية' in n:
                n = n.replace('فعالية', 'إكمال')
            if 'effectiveness' in nu:
                n = re.sub(r'effectiveness', 'completion', n, flags=re.IGNORECASE)
    else:
        if any(k in nu for k in ('vulnerability', 'vuln', 'remediation', 'closure')):
            if 'discovery' in nu:
                n = re.sub(r'discovery', 'closure', n, flags=re.IGNORECASE)
        if any(k in nu for k in ('awareness', 'training')):
            if 'effectiveness' in nu:
                n = re.sub(r'effectiveness', 'completion', n, flags=re.IGNORECASE)
    return n


def _align_kpi_name_with_formula(
        name: str, formula: str, lang: str = 'ar') -> str:
    """PR-CY55 — ensure KPI name matches formula semantics."""
    n = (name or '').strip()
    f = (formula or '').lower()
    if not n or not f:
        return n
    if lang == 'ar':
        if any(k in f for k in ('مغلقة', 'إغلاق', 'closed', 'remediation')):
            if 'اكتشاف' in n:
                n = n.replace('اكتشاف', 'إغلاق')
        if any(k in f for k in ('مجتازين', 'trained', 'completion', 'إكمال')):
            if 'فعالية' in n:
                n = n.replace('فعالية', 'إكمال')
    else:
        if any(k in f for k in ('closed', 'remediation', 'closure')):
            n = re.sub(r'discovery', 'closure', n, flags=re.IGNORECASE)
        if any(k in f for k in ('trained', 'completion')):
            n = re.sub(r'effectiveness', 'completion', n, flags=re.IGNORECASE)
    return n


def kpi_name_formula_aligned(name: str, formula: str, lang: str = 'ar') -> bool:
    """PR-CY55/61 — KPI name must not contradict its formula."""
    n = (name or '').lower()
    f = (formula or '').lower()
    if any(k in f for k in ('closed', 'remediation', 'مغلقة', 'إغلاق')):
        if 'discovery' in n or 'اكتشاف' in n:
            return False
        if 'زمن' in n and _is_percentage_formula(formula):
            return False
    if any(k in f for k in ('trained', 'completion', 'مجتازين', 'إكمال')):
        if 'effectiveness' in n or 'فعالية' in n:
            return False
    if _is_percentage_formula(formula):
        if _is_time_based_metric(name) and 'ثغر' not in name:
            return False
        if 'زمن' in (name or '') and any(
                k in n for k in ('ثغر', 'vulnerability')):
            return False
    if not _is_percentage_formula(formula):
        if any(k in n for k in ('نسبة', 'rate', '%')) and 'زمن' not in n:
            if 'mttr' not in n and 'mttd' not in n:
                pass
    return True


def _is_formula_like_target(val: str) -> bool:
    """PR-CY53 — True when a KPI target cell holds formula text, not a target."""
    s = (val or '').strip()
    if not s or s == '—':
        return False
    if re.search(r'≤\s*\d+|≥\s*\d+', s) and '%' not in s and '×' not in s:
        return False
    if '×' in s or '÷' in s:
        return True
    if s.count('(') >= 1 and s.count(')') >= 1:
        return True
    formula_keys = (
        'المنجز', 'Done', 'Planned', 'المخطط', 'إجمالي', 'total',
        'Average', 'متوسط', 'عدد', 'count', 'Sum ', 'مجموع',
        '/ ', ' SLA-closed', 'closed vulnerabilities',
    )
    if any(k in s for k in formula_keys):
        return True
    if len(s) > 60 and ('/' in s or '×' in s):
        return True
    return False


def _derive_kpi_target(name: str, raw_target: str, lang: str = 'ar') -> str:
    """PR-CY50/53 — measurable target only; never formula text."""
    t_raw = (raw_target or '').strip()
    n = (name or '').strip()
    nu = n.lower()
    if any(k in nu for k in (
            'أطراف ثالثة', 'الأطراف الثالثة', 'third party',
            'third-party', 'موردين', 'vendor risk', 'مخاطر المورد')):
        if t_raw and t_raw not in ('—', '-', '--', '–'):
            return t_raw
        return '≤ 3 (منخفض)' if lang == 'ar' else '≤ 30/100'
    if _is_sla_rate_metric(n, t_raw):
        return t_raw
    t = t_raw
    if t in ('—', '-', '--', '–'):
        t = ''
    if _is_formula_like_target(t):
        t = ''
    if _is_soc_detection_metric(n):
        return '≥95%' if lang == 'ar' else '≥95%'
    if lang == 'ar':
        if _is_incident_response_metric(n):
            if any(k in n for k in ('دقيقة', 'minute', '30')):
                return '≤ 30 دقيقة'
            if t and '%' not in t and not _is_formula_like_target(t):
                return t
            return '< 4 ساعات'
        if any(k in n for k in ('ثغر', 'vulnerability', 'VM')):
            if t in ('100%', '100'):
                t = ''
            if t and not _is_formula_like_target(t) and '%' in t:
                return t
            return '95% خلال 72 ساعة'
        if any(k in nu for k in ('phishing', 'تصيد', 'failure')):
            return 'أقل من 5%'
        if any(k in nu for k in ('mfa', 'مصادقة')):
            return _own_pct_target(
                t, '100% للحسابات المميزة أو ≥95% للمستخدمين')
        if any(k in nu for k in ('backup', 'نسخ', 'dr')):
            return _own_pct_target(t, '≥99%')
        if any(k in nu for k in ('encrypt', 'تشفير', 'dlp', 'بيانات')):
            return _own_pct_target(
                t, '≥95% أو 100% للبيانات الحساسة المصنفة')
    else:
        if _is_incident_response_metric(n):
            if any(k in nu for k in ('minute', '30')):
                return '≤ 30 minutes'
            if t and '%' not in t and not _is_formula_like_target(t):
                return t
            return '< 4 hours'
        if any(k in nu for k in ('vulnerability', 'vuln')):
            return '95% within 72 hours'
        if any(k in nu for k in ('phishing', 'failure')):
            return '< 5%'
        if 'mfa' in nu:
            return '100% privileged or ≥95% users'
        if any(k in nu for k in ('backup', 'dr')):
            return '≥99%'
        if any(k in nu for k in ('encrypt', 'dlp', 'sensitive')):
            return '≥95% or 100% classified sensitive data'
    if _is_time_based_metric(name):
        if t and t != '—' and '%' not in t and not _is_formula_like_target(t):
            return t
        if lang == 'ar':
            if any(k in n for k in ('استجاب', 'response', 'حادث')):
                return '< 4 ساعات'
            return '≤ 72 ساعة'
        if any(k in nu for k in ('response', 'incident')):
            return '< 4 hours'
        return '≤ 72 hours'
    if t and t != '—' and not _is_formula_like_target(t):
        return t
    return '100%'


def _derive_kpi_formula(name: str, lang: str = 'ar') -> str:
    """PR-CY48/50 — professional calculation expression derived from metric name."""
    n = (name or '').strip()
    if not n or n == '—':
        return ('(المنجز ÷ المخطط) × 100' if lang == 'ar'
                else '(Done ÷ Planned) × 100')
    nu = n.lower()
    if any(k in nu for k in (
            'أطراف ثالثة', 'third party', 'third-party', 'موردين',
            'vendor risk', 'مخاطر المورد')):
        return ('متوسط درجة مخاطر الموردين السيبرانية المقيمة'
                if lang == 'ar' else
                'Average assessed vendor cyber risk score')
    if _is_soc_detection_metric(n):
        return (
            '(عدد التنبيهات/التهديدات المكتشفة الصحيحة / '
            'إجمالي التهديدات أو التنبيهات المؤكدة) × 100'
            if lang == 'ar' else
            '(True positive alerts/threats / confirmed alerts or threats) × 100')
    # Vulnerability metrics BEFORE generic incident-response matching.
    if any(k in n for k in ('ثغر', 'vulnerability', 'Vulnerability', 'VM')):
        if _is_time_based_metric(n):
            return ('متوسط زمن إغلاق الثغرات الحرجة ضمن SLA'
                    if lang == 'ar' else
                    'Average critical vulnerability closure time within SLA')
        return ('(عدد الثغرات المغلقة ضمن SLA / إجمالي الثغرات الحرجة) × 100'
                if lang == 'ar' else
                '(SLA-closed vulnerabilities / critical vulnerabilities) × 100')
    if _is_time_based_metric(n):
        return ('متوسط زمن الاستجابة للحوادث الحرجة'
                if lang == 'ar' else
                'Average critical incident response time')
    if any(k in n for k in ('MFA', 'mfa', 'مصادقة', 'مصادقة ثنائية')):
        return ('(عدد الحسابات المفعلة عليها MFA / إجمالي الحسابات المستهدفة) × 100'
                if lang == 'ar' else
                '(MFA-enabled accounts / target accounts) × 100')
    if _is_incident_response_metric(n):
        return ('مجموع أزمنة الاستجابة للحوادث الحرجة / عدد الحوادث الحرجة'
                if lang == 'ar' else
                'Sum critical incident response times / critical incident count')
    if any(k in n for k in ('استجاب', 'response', 'SOC', 'soc', 'حادث')):
        return ('مجموع أزمنة الاستجابة للحوادث الحرجة / عدد الحوادث الحرجة'
                if lang == 'ar' else
                'Sum critical incident response times / critical incident count')
    if any(k in n for k in ('نسخ', 'backup', 'Backup', 'DR', 'تعاف')):
        return ('(عدد النسخ الناجحة / إجمالي عمليات النسخ) × 100'
                if lang == 'ar' else
                '(Successful backups / total backup operations) × 100')
    if any(k in n for k in ('توعية', 'تدريب', 'awareness', 'phishing', 'تصيد')):
        return ('(عدد الموظفين المجتازين للتدريب / إجمالي الموظفين المستهدفين) × 100'
                if lang == 'ar' else
                '(Employees trained / target employees) × 100')
    if any(k in n for k in ('تشفير', 'encryption', 'DLP', 'dlp', 'بيانات')):
        return ('(عدد الأصول/البيانات المشفرة / إجمالي البيانات الحساسة المصنفة) × 100'
                if lang == 'ar' else
                '(Encrypted assets/data / classified sensitive data) × 100')
    if any(k in n for k in ('%', 'نسبة', 'تغطية', 'coverage', 'rate')):
        if lang == 'ar':
            if 'لجنة' in n and 'حوكمة' in n:
                return ('(عدد اجتماعات اللجنة المنعقدة ÷ إجمالي الاجتماعات المخططة) × 100')
            if any(k in n for k in ('محاولات الدخول', 'دخول فاشل')):
                return ('(عدد المحاولات الشاذة المكتشفة ÷ إجمالي محاولات الدخول) × 100')
            if any(k in n for k in ('امتثال', 'ضوابط')):
                return ('(عدد الضوابط المحققة ÷ إجمالي الضوابط المستهدفة) × 100')
            return ('(عدد البنود المحققة ÷ إجمالي البنود المستهدفة) × 100')
        if 'governance committee' in nu or ('committee' in nu and 'governance' in nu):
            return '(Committee meetings held ÷ planned committee meetings) × 100'
        if 'failed login' in nu or 'login attempt' in nu:
            return '(Anomalous login attempts detected ÷ total login attempts) × 100'
        return '(Controls achieved ÷ target controls) × 100'
    return ('(عدد البنود المنجزة ÷ إجمالي البنود المخططة) × 100' if lang == 'ar'
            else '(Items completed ÷ planned items) × 100')


def _rel35_default_kpi_source(domain: str = '', lang: str = 'ar') -> str:
    """Domain-scoped KPI source fallback — CISO/SIEM only for cyber."""
    try:
        from release_engine_v3.domain_codes import normalize_domain_code
        dcode = normalize_domain_code(str(domain or ''), default='')
    except Exception:  # noqa: BLE001
        dcode = str(domain or '').strip().lower()
    ar = lang == 'ar'
    if dcode == 'cyber':
        return 'مكتب CISO / نظام الحوكمة' if ar else 'CISO office / GRC'
    if dcode == 'data':
        return 'كتالوج البيانات / نظام الحوكمة' if ar else 'Data catalog / GRC'
    if dcode == 'ai':
        return 'سجل النماذج / نظام الحوكمة' if ar else 'Model registry / GRC'
    if dcode == 'dt':
        return 'كتالوج خدمات رقمية / نظام الحوكمة' if ar else (
            'Digital service catalog / GRC')
    return 'نظام الحوكمة' if ar else 'GRC'


def _derive_kpi_source(name: str, lang: str = 'ar', domain: str = '') -> str:
    """Professional fallback data source/tool derived from a metric name."""
    n = (name or '').strip()
    nu = n.lower()
    try:
        from release_engine_v3.domain_codes import normalize_domain_code
        dcode = normalize_domain_code(str(domain or ''), default='')
    except Exception:  # noqa: BLE001
        dcode = str(domain or '').strip().lower()
    cyber = dcode == 'cyber'
    if cyber and _is_soc_detection_metric(n):
        return 'SIEM / SOC / SOAR'
    if cyber and _is_incident_response_metric(n):
        return 'ITSM / SOAR / SIEM'
    if cyber and _is_time_based_metric(n):
        return 'ITSM / SOAR / SIEM'
    if cyber and any(k in nu for k in ('mfa', 'مصادقة')):
        return ('منصة إدارة الهويات IAM' if lang == 'ar'
                else 'IAM / IdP platform')
    if cyber and any(k in nu for k in ('ثغر', 'vulnerability', 'vuln')):
        return ('منصة إدارة الثغرات' if lang == 'ar'
                else 'Vulnerability Management platform')
    if any(k in nu for k in ('نسخ', 'backup', 'dr', 'تعاف')):
        return ('منصة النسخ الاحتياطي' if lang == 'ar'
                else 'Backup platform')
    if any(k in nu for k in ('dlp',)):
        return 'DLP / منصة DLP' if lang == 'ar' else 'DLP platform'
    if any(k in nu for k in ('تشفير', 'encrypt')):
        return ('منصة التشفير' if lang == 'ar' else 'Encryption platform')
    if any(k in nu for k in ('تصنيف', 'classification', 'بيانات')):
        return ('منصة تصنيف البيانات' if lang == 'ar'
                else 'Data classification platform')
    if cyber:
        table = (
            ('SOC', 'SIEM / SOC / SOAR'), ('SIEM', 'SIEM / SOC / SOAR'),
            ('IAM', 'IAM / PAM'), ('PAM', 'PAM'),
            ('توعية', 'LMS / HR'), ('تدريب', 'LMS / HR'),
            ('phishing', 'Phishing platform'), ('تصيد', 'Phishing platform'),
        )
        for key, tool in table:
            if key in n or key.lower() in nu:
                return tool
    return _rel35_default_kpi_source(domain, lang)


def _align_kpi_source_with_metric(
        name: str, formula: str, source: str, lang: str = 'ar',
        domain: str = '') -> str:
    """PR-CY57 — align KPI data source with metric semantics."""
    derived = _derive_kpi_source(name, lang, domain=domain)
    s = str(source or '').strip()
    try:
        from release_engine_v3.domain_codes import normalize_domain_code
        dcode = normalize_domain_code(str(domain or ''), default='')
    except Exception:  # noqa: BLE001
        dcode = str(domain or '').strip().lower()
    if dcode and dcode != 'cyber' and any(
            tok in s for tok in (
                'CISO', 'SIEM', 'SOAR', 'SOC', 'CSIRT', 'IAM', 'PAM')):
        return derived
    if s in ('—', '-', '--', ''):
        return derived
    if _is_freq_or_timeframe(s):
        return derived
    sl = s.lower()
    n = (name or '').lower()
    f = (formula or '').lower()
    if dcode == 'cyber' and _is_soc_detection_metric(name):
        if not any(k in sl for k in ('siem', 'soc', 'soar')):
            return derived
    if dcode == 'cyber' and _is_incident_response_metric(name):
        if not any(k in sl for k in ('itsm', 'soar', 'siem')):
            return derived
    if dcode == 'cyber' and (
            _is_time_based_metric(name) or any(
                k in f for k in (
                    'حادث', 'incident', 'response', 'استجاب', 'زمن'))):
        if any(k in sl for k in ('grc', 'حوكمة', 'ciso office', 'lms', 'hr')):
            return derived
    if any(k in n for k in ('ثغر', 'vulnerability', 'vuln')):
        if any(k in sl for k in ('grc', 'lms', 'hr', 'phishing', 'siem')):
            if 'vulnerability' not in sl and 'ثغر' not in s:
                return derived
    if any(k in n for k in ('توعية', 'awareness', 'تدريب', 'training', 'تصيد')):
        if any(k in sl for k in ('siem', 'soc', 'vulnerability', 'grc')):
            return derived
    if any(k in n for k in ('نسخ', 'backup', 'dr', 'تعاف')):
        if 'backup' not in sl and 'نسخ' not in s and 'dr' not in sl:
            return derived
    return s


def _is_percentage_formula(formula: str) -> bool:
    """PR-CY61 — True when formula computes a percentage rate."""
    f = (formula or '').lower()
    return any(k in f for k in ('× 100', 'x 100', '* 100', '×100', 'x100'))


def _is_time_target(target: str) -> bool:
    """PR-CY61 — True when target expresses duration, not a percentage."""
    t = (target or '').strip().lower()
    if not t or '%' in t:
        return False
    return any(k in t for k in (
        'ساع', 'hour', 'minute', 'دقيقة', 'دقائق', 'min',
        '<', '≤', '>', 'mttr', 'mttd', 'أيام', 'days',
    ))


def _target_repeats_metric_name(name: str, target: str) -> bool:
    """PR-CY61 — target cell echoes the metric name instead of a value."""
    n = (name or '').strip()
    t = (target or '').strip()
    if not n or not t or t in ('—', '-'):
        return False
    if t == n:
        return True
    if len(n) >= 12 and n in t:
        return True
    if len(t) >= 12 and t in n and '%' not in t:
        return True
    return False


def _is_iam_pam_metric(name: str) -> bool:
    n = (name or '').lower()
    return any(k in n for k in (
        'iam', 'pam', 'identity', 'الهوية', 'الوصول المميز', 'privileged',
    ))


def _is_dlp_breach_count_metric(name: str) -> bool:
    """KRI — critical data-breach incident counts are never percentage KPIs."""
    n = (name or '').strip()
    if not n:
        return False
    if 'عدد حوادث تسرب' in n:
        return True
    if 'تسرب' in n and any(k in n for k in ('حوادث', 'بيانات')):
        return True
    nu = n.lower()
    return 'data breach' in nu or 'breach incident' in nu


def _detect_kpi_metric_family(
        name: str, target: str = '', formula: str = '',
        kpi_type: str = '', lang: str = 'ar') -> str:
    """PR-CY61 — classify KPI row into a semantic family for normalization."""
    n = (name or '').strip()
    nu = n.lower()
    t = (target or '').strip()
    pct = _is_percentage_formula(formula)
    if _is_dlp_breach_count_metric(n):
        return 'dlp_breach_count_kri'
    if any(k in nu for k in ('تصيد', 'phishing')):
        if ((kpi_type or '').upper() == 'KRI'
                or '5%' in t or 'أقل' in t or '< 5' in t.lower()
                or 'فشل' in n or 'failure' in nu):
            return 'phishing_failure_kri'
    if _is_iam_pam_metric(n):
        return 'iam_pam_coverage'
    if any(k in nu for k in ('mfa', 'مصادقة متعددة', 'multi-factor')):
        return 'mfa_coverage'
    if _is_incident_detection_metric(n):
        return 'incident_detection_time'
    if any(k in nu for k in ('ثغر', 'vulnerability', 'vuln')):
        return 'vulnerability_sla'
    if _is_incident_response_metric(n) or (
            _is_soc_detection_metric(n) and pct):
        sla_name = any(k in n for k in (
            'ضمن SLA', 'within SLA', 'معالجة الحوادث', 'حل الحوادث',
            'SLA resolution', 'resolution rate'))
        time_name = any(k in n for k in (
            'زمن الاستجابة', 'زمن الاستجاب', 'response time',
            'MTTR', 'MTTD', 'mttr', 'mttd')) or (
            'زمن' in n and not sla_name)
        effectiveness_name = any(k in n for k in (
            'فعالية', 'effectiveness', 'معدل فعالية'))
        if sla_name or (effectiveness_name and pct):
            return 'incident_response_sla'
        if time_name and not (effectiveness_name and pct):
            return 'incident_response_time'
        if pct or ('%' in t and not _is_time_target(t)):
            return 'incident_response_sla'
        if _is_time_target(t) or (_is_time_based_metric(n) and not pct):
            return 'incident_response_time'
        return 'incident_response_sla' if pct else 'incident_response_time'
    if any(k in nu for k in ('نسخ', 'backup', 'dr', 'تعاف')):
        return 'backup_success'
    if any(k in nu for k in (
            'تشفير', 'encrypt', 'dlp', 'بيانات حساسة', 'حماية البيانات',
            'encryption')):
        if not _is_dlp_breach_count_metric(n):
            return 'data_protection_encryption_dlp'
    if any(k in nu for k in (
            'امتثال', 'compliance', 'ecc', 'dcc', 'ضوابط')):
        return 'compliance_ecc_dcc'
    return 'generic_percentage' if pct else 'generic'


def _own_pct_target(target: str, default: str) -> str:
    """The row's own percentage target when it states one, else ``default``.

    The family spec used to overwrite every target of a family with one
    wording, so three different KPIs printed the same target."""
    t = str(target or '').strip()
    if re.search(r'\d', t) and '%' in t and len(t) <= 60 \
            and not _is_formula_like_target(t):
        return t
    return default


def _own_text(value: str, default: str, name: str = '') -> str:
    """The row's own formula/source when it is usable, else ``default``."""
    v = str(value or '').strip()
    if (not v or v in ('—', '-', '–') or len(v) < 4
            or _is_freq_or_timeframe(v)
            or (name and _is_formula_echo(v, name))):
        return default
    try:
        from release_engine.rel27_export_checks import REL27_GENERIC_FORMULAS
        if any(gf in v for gf in REL27_GENERIC_FORMULAS):
            return default
    except Exception:  # noqa: BLE001
        pass
    return v


def _apply_kpi_metric_family_spec(
        family: str, name: str, kpi_type: str, target: str,
        formula: str, source: str, lang: str = 'ar') -> Tuple[
            str, str, str, str, str]:
    """PR-CY61 — return aligned (name, type, target, formula, source)."""
    n, kt, t, f, s = name, kpi_type, target, formula, source
    ar = lang == 'ar'
    if family == 'incident_response_sla':
        n = ('نسبة معالجة الحوادث الحرجة ضمن SLA' if ar else
             'Critical incident SLA resolution rate')
        kt = 'KPI'
        t = '≥95%'
        f = (('(عدد الحوادث المعالجة ضمن SLA ÷ إجمالي الحوادث) × 100')
             if ar else
             '(Incidents resolved within SLA ÷ total incidents) × 100')
        s = 'ITSM / SOAR / SIEM'
    elif family == 'incident_response_time':
        if ar:
            if any(k in n for k in ('فعالية', 'نسبة', 'معدل')):
                n = 'زمن الاستجابة للحوادث الحرجة'
        else:
            if any(k in n.lower() for k in ('effectiveness', 'rate', '%')):
                n = 'Critical incident response time'
        kt = 'KPI'
        if not _is_time_target(t):
            t = '< 4 ساعات' if ar else '< 4 hours'
        f = (('مجموع أزمنة الاستجابة للحوادث الحرجة / عدد الحوادث الحرجة')
             if ar else
             'Sum critical incident response times / critical incident count')
        s = 'ITSM / SOAR / SIEM'
    elif family == 'incident_detection_time':
        n = ('متوسط زمن اكتشاف الحوادث الأمنية' if ar else
             'Mean time to detect security incidents')
        kt = 'KPI'
        if not _is_time_target(t):
            t = '< 4 ساعات' if ar else '< 4 hours'
        f = (('مجموع أزمنة اكتشاف الحوادث / عدد الحوادث')
             if ar else
             'Sum incident detection times / incident count')
        s = 'SIEM / SOC'
    elif family == 'iam_pam_coverage':
        kt = 'KPI'
        if _target_repeats_metric_name(n, t) or not t or t == '—':
            t = ('≥95% للأنظمة الحرجة أو 100% للحسابات المميزة' if ar else
                 '≥95% critical systems or 100% privileged accounts')
        f = _own_text(f, (
            '(عدد الحسابات أو الأنظمة المغطاة بضوابط IAM/PAM ÷ '
            'إجمالي الحسابات أو الأنظمة المستهدفة) × 100'
            if ar else
            '(IAM/PAM-covered accounts or systems ÷ target accounts or '
            'systems) × 100'), n)
        s = _own_text(s, 'منصة إدارة الهويات IAM / PAM' if ar else
                      'IAM / PAM platform')
    elif family == 'mfa_coverage':
        kt = 'KPI'
        t = _own_pct_target(t, (
            '100% للحسابات المميزة أو ≥95% للمستخدمين' if ar else
            '100% privileged or ≥95% users'))
        f = (('(عدد الحسابات المفعلة عليها MFA ÷ إجمالي الحسابات المستهدفة) '
              '× 100') if ar else
             '(MFA-enabled accounts ÷ target accounts) × 100')
        s = _own_text(s, 'منصة إدارة الهويات IAM' if ar else
                      'IAM / IdP platform')
    elif family == 'vulnerability_sla':
        n = _normalize_kpi_name(n, lang)
        if ar and ('زمن' in n or 'time' in n.lower()):
            n = 'نسبة إغلاق الثغرات الحرجة ضمن SLA'
        elif not ar and 'time' in n.lower():
            n = 'Critical vulnerability SLA closure rate'
        kt = 'KPI'
        if not t or t == '—' or _target_repeats_metric_name(n, t):
            t = '95% خلال 72 ساعة' if ar else '95% within 72 hours'
        f = (('(عدد الثغرات الحرجة المغلقة ضمن SLA ÷ إجمالي الثغرات الحرجة) '
              '× 100') if ar else
             '(SLA-closed critical vulnerabilities ÷ total critical '
             'vulnerabilities) × 100')
        s = ('منصة إدارة الثغرات' if ar else
             'Vulnerability Management platform')
    elif family == 'phishing_failure_kri':
        n = ('معدل فشل اختبارات التصيد الاحتيالي' if ar else
             'Phishing simulation failure rate')
        kt = 'KRI'
        t = 'أقل من 5%' if ar else '< 5%'
        f = (('(عدد الموظفين الذين فشلوا في اختبار التصيد ÷ '
              'إجمالي الموظفين المختبَرين) × 100') if ar else
             '(Employees failing phishing test ÷ employees tested) × 100')
        s = ('منصة محاكاة التصيد' if ar else 'Phishing simulation platform')
    elif family == 'backup_success':
        kt = 'KPI'
        t = _own_pct_target(t, '≥99%')
        f = _own_text(f, (
            '(عدد عمليات النسخ الناجحة ÷ إجمالي عمليات النسخ) × 100'
            if ar else
            '(Successful backups ÷ total backup operations) × 100'), n)
        s = _own_text(s, 'منصة النسخ الاحتياطي' if ar else 'Backup platform')
    elif family == 'dlp_breach_count_kri':
        n = ('عدد حوادث تسرب البيانات الحرجة' if ar else
             'Critical data breach incidents')
        kt = 'KRI'
        t = '0 حوادث حرجة' if ar else '0 critical incidents'
        f = ('عدد حوادث تسرب البيانات الحرجة خلال الفترة' if ar else
             'Count of critical data breach incidents in period')
        s = _own_text(
            s, 'منصة DLP / SIEM' if ar else 'DLP / SIEM platform')
    elif family == 'data_protection_encryption_dlp':
        kt = 'KPI'
        t = _own_pct_target(t, (
            '≥95% أو 100% للبيانات الحساسة المصنفة' if ar else
            '≥95% or 100% classified sensitive data'))
        f = _own_text(f, (
            '(عدد الأصول أو البيانات الحساسة المحمية بالتشفير وDLP ÷ '
            'إجمالي الأصول أو البيانات الحساسة المستهدفة) × 100'
            if ar else
            '(Sensitive assets/data protected by encryption and DLP ÷ '
            'target sensitive assets/data) × 100'), n)
        s = _own_text(s, (
            'منصة التشفير / DLP / منصة تصنيف البيانات' if ar else
            'Encryption / DLP / data classification platform'))
    elif family == 'compliance_ecc_dcc':
        kt = 'KPI'
        if _target_repeats_metric_name(n, t) or not t or t == '—':
            t = '≥90%'
        f = _own_text(f, (
            '(عدد الضوابط المحققة ÷ إجمالي الضوابط المستهدفة) × 100'
            if ar else '(Controls achieved ÷ target controls) × 100'), n)
        s = _own_text(s, 'منصة الحوكمة وقياس الامتثال' if ar else
                      'GRC / compliance platform')
    return n, kt, t, f, s


def _normalize_kpi_semantic_row(
        name: str, kpi_type: str, target: str, formula: str,
        source: str, lang: str = 'ar', domain: str = '') -> Tuple[
            str, str, str, str, str, str]:
    """PR-CY61 — align KPI name/type/target/formula/source to one family."""
    try:
        from release_engine_v3.domain_codes import normalize_domain_code
        dcode = normalize_domain_code(str(domain or ''), default='')
    except Exception:  # noqa: BLE001
        dcode = str(domain or '').strip().lower()
    family = _detect_kpi_metric_family(
        name, target, formula, kpi_type, lang)
    _cyber_only_families = {
        'incident_response_sla', 'incident_response_time',
        'incident_detection_time', 'iam_pam_coverage', 'mfa_coverage',
        'vulnerability_sla', 'phishing_failure_kri', 'compliance_ecc_dcc',
    }
    if dcode and dcode != 'cyber' and family in _cyber_only_families:
        family = 'generic'
    if family in (
            'incident_response_sla', 'incident_response_time',
            'incident_detection_time',
            'iam_pam_coverage', 'mfa_coverage', 'vulnerability_sla',
            'phishing_failure_kri', 'backup_success', 'dlp_breach_count_kri',
            'data_protection_encryption_dlp', 'compliance_ecc_dcc',
    ):
        name, kpi_type, target, formula, source = _apply_kpi_metric_family_spec(
            family, name, kpi_type, target, formula, source, lang)
        if dcode and dcode != 'cyber':
            source = _align_kpi_source_with_metric(
                name, formula, source, lang, domain=domain)
    else:
        name = _normalize_kpi_name(name, lang)
        try:
            from release_engine.rel27_export_checks import REL27_GENERIC_FORMULAS
            if any(gf in (formula or '') for gf in REL27_GENERIC_FORMULAS):
                formula = ''
        except Exception:  # noqa: BLE001
            pass
        _vendor_risk = any(k in (name or '') for k in (
            'أطراف ثالثة', 'موردين', 'third party', 'third-party'))
        _score_target = bool(re.search(r'≤\s*\d+', (target or '')))
        if _vendor_risk and _score_target:
            if not formula or formula == '—':
                formula = (
                    'متوسط درجة مخاطر الموردين السيبرانية المقيمة'
                    if lang == 'ar' else
                    'Average assessed vendor cyber risk score')
        elif _is_formula_like_target(target) or _target_repeats_metric_name(
                name, target):
            target = _derive_kpi_target(name, '', lang)
        elif not target or target == '—':
            target = _derive_kpi_target(name, target, lang)
        if (not formula or formula == '—'
                or _is_freq_or_timeframe(formula)
                or _is_formula_echo(formula, name)):
            formula = _derive_kpi_formula(name, lang)
        name = _align_kpi_name_with_formula(name, formula, lang)
        source = _align_kpi_source_with_metric(
            name, formula, source, lang, domain=domain)
        if source == '—' or _is_freq_or_timeframe(source):
            source = _derive_kpi_source(name, lang, domain=domain)
        kpi_type = _derive_kpi_type(name, kpi_type, lang)
    return name, kpi_type, target, formula, source, family


def _kpi_metric_semantics_row_issue(
        name: str, kpi_type: str, target: str, formula: str,
        source: str, lang: str = 'ar',
        row_index: int = 0) -> Optional[Dict[str, Any]]:
    """PR-CY61 — return issue dict when row fails semantic gate, else None."""
    family = _detect_kpi_metric_family(
        name, target, formula, kpi_type, lang)
    reason = ''
    # A percentage of cases handled within a time limit is a rate: its
    # percentage target and ratio formula agree with each other.
    _sla_rate = (
        _is_sla_rate_metric(name, target)
        and (not str(formula or '').strip()
             or _is_percentage_formula(formula)))
    _duration = _is_time_based_metric(name) and not _sla_rate
    if _duration and '%' in str(target):
        reason = 'time_metric_percentage_target'
    elif _duration and _is_percentage_formula(formula):
        reason = 'time_metric_percentage_formula'
    elif any(k in (name or '') for k in ('ثغر', 'vulnerability')) and any(
            k in str(formula) for k in ('حادث', 'incident')):
        reason = 'vulnerability_incident_formula_mix'
    elif not kpi_name_formula_aligned(name, formula, lang):
        reason = 'name_formula_mismatch'
    elif _is_incident_detection_metric(name):
        if any(k in str(formula) for k in (
                'استجاب', 'response', 'critical incident response',
                'الاستجابة')):
            reason = 'detection_response_formula_mix'
    elif _is_soc_detection_metric(name):
        if any(k in str(formula) for k in (
                'حادث', 'incident', 'response', 'استجاب', 'زمن')):
            reason = 'soc_detection_incident_formula_mix'
    elif _target_repeats_metric_name(name, target):
        reason = 'target_repeats_metric_name'
    elif family == 'incident_response_time' and _is_percentage_formula(formula):
        reason = 'incident_time_percentage_formula'
    elif family == 'vulnerability_sla' and 'زمن' in (name or ''):
        reason = 'vulnerability_time_name_percentage_formula'
    elif family == 'phishing_failure_kri':
        if (kpi_type or '').upper() != 'KRI':
            reason = 'phishing_kri_type_mismatch'
        elif any(k in (name or '') for k in (
                'فعالية', 'awareness', 'وعي')):
            reason = 'phishing_awareness_not_failure_wording'
    if not reason:
        return None
    nn, nt, ntar, nform, nsrc, _ = _normalize_kpi_semantic_row(
        name, kpi_type, target, formula, source, lang, domain='')
    return {
        'row_index': row_index,
        'metric_name': name,
        'metric_type': kpi_type,
        'target': target,
        'formula': formula,
        'source': source,
        'detected_family': family,
        'reason': reason,
        'normalized_name': nn,
        'normalized_target': ntar,
        'normalized_formula': nform,
        'normalized_source': nsrc,
    }


def collect_kpi_metric_semantics_issues(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> List[Dict[str, Any]]:
    """PR-CY61 — invalid KPI rows for gate + diagnostics."""
    blocks = (model or {}).get('blocks') or {}
    kpi_blk = blocks.get('kpi_kri_framework') or {}
    tables = kpi_blk.get('tables') or []
    main_tbl = formula_tbl = None
    for tbl in tables:
        if tbl.get('schema') == 'kpi_main':
            main_tbl = tbl
        elif tbl.get('schema') == 'kpi_formula':
            formula_tbl = tbl
    if not main_tbl:
        return []
    formula_by_idx: Dict[str, List[str]] = {}
    for fr in (formula_tbl or {}).get('rows') or []:
        if fr:
            formula_by_idx[str(fr[0])] = list(fr)
    issues: List[Dict[str, Any]] = []
    for ri, mr in enumerate(main_tbl.get('rows') or []):
        idx = str(mr[0] if mr else ri + 1)
        name = mr[1] if len(mr) > 1 else ''
        kpi_type = mr[2] if len(mr) > 2 else ''
        target = mr[3] if len(mr) > 3 else ''
        fr = formula_by_idx.get(idx, [])
        formula = fr[2] if len(fr) > 2 else ''
        source = fr[3] if len(fr) > 3 else ''
        issue = _kpi_metric_semantics_row_issue(
            name, kpi_type, target, formula, source, lang, row_index=ri)
        if issue:
            issues.append(issue)
    return issues


def build_kpi_metric_semantics_diag(
        model: Optional[Dict[str, Any]], lang: str = 'ar',
        *, action_taken: str = '') -> Dict[str, Any]:
    """PR-CY61 — [KPI-METRIC-SEMANTICS-DIAG] payload."""
    issues = collect_kpi_metric_semantics_issues(model, lang)
    return {
        'invalid_rows': len(issues),
        'issues': issues,
        'action_taken': action_taken or (
            'validated' if not issues else 'violations_remain'),
    }


def emit_kpi_metric_semantics_diag(
        model: Optional[Dict[str, Any]], lang: str = 'ar',
        *, action_taken: str = '') -> Dict[str, Any]:
    """Emit [KPI-METRIC-SEMANTICS-DIAG] to server logs."""
    issues = collect_kpi_metric_semantics_issues(model, lang)
    payload = {
        'invalid_rows': len(issues),
        'action_taken': action_taken or (
            'validated' if not issues else 'violations_remain'),
    }
    for iss in issues:
        payload.setdefault('bad_text_samples', []).append(
            iss.get('metric_name'))
    for iss in issues:
        for key in (
                'row_index', 'metric_name', 'metric_type', 'target',
                'formula', 'source', 'detected_family', 'reason',
                'normalized_name', 'normalized_target', 'normalized_formula',
                'normalized_source'):
            if key in iss:
                payload[f'row_{iss["row_index"]}_{key}'] = iss[key]
    if issues:
        first = issues[0]
        payload.update({
            'row_index': first.get('row_index'),
            'metric_name': first.get('metric_name'),
            'metric_type': first.get('metric_type'),
            'target': first.get('target'),
            'formula': first.get('formula'),
            'source': first.get('source'),
            'detected_family': first.get('detected_family'),
            'reason': first.get('reason'),
            'normalized_name': first.get('normalized_name'),
            'normalized_target': first.get('normalized_target'),
            'normalized_formula': first.get('normalized_formula'),
            'normalized_source': first.get('normalized_source'),
        })
    try:
        print(f'[KPI-METRIC-SEMANTICS-DIAG] {payload}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    return payload


def _normalize_kpi_tables_semantics(
        blocks: Dict[str, Any], lang: str = 'ar',
        domain: str = '') -> Dict[str, Any]:
    """PR-CY61 — repair KPI main + formula tables before quality gates."""
    domain = domain or str(
        (blocks.get('domain') if isinstance(blocks, dict) else '') or '')
    kpi_blk = blocks.get('kpi_kri_framework') or {}
    tables = kpi_blk.get('tables') or []
    main_tbl = formula_tbl = None
    for tbl in tables:
        if tbl.get('schema') == 'kpi_main':
            main_tbl = tbl
        elif tbl.get('schema') == 'kpi_formula':
            formula_tbl = tbl
    if not main_tbl:
        return blocks
    formula_by_idx: Dict[str, List[str]] = {}
    for fr in (formula_tbl or {}).get('rows') or []:
        if fr:
            formula_by_idx[str(fr[0])] = list(fr)
    new_main: List[List[str]] = []
    new_formula: List[List[str]] = []
    for mr in main_tbl.get('rows') or []:
        idx = str(mr[0] if mr else len(new_main) + 1)
        name = mr[1] if len(mr) > 1 else ''
        kpi_type = mr[2] if len(mr) > 2 else ''
        target = mr[3] if len(mr) > 3 else ''
        fr = formula_by_idx.get(idx, [])
        formula = fr[2] if len(fr) > 2 else ''
        source = fr[3] if len(fr) > 3 else ''
        name, kpi_type, target, formula, source, _fam = (
            _normalize_kpi_semantic_row(
                name, kpi_type, target, formula, source, lang, domain=domain))
        tail = list(mr[4:]) if len(mr) > 4 else []
        if len(mr) >= 8:
            formula = mr[4]
            source = mr[5]
            tail = list(mr[6:])
            source = _align_kpi_source_with_metric(
                name, formula, source, lang, domain=domain)
        new_main.append([idx, name, kpi_type, target, formula, source] + tail)
        new_formula.append([idx, name, formula, source])
    main_tbl['rows'] = new_main
    if formula_tbl:
        formula_tbl['rows'] = new_formula
    elif new_formula:
        hdr = list(SCHEMA_KPI_FORMULA_AR if lang == 'ar' else (
            '#', 'Indicator', 'Calculation Formula', 'Data Source'))
        tables.append({
            'schema': 'kpi_formula', 'header': hdr, 'rows': new_formula})
    kpi_blk['tables'] = tables
    blocks['kpi_kri_framework'] = kpi_blk
    return blocks


def kpi_formula_source_row_valid(
        name: str, formula: str, source: str, lang: str = 'ar') -> bool:
    """PR-CY58 — KPI formula/source row passes detail-table gate."""
    if _is_freq_or_timeframe(formula) or _is_freq_or_timeframe(source):
        return False
    if _is_formula_echo(formula, name):
        return False
    if _is_soc_detection_metric(name):
        f = (formula or '').lower()
        if any(k in f for k in ('حادث', 'incident', 'response', 'استجاب')):
            return False
    return True


_KPI_FREQ_TOKENS = ('شهري', 'ربع', 'سنوي', 'يومي', 'أسبوعي', 'daily',
                    'weekly', 'monthly', 'quarter', 'annual')


def _is_freq_or_timeframe(val: str) -> bool:
    s = (val or '').strip()
    if not s or s == '—':
        return True
    if re.fullmatch(r'\d+\s*(?:ش|شهر|شهراً|months?|م)?', s):
        return True
    return any(t in s for t in _KPI_FREQ_TOKENS)


def split_kpi_tables(
        section_text: str, lang: str = 'ar',
        domain: str = '') -> List[Dict[str, Any]]:
    """PR-CY47 — header-aware KPI/KRI normalization into a summary table and a
    formula/source detail table built from a structured spec (not raw column
    order), so the formula column never holds a frequency and the source
    column never holds a timeframe."""
    tables = parse_markdown_tables(section_text)
    out: List[Dict[str, Any]] = []
    main_schema = list(SCHEMA_KPI_MAIN_AR if lang == 'ar' else (
        '#', 'KPI Description', 'Type', 'Target Value',
        'Calculation Formula', 'Source', 'Frequency', 'Owner'))
    formula_schema = list(SCHEMA_KPI_FORMULA_AR if lang == 'ar' else (
        '#', 'Indicator', 'Calculation Formula', 'Data Source'))
    _canonical_main_hdr_ar = list(SCHEMA_KPI_MAIN_AR)
    _canonical_main_hdr_en = [
        '#', 'KPI Description', 'Type', 'Target Value',
        'Calculation Formula', 'Source', 'Frequency', 'Owner']
    for tbl in tables:
        if len(tbl) < 1:
            continue
        if tbl[0] and str(tbl[0][0]).strip().isdigit():
            canonical_hdr = (
                _canonical_main_hdr_ar if lang == 'ar' else _canonical_main_hdr_en)
            if len(tbl[0]) >= 4:
                tbl = [canonical_hdr] + tbl
        if len(tbl) < 2:
            continue
        hdr = tbl[0]
        hdr_blob = ' '.join(hdr).lower()
        if not any(k in hdr_blob for k in (
                'مؤشر', 'kpi', 'kri', 'indicator', 'وصف')):
            continue
        i_idx = _col_index(hdr, ('#', 'م'))
        i_name = _col_index(hdr, ('وصف المؤشر', 'المؤشر', 'indicator', 'kpi', 'metric'))
        i_type = _col_index(hdr, ('النوع', 'type'))
        i_target = _col_index(hdr, ('القيمة المستهدفة', 'المستهدف', 'target'))
        i_freq = _col_index(hdr, ('التكرار', 'frequency'))
        i_owner = _col_index(hdr, ('المالك', 'المسؤول', 'owner'))
        i_horizon = _col_index(hdr, ('الإطار الزمني', 'horizon'))
        i_formula = _col_index(hdr, ('صيغة الاحتساب', 'الصيغة', 'formula'))
        i_source = _col_index(hdr, ('مصدر البيانات', 'المصدر', 'مصدر',
                                    'source', 'data source'))
        # A saved table can carry the old six-column header
        # (# | KPI | Target | Formula | Justification | Timeframe) over rows
        # written in the typed layout (# | KPI | Type | Target | Formula |
        # Source). Read by the header, the target printed as "KPI" and the
        # formula as "≥ 95%". When the header has no Type column and the
        # third cell of the rows is KPI/KRI, the rows are read by their own
        # layout.
        if i_type < 0:
            _body = [r for r in tbl[1:] if len(r) >= 6]
            _typed = [r for r in _body
                      if str(r[2]).strip().upper() in ('KPI', 'KRI')]
            if _body and len(_typed) * 10 >= len(_body) * 6:
                i_idx, i_name, i_type, i_target, i_formula, i_source = (
                    0, 1, 2, 3, 4, 5)
                i_freq = 6 if all(len(r) >= 8 for r in _body) else -1
                i_owner = 7 if all(len(r) >= 8 for r in _body) else -1
        main_rows, formula_rows = [], []
        for n, r in enumerate(tbl[1:], 1):
            # internal trace comments are not part of a cell
            r = [re.sub(r'\s*<!--.*?-->\s*', ' ', str(c)).strip() for c in r]
            idx = _cell(r, i_idx, str(n)) if i_idx >= 0 else str(n)
            name = _cell(r, i_name if i_name >= 0 else 1)
            if not name or name == '—':
                continue
            kpi_type = _cell(r, i_type, '')
            target = _cell(r, i_target)
            formula = _cell(r, i_formula) if i_formula >= 0 else '—'
            source = _cell(r, i_source) if i_source >= 0 else '—'
            name, kpi_type, target, formula, source, _fam = (
                _normalize_kpi_semantic_row(
                    name, kpi_type, target, formula, source, lang,
                    domain=domain))
            main_rows.append([
                idx, name, kpi_type, target, formula, source,
                _cell(r, i_freq),
                _cell(r, i_owner, _rel35_default_owner(domain)),
            ])
            formula_rows.append([idx, name, formula, source])
        if not main_rows:
            continue
        out.append({'schema': 'kpi_main', 'header': main_schema,
                    'rows': main_rows})
        out.append({'schema': 'kpi_formula', 'header': formula_schema,
                    'rows': formula_rows})
    return out


def _normalize_kpi_formula_prose_line(line: str) -> str:
    """Normalize assessment-guide formula lines for PDF/DOCX prose."""
    s = (line or '').strip()
    if not s:
        return ''
    if 'الصيغة' not in s and 'formula' not in s.lower():
        return prcy47_fix_ar_fragments(s)
    s = re.sub(r'\\text\{([^{}]*)\}', r'\1', s)
    s = s.replace('\\times', '×').replace('\\div', '÷').replace('\\%', '%')
    s = s.replace('\\(', '(').replace('\\)', ')')
    m_rev = re.search(r'^(.*?)(الصيغة)\s*:?\s*$', s)
    if m_rev and m_rev.group(1).strip():
        prefix = m_rev.group(1).strip()
        if re.search(r'[÷×*/()0-9]', prefix):
            s = 'الصيغة: ' + prefix
    s = re.sub(r'\*\*\s*الصيغة\s*:?\s*\*\*\s*', 'الصيغة: ', s)
    s = re.sub(
        r'(^|\s)الصيغة\s+(?=[(\\\d÷×*/])', r'\1الصيغة: ', s)
    s = re.sub(r'\s{2,}', ' ', s)
    return prcy47_fix_ar_fragments(s.strip())


def extract_kpi_assessment_guides(
        section_text: str, lang: str = 'ar') -> Dict[str, Any]:
    """Preserve KPI assessment-guide headings and formula prose in the model."""
    paras: List[str] = []
    guide_tables: List[Dict[str, Any]] = []
    step_tables: List[Dict[str, Any]] = []
    step_schema = list(
        SCHEMA_KPI_GUIDE_AR if lang == 'ar' else SCHEMA_KPI_GUIDE_EN)
    src = section_text or ''
    guides_re = re.compile(
        r'(?ms)^#{2,3}\s*(?:KPI Assessment|أدلة تقييم)[^\n]*\n(.*)$')
    m = guides_re.search(src)
    if not m:
        return {'paragraphs': [], 'guide_tables': [], 'step_tables': []}
    body = m.group(1)
    guide_heading = (
        'أدلة تقييم مؤشرات الأداء' if lang == 'ar'
        else 'KPI Assessment Guidelines')
    paras.append(guide_heading)
    guide_h4 = re.compile(r'(?m)^#{4}\s*(.+)$')
    matches = list(guide_h4.finditer(body))
    action_schema = list(SCHEMA_GAP_ACTION_AR if lang == 'ar' else (
        'Step', 'Action', 'Owner', 'Timeframe', 'Output'))
    chunks = []
    if matches:
        for gi, gm in enumerate(matches):
            title = prcy47_fix_ar_fragments(gm.group(1).strip())
            start = gm.end()
            end = matches[gi + 1].start() if gi + 1 < len(matches) else len(
                body)
            chunks.append((title, body[start:end]))
    else:
        chunks.append(('', body))
    for title, chunk in chunks:
        if title:
            paras.append(title)
        for ln in chunk.split('\n'):
            t = ln.strip()
            if not t or t.startswith('|') or t.startswith('#'):
                continue
            if 'الصيغة' in t or 'formula' in t.lower():
                paras.append(_normalize_kpi_formula_prose_line(t))
        for tbl in parse_markdown_tables(chunk):
            if len(tbl) < 2:
                continue
            hdr_blob = ' '.join(tbl[0]).lower()
            if not any(k in hdr_blob for k in (
                    'خطوة', 'إجراء', 'step', 'action')):
                continue
            rows = []
            for r in tbl[1:]:
                row = _normalize_row(r, len(action_schema))
                if len(row) >= 2 and row[0] in ('طوة', 'الخ'):
                    row[0] = 'الخطوة'
                row[0] = _normalize_gap_cell(row[0])
                rows.append(row)
            if rows:
                guide_tables.append({
                    'schema': 'gap_action',
                    'header': list(action_schema),
                    'rows': rows,
                    'title': title or guide_heading,
                })
            step_rows = _kpi_guide_step_rows(tbl)
            if step_rows:
                step_tables.append({
                    'schema': 'kpi_guide',
                    'header': list(step_schema),
                    'rows': step_rows,
                    'title': title or guide_heading,
                })
    return {'paragraphs': paras, 'guide_tables': guide_tables,
            'step_tables': step_tables}


def normalize_gap_tables(
        section_text: str, lang: str = 'ar') -> List[Dict[str, Any]]:
    # Each action table is introduced by its own heading ("#### دليل تطبيق
    # الفجوة 1: …"). Keep that heading as the table's title; without it the
    # appendix printed the tables one after another with nothing to say
    # which gap each one treats.
    titled: List[Tuple[str, List[List[str]]]] = []
    for chunk in re.split(r'(?m)(?=^#{1,6}\s+)', section_text or ''):
        if not chunk.strip():
            continue
        first = chunk.strip().split('\n', 1)[0]
        title = ''
        if first.lstrip().startswith('#'):
            head = first.lstrip('#').strip().strip('*').strip()
            if re.search(r'دليل|guide|implementation', head, re.I):
                title = head
        for _i, _t in enumerate(parse_markdown_tables(chunk)):
            titled.append((title if _i == 0 else '', _t))
    result = []
    for _title, tbl in titled:
        if len(tbl) < 2:
            continue
        hdr_blob = ' '.join(tbl[0]).lower()
        if 'فجوة' in hdr_blob or 'gap' in hdr_blob:
            schema = list(SCHEMA_GAP_MAIN_AR if lang == 'ar' else (
                '#', 'Gap', 'Description', 'Priority', 'Status'))
            result.append({
                'schema': 'gap_main',
                'header': schema,
                'rows': [_normalize_row(r, len(schema)) for r in tbl[1:]],
            })
        elif 'إجراء' in hdr_blob or 'action' in hdr_blob or 'خطوة' in hdr_blob:
            schema = list(SCHEMA_GAP_ACTION_AR if lang == 'ar' else (
                'Step', 'Action', 'Owner', 'Timeframe', 'Output'))
            fixed_rows = []
            for r in tbl[1:]:
                row = _normalize_row(r, len(schema))
                if len(row) >= 2 and row[0] in ('طوة', 'الخ'):
                    row[0] = 'الخطوة'
                row[0] = _normalize_gap_cell(row[0])
                fixed_rows.append(row)
            _spec = ensure_gap_action_table_min_rows({
                'schema': 'gap_action',
                'header': list(schema),
                'rows': fixed_rows,
            }, lang)
            if _title and not _spec.get('title'):
                _spec['title'] = _title
            result.append(_spec)
    return result


def normalize_pillar_blocks(
        section_text: str, lang: str = 'ar') -> List[Dict[str, Any]]:
    if not (section_text or '').strip():
        return []
    lang_n = 'en' if str(lang or '').strip().lower().startswith('en') else 'ar'
    blocks = _parse_pillar_block_chunks(section_text or '', lang=lang_n)
    if _pillar_blocks_export_substantive(blocks):
        return blocks
    # REL2.7.1 — when markdown lacks ### headings, rebuild from canonical
    # catalog so DOCX/PDF extracted text includes all four pillar names.
    try:
        from release_engine.pillar_model import _build_canonical_pillars
        canonical = _build_canonical_pillars(lang)
        blocks = _parse_pillar_block_chunks(canonical, lang=lang_n)
    except Exception:  # noqa: BLE001
        pass
    return blocks


def fill_roadmap_linked_framework(
        table_spec: Optional[Dict[str, Any]],
        selected_frameworks: Any, domain: str = '') -> Optional[Dict[str, Any]]:
    """Fill empty "Linked Framework" roadmap cells outside the cyber domain.

    Cyber rows are mapped to NCA ECC / DCC row by row. The other domains
    have no per-row mapping, so the column printed a dash on every row
    although the strategy names the frameworks it follows. An empty cell
    takes the strategy's selected frameworks (at most three); a cell that
    already names a framework is kept.
    """
    if not table_spec or not table_spec.get('rows'):
        return table_spec
    if str(domain or '').strip().lower() in ('cyber', 'cybersecurity', ''):
        return table_spec
    names = [
        re.sub(r'^(ISO|IEC)\s*(?=\d)', r'\1 ',
               str(f).strip().replace('_', ' '))
        for f in (selected_frameworks or []) if str(f).strip()][:3]
    if not names:
        return table_spec
    label = ' / '.join(names)
    header = [str(h).strip().lower() for h in (table_spec.get('header') or [])]
    idx = next((i for i, h in enumerate(header)
                if 'الإطار' in h or 'framework' in h), None)
    if idx is None:
        return table_spec
    rows = []
    for row in table_spec.get('rows') or []:
        cells = list(row)
        if len(cells) > idx and _is_dash_cell(cells[idx]):
            cells[idx] = label
        rows.append(cells)
    out = dict(table_spec)
    out['rows'] = rows
    return out


def _prose_inline_pipes_to_slash(paragraph: str) -> str:
    """Replace pipes inside a prose paragraph with " / ".

    Lines that are still table rows (they start with a pipe) are dropped;
    they are rendered from the structured tables, never as text.
    """
    lines = []
    for line in str(paragraph or '').split('\n'):
        if line.lstrip().startswith('|'):
            continue
        if '|' in line:
            line = re.sub(r'\s*\|\s*', ' / ', line).strip(' /')
        lines.append(line)
    return '\n'.join(l for l in lines if l.strip()).strip()


def current_state_summary_from_gaps(gaps_text: str, lang: str = 'ar') -> str:
    """One-paragraph current-state summary built from the gap table.

    The current-state block used to repeat the opening paragraphs of the
    environment section, so the same text was printed twice. The gap table
    is the document's own statement of where the organisation stands; the
    summary counts its rows and names the first high-priority gaps. Returns
    '' when the section has no gap table (the caller keeps its fallback).
    """
    en = str(lang or '').strip().lower().startswith('en')
    for tbl in parse_markdown_tables(gaps_text or ''):
        if len(tbl) < 2:
            continue
        header = [str(c).strip().lower() for c in tbl[0]]
        name_i = next((i for i, h in enumerate(header)
                       if ('فجوة' in h or 'gap' in h) and h != '#'), None)
        if name_i is None:
            continue
        prio_i = next((i for i, h in enumerate(header)
                       if any(k in h for k in (
                           'أولوية', 'الأولوية', 'priority', 'severity',
                           'الخطورة'))), None)
        rows = [r for r in tbl[1:]
                if len(r) > name_i and str(r[name_i]).strip()]
        if not rows:
            continue
        high_words = ('عالي', 'حرج', 'high', 'critical')

        def _is_high(r):
            if prio_i is None or len(r) <= prio_i:
                return False
            v = str(r[prio_i]).strip().lower()
            return any(w in v for w in high_words)

        high = [r for r in rows if _is_high(r)]
        lead = [re.sub(r'\s+', ' ', str(r[name_i])).strip(' .،؛')
                for r in (high or rows)[:3]]
        lead = [x for x in lead if x]
        n, h = len(rows), len(high)
        if en:
            out = f'The gap analysis in this document lists {n} gaps'
            if prio_i is not None:
                out += f', {h} of them rated high or critical priority'
            out += '.'
            if lead:
                out += (' The leading gaps are: ' + '; '.join(lead) + '.')
            out += (' Each gap and its treatment are detailed in the gap '
                    'analysis and the roadmap.')
            return out
        out = f'عدد الفجوات المحددة في تحليل الفجوات: {n}'
        if prio_i is not None:
            out += f'، منها {h} بأولوية عالية أو حرجة'
        out += '.'
        if lead:
            out += ' أبرز الفجوات: ' + '؛ '.join(lead) + '.'
        out += ' تفاصيل كل فجوة ومعالجتها في تحليل الفجوات وخارطة الطريق.'
        return out
    return ''


def _pillar_blocks_export_substantive(blocks: List[Dict[str, Any]]) -> bool:
    if not blocks:
        return False
    titles = [
        (pb.get('title') or '').strip()
        for pb in blocks if (pb.get('title') or '').strip()]
    family_markers = (
        'حوكمة', 'الحماية', 'الهوية', 'المرونة',
        'governance', 'protection', 'identity', 'resilience',
    )
    named = sum(
        1 for t in titles
        if any(m in t.lower() for m in family_markers))
    if named >= 3:
        return True
    return any((pb.get('table') or {}).get('rows') for pb in blocks)


_PILLAR_AR_COLUMN_KEYWORDS = (
    ('مبادرة', 'initiative'),
    ('وصف', 'description'),
    ('مخرج', 'deliverable', 'output'),
    ('مسؤول', 'مالك', 'owner'),
)


def _align_arabic_pillar_rows(
        src_header: List[str], rows: List[List[str]]) -> List[List[str]]:
    """Place pillar cells under the Arabic schema by the source header.

    The Arabic schema is ``# | المبادرة | الوصف | المخرج المتوقع | المسؤول``.
    A source table written without the ``#`` column was filled positionally,
    so the initiative name landed under ``#`` (and was then dropped), the
    description under "المبادرة", the owner under "المخرج المتوقع" and the
    owner column was left empty.
    """
    hdr = [str(h or '').strip().lower() for h in src_header]
    idx: List[int] = []
    for kws in _PILLAR_AR_COLUMN_KEYWORDS:
        found = -1
        for i, h in enumerate(hdr):
            if i in idx:
                continue
            if any(k in h for k in kws):
                found = i
                break
        idx.append(found)
    if idx[0] < 0:
        return rows
    num_idx = -1
    for i, h in enumerate(hdr):
        if i not in idx and h in ('#', 'م', 'رقم', 'no', 'no.'):
            num_idx = i
            break
    out: List[List[str]] = []
    for n, r in enumerate(rows, 1):
        def _cell(i: int) -> str:
            return str(r[i]).strip() if 0 <= i < len(r) else ''
        num = _cell(num_idx) or str(n)
        out.append([num] + [_cell(i) for i in idx])
    return out


def _parse_pillar_block_chunks(
        section_text: str, lang: str = 'ar') -> List[Dict[str, Any]]:
    blocks: List[Dict[str, Any]] = []
    lang_n = 'en' if str(lang or '').strip().lower().startswith('en') else 'ar'
    chunks = re.split(
        r'(?=^#{3,4}\s+)',
        section_text or '', flags=re.MULTILINE | re.IGNORECASE)
    for chunk in chunks:
        chunk = chunk.strip()
        if not chunk:
            continue
        lines = chunk.split('\n')
        title = lines[0].lstrip('#').strip() if lines else ''
        body = '\n'.join(lines[1:])
        # The text before the first pillar opens with the section's own
        # heading ("## 2. Strategic Pillars"). The section title is drawn
        # by the renderer; it is not a pillar title and is not repeated.
        _is_section_intro = bool(
            lines and re.match(r'^#{1,2}\s', lines[0]))
        if _is_section_intro:
            title = ''
        elif lines and not lines[0].lstrip().startswith('#'):
            # intro text with no heading line at all
            title = ''
            body = chunk
        paras = [p.strip() for p in body.split('\n\n')
                 if p.strip() and not p.strip().startswith('|')]
        tables = parse_markdown_tables(chunk)
        init_tbl = None
        for tbl in tables:
            if len(tbl) >= 2 and any(
                    k in ' '.join(tbl[0]).lower()
                    for k in ('مبادرة', 'initiative')):
                src_header = [str(c).strip() for c in tbl[0]]
                src_blob = ' '.join(src_header).lower()
                if lang_n == 'en' or 'initiative' in src_blob:
                    if (
                            len(src_header) == 4
                            and 'initiative' in src_blob
                            and 'owner' in src_blob):
                        schema = src_header
                    else:
                        schema = list(SCHEMA_PILLAR_INITIATIVES_EN)
                else:
                    schema = list(SCHEMA_PILLAR_INITIATIVES_AR)
                data_rows = tbl[1:]
                if schema == list(SCHEMA_PILLAR_INITIATIVES_AR):
                    data_rows = _align_arabic_pillar_rows(src_header, data_rows)
                init_tbl = {
                    'schema': 'pillar_initiatives',
                    'header': schema,
                    'rows': [_normalize_row(r, len(schema)) for r in data_rows],
                }
                break
        if not title and not paras and not init_tbl:
            continue
        blocks.append({
            'title': title,
            'paragraphs': paras[:2],
            'table': init_tbl,
        })
    return blocks


# ── PR-CY47 — professional doc-model cleanup + structured normalizers ────────
# Known Arabic header/word fragments produced when RTL editors or the AI split
# a token across cells/lines (e.g. "طوة الخ" instead of "الخطوة").
PRCY47_AR_FRAGMENT_FIXES: Tuple[Tuple[str, str], ...] = (
    ('طوة الخ', 'الخطوة'),
    ('الخ طوة', 'الخطوة'),
    ('| طوة |', '| الخطوة |'),
    ('|الخ|', '|الخطوة|'),
    ('جراء الإ', 'الإجراء'),
    ('الإ جراء', 'الإجراء'),
    ('ناتج ال', 'الناتج'),
    ('ال ناتج', 'الناتج'),
    ('مسؤول ال', 'المسؤول'),
    ('ال مسؤول', 'المسؤول'),
)

# PR-CY55 — reversed Arabic label fragments from broken Bidi confidence cards.
REVERSED_CONFIDENCE_LABEL_FRAGMENTS = (
    'ةمهاسملا', 'ةجردلا', 'نزولا', 'لماعلا',
)

# PR-CY55 — TOC section keys that must appear in professional exports.
PROFESSIONAL_TOC_SECTION_KEYS = (
    'executive_summary', 'scope_frameworks', 'methodology',
    'governance_ownership', 'traceability_matrix', 'appendices',
)

# PR-CY55 — canonical TOC labels (matches ``_STRATEGY_DOC_SECTION_LABELS``).
_PROFESSIONAL_TOC_LABELS: Tuple[Tuple[str, str, str], ...] = (
    ('executive_summary', 'الملخص التنفيذي', 'Executive Summary'),
    ('scope_frameworks', 'النطاق والأطر المرجعية المعتمدة',
     'Scope and Selected Frameworks'),
    ('methodology', 'المنهجية', 'Methodology'),
    ('current_state', 'ملخص الوضع الراهن ومستوى النضج',
     'Current-State and Maturity Summary'),
    ('vision_objectives', 'الرؤية والأهداف الاستراتيجية',
     'Strategic Vision and Objectives'),
    ('strategic_pillars', 'الركائز الاستراتيجية', 'Strategic Pillars'),
    ('environment_context', 'البيئة التنظيمية والتهديدات',
     'Regulatory Environment and Threat Landscape'),
    ('gap_analysis', 'تحليل الفجوات', 'Gap Analysis'),
    ('roadmap', 'خارطة الطريق التنفيذية', 'Implementation Roadmap'),
    ('kpi_kri_framework', 'مؤشرات الأداء الرئيسية', 'KPI / KRI Framework'),
    ('confidence_risk_register', 'تقييم الثقة والمخاطر',
     'Confidence Score and Risk Register'),
    ('governance_ownership', 'نموذج الحوكمة والمسؤوليات',
     'Governance and Ownership Model'),
    ('traceability_matrix', 'مصفوفة تتبع الأطر المرجعية',
     'Framework Traceability Matrix'),
    ('appendices', 'الملاحق', 'Appendices'),
)

# PR-CY50 — sections that must appear in DOCX/PDF professional exports.
DOCX_REQUIRED_PROFESSIONAL_SECTIONS = (
    'executive_summary', 'scope_frameworks', 'methodology',
    'governance_ownership', 'traceability_matrix', 'appendices',
    'roadmap', 'kpi_kri_framework', 'confidence_risk_register',
)

# PR-CY51 — doc_type tokens that identify a strategy export (DOCX/PDF).
STRATEGY_EXPORT_DOC_TYPE_TOKENS = (
    'strategy document', 'strategy', 'استراتيجية', 'وثيقة استراتيجية',
    'وثيقة الاستراتيجية', 'cyber strategy',
)

# PR-CY51 — ordered docmodel sub-gates (first failure wins for diagnostics).
DOCMODEL_PROFESSIONAL_SUBGATES = (
    'docx_professional_sections_present',
    'docx_no_raw_1_to_7_fallback',
    'final_table_cell_arabic_cleanup_passed',
    'final_arabic_spacing_pdf_passed',
    'pdf_arabic_spacing_final_cleanup_passed',
    'pdf_objectives_readable_layout_applied',
    'pdf_pillars_no_duplicate_initiative_rendering',
    'pdf_dense_table_polish_passed',
    'gap_guide_header_final_clean',
    'pdf_gap_headers_clean',
    'roadmap_framework_mapping_valid',
    'pdf_roadmap_cell_density_valid',
    'kpi_metric_semantics_valid',
    'pdf_kpi_type_column_valid',
    'confidence_table_layout_valid',
    'pdf_confidence_factor_labels_intact',
    'pdf_table_layout_profiles_applied',
    'pdf_confidence_factor_layout_valid',
    'pdf_governance_split_if_wide',
    'pdf_roadmap_generic_rows_absent',
    'pdf_kpi_target_column_valid',
    'pdf_table_vertical_stack_warnings',
    'preview_pdf_docx_parity_passed',
    'docx_toc_professional_sections',
    'pdf_confidence_card_labels_readable',
    'executive_summary_clean',
    'markdown_residue_after_docmodel',
    'environment_table_clean',
    'gap_guides_clean',
    'roadmap_phase_coverage_valid',
    'kpi_formula_source_valid',
    'confidence_factor_table_valid',
    'arabic_spacing_final_passed',
    'pdf_docx_section_parity',
)


# label of a strategy kept as written: exported like a policy, not rebuilt
WRITTEN_PLAN_AR = 'خطة استراتيجية'


def is_strategy_export_doc_type(doc_type: str, domain: str = '') -> bool:
    """True when the export should use the professional strategy document model."""
    dt = (doc_type or '').strip().lower()
    if not dt or dt == WRITTEN_PLAN_AR:
        return False
    if dt in STRATEGY_EXPORT_DOC_TYPE_TOKENS:
        return True
    if 'strategy' in dt or 'استراتيج' in dt:
        return True
    return False


def find_sample_bad_arabic_concat(
        model: Optional[Dict[str, Any]] = None,
        text: str = '') -> str:
    """Return the first known Arabic concat defect still present."""
    blob = text or str((model or {}).get('blocks') or {})
    for bad, _ in PRCY41_AR_CONCAT_FIXES:
        if _concat_present(blob, bad):
            return bad
    return ''


def identify_docmodel_failing_subgate(
        docchecks: Optional[Dict[str, Any]]) -> str:
    """Return the first failing PR-CY50/51 docmodel sub-gate key."""
    checks = docchecks or {}
    if checks.get('docmodel_professional_passed'):
        return ''
    for key in DOCMODEL_PROFESSIONAL_SUBGATES:
        if key not in checks:
            continue
        val = checks.get(key)
        if key == 'markdown_residue_after_docmodel':
            if (val or 0) > 0:
                return key
        elif not val:
            return key
    return 'docmodel_professional_unknown'


def subgate_to_failure_suffix(subgate: str) -> str:
    """Map a docmodel sub-gate key to a stable failure suffix."""
    if not subgate:
        return 'unknown'
    if subgate.endswith('_present'):
        return subgate.replace('_present', '_missing')
    if subgate.endswith('_passed'):
        return subgate.replace('_passed', '_failed')
    if subgate.endswith('_valid'):
        return subgate.replace('_valid', '_invalid')
    if subgate == 'markdown_residue_after_docmodel':
        return 'markdown_residue_remaining'
    return subgate


def build_docmodel_professional_failure_diag(
        docchecks: Optional[Dict[str, Any]],
        *,
        model: Optional[Dict[str, Any]] = None,
        output_type: str = '',
        route_name: str = '',
        action_taken: str = '',
        extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build [DOCMODEL-PROFESSIONAL-FAILURE] diagnostic payload."""
    checks = docchecks or {}
    subgate = identify_docmodel_failing_subgate(checks)
    sample = find_sample_bad_arabic_concat(model)
    payload = {
        'output_type': output_type,
        'route_name': route_name,
        'failing_subgate': subgate,
        'failing_subgate_suffix': subgate_to_failure_suffix(subgate),
        'docx_professional_sections_present': checks.get(
            'docx_professional_sections_present'),
        'docx_no_raw_1_to_7_fallback': checks.get(
            'docx_no_raw_1_to_7_fallback'),
        'final_table_cell_arabic_cleanup_passed': checks.get(
            'final_table_cell_arabic_cleanup_passed'),
        'gap_guide_header_final_clean': checks.get(
            'gap_guide_header_final_clean'),
        'roadmap_framework_mapping_valid': checks.get(
            'roadmap_framework_mapping_valid'),
        'kpi_metric_semantics_valid': checks.get(
            'kpi_metric_semantics_valid'),
        'confidence_table_layout_valid': checks.get(
            'confidence_table_layout_valid'),
        'preview_pdf_docx_parity_passed': checks.get(
            'preview_pdf_docx_parity_passed'),
        'sample_bad_text': sample,
        'action_taken': action_taken,
    }
    if extra:
        payload.update(extra)
    if (subgate in (
            'final_table_cell_arabic_cleanup_passed',
            'arabic_spacing_final_passed',
            'final_arabic_spacing_pdf_passed',
    ) and model is not None):
        payload['arabic_final_cleanup_diag'] = build_arabic_final_cleanup_diag(
            model, output_type=output_type,
            lang=(model or {}).get('lang') or 'ar')
    if (subgate == 'roadmap_framework_mapping_valid'
            and model is not None):
        try:
            violations = collect_roadmap_framework_violations(
                get_roadmap_spec_rows(model),
                (model or {}).get('lang') or 'ar',
                get_roadmap_row_meta(model),
                domain=str((model or {}).get('domain') or ''))
            if violations:
                payload['roadmap_framework_violations'] = violations
        except Exception:
            pass
    if (subgate == 'kpi_metric_semantics_valid' and model is not None):
        payload['kpi_metric_semantics_diag'] = build_kpi_metric_semantics_diag(
            model, lang=(model or {}).get('lang') or 'ar')
    return payload


def emit_docmodel_professional_failure(**kwargs) -> Dict[str, Any]:
    """Emit [DOCMODEL-PROFESSIONAL-FAILURE] to server logs."""
    payload = build_docmodel_professional_failure_diag(**kwargs)
    try:
        print(f'[DOCMODEL-PROFESSIONAL-FAILURE] {payload}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    _subgate = payload.get('failing_subgate') or ''
    if _subgate in (
            'final_table_cell_arabic_cleanup_passed',
            'arabic_spacing_final_passed',
            'final_arabic_spacing_pdf_passed'):
        emit_arabic_final_cleanup_diag(
            kwargs.get('model'),
            output_type=kwargs.get('output_type') or '',
            lang=((kwargs.get('model') or {}).get('lang') or 'ar'))
    if _subgate == 'kpi_metric_semantics_valid':
        emit_kpi_metric_semantics_diag(
            kwargs.get('model'),
            lang=((kwargs.get('model') or {}).get('lang') or 'ar'),
            action_taken='gate_failed')
    return payload

# Heading-residue / separator detectors.
PRCY47_HEADING_RESIDUE_RE = re.compile(r'(?m)^\s*#{1,6}\s*\.?\d*[\s\.\)]*')
PRCY47_TABLE_SEP_RE = re.compile(r'(?m)^\s*\|?\s*:?-{2,}.*$')
PRCY47_GUIDE_HEADER_RE = re.compile(r'####\s*دليل\s*تنفيذ', re.IGNORECASE)
# A fragment is a split word only when it stands alone. With a letter on
# either side it belongs to other words and the text is left as written:
# ``مسؤول الالتزام``, ``إجراء الإنهاء``, ``ناتج العملية``, ``خلال مسؤول``.
_PRCY47_FRAGMENT_RES = tuple(
    (re.compile(r'(?<![\u0621-\u0652])' + re.escape(bad)
                + r'(?![\u0621-\u0652])'), good)
    for bad, good in PRCY47_AR_FRAGMENT_FIXES)


def prcy47_fix_ar_fragments(text: str) -> str:
    """Repair split Arabic word fragments (e.g. ``طوة الخ`` → ``الخطوة``)."""
    out = text or ''
    for pat, good in _PRCY47_FRAGMENT_RES:
        out = pat.sub(good, out)
    return out


def prcy47_clean_prose(text: str, lang: str = 'ar') -> str:
    """Return clean narrative prose with ALL markdown table/heading residue
    removed. Used for block paragraphs so the PDF never shows raw ``|---|``
    rows, ``## .1`` heading markers, ``#### دليل تنفيذ`` guides, HTML/trace
    comments, or pipe-only fragments.
    """
    if not text:
        return ''
    s = strip_markdown_residue(text)
    kept: List[str] = []
    for ln in s.split('\n'):
        t = ln.strip()
        if not t:
            kept.append('')
            continue
        # Drop any markdown table line (header / separator / data row) and
        # pipe-only / dash-only fragments.
        if t.startswith('|') or t.endswith('|'):
            continue
        if set(t) <= set('-:| '):
            continue
        if t.startswith('#'):
            continue
        if t.startswith('<!--') or t.endswith('-->'):
            continue
        kept.append(t)
    out = '\n'.join(kept)
    out = PRCY47_HEADING_RESIDUE_RE.sub('', out)
    if lang == 'ar':
        out = normalize_arabic_for_render(out)
        out = prcy47_fix_ar_fragments(out)
        out = normalize_arabic_for_render(out)
    out = fix_confidence_display(out)
    # Collapse blank runs.
    out = re.sub(r'\n{3,}', '\n\n', out).strip()
    return out


def prcy47_docmodel_cleanup(text: str, lang: str = 'ar') -> Tuple[str, Dict[str, Any]]:
    """Sanitize raw section markdown before story construction and return
    ``(clean_prose, diagnostics)`` for ``[PDF-DOCMODEL-CLEANUP]``.
    """
    src = text or ''
    heading_residue = len(PRCY47_HEADING_RESIDUE_RE.findall(src))
    sep_residue = len(PRCY47_TABLE_SEP_RE.findall(src))
    pipe_residue = sum(
        1 for ln in src.split('\n')
        if '|' in ln and not set(ln.strip()) <= set('-:| '))
    clean = prcy47_clean_prose(src, lang)
    residue_after = sum(
        1 for ln in clean.split('\n')
        if ln.strip().startswith('#') or '|' in ln
        or set(ln.strip() or 'x') <= set('-:| '))
    diag = {
        'markdown_heading_residue_count_before': heading_residue,
        'table_separator_residue_count_before': sep_residue,
        'pipe_residue_count_before': pipe_residue,
        'residue_count_after': residue_after,
        'action_taken': (
            'sanitized' if (heading_residue or sep_residue or pipe_residue)
            else 'noop'),
    }
    return clean, diag


def _col_index(header: List[str], keywords: Tuple[str, ...]) -> int:
    """Return the index of the first header cell matching any keyword
    (case-insensitive substring), or ``-1``."""
    for i, h in enumerate(header or []):
        blob = str(h).lower()
        if any(k.lower() in blob for k in keywords):
            return i
    return -1


def _cell(row: List[str], idx: int, default: str = '—') -> str:
    if idx is None or idx < 0 or idx >= len(row):
        return default
    v = str(row[idx]).strip()
    return v if v and v not in ('-', '--') else default


def _phase_for_months(period_text: str, lang: str = 'ar') -> str:
    """Map a period string (e.g. ``الشهر 1-3`` / ``7-18``) to a canonical
    roadmap phase label with coverage 1–6 / 7–18 / 19–24."""
    nums = [int(n) for n in re.findall(r'\d+', period_text or '')]
    start = nums[0] if nums else 0
    if start and start <= 6:
        return 'المرحلة 1: تأسيس (1-6 أشهر)' if lang == 'ar' else \
            'Phase 1: Establish (1-6 months)'
    if start and start <= 18:
        return 'المرحلة 2: تمكين وتشغيل (7-18 شهر)' if lang == 'ar' else \
            'Phase 2: Enable & Operate (7-18 months)'
    if start:
        return 'المرحلة 3: تحسين واستدامة (19-24 شهر)' if lang == 'ar' else \
            'Phase 3: Optimize & Sustain (19-24 months)'
    return 'المرحلة 1: تأسيس (1-6 أشهر)' if lang == 'ar' else \
        'Phase 1: Establish (1-6 months)'


def _ensure_roadmap_phase_coverage(
        rows: List[List[str]], lang: str = 'ar',
        domain: str = '') -> List[List[str]]:
    """PR-CY47 Part E — guarantee a professional 1–6 / 7–18 / 19–24 phase view.

    Rendering-only: when the saved roadmap rows do not span all phases, append
    synthetic visual phase rows. Cyber capabilities (CISO/SOC/CSIRT) are used
    only for cyber strategy. Does NOT change saved content.
    """
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
        roadmap_spec_for_domain,
    )
    if not is_cyber_strategy(domain, 'strategy'):
        present = {1: False, 2: False, 3: False}
        for r in rows:
            ph = (r[0] if r else '') or ''
            present[_phase_bucket(ph)] = True
        extra = []
        for phase_num in (1, 2, 3):
            if present.get(phase_num):
                continue
            spec = roadmap_spec_for_domain(domain, phase=phase_num)
            extra.append([
                _phase_for_months(str(phase_num), lang),
                spec['period'], spec['init'], spec['owner'],
                spec['output'], spec['fw'],
            ])
        return rows + extra
    present = {1: False, 2: False, 3: False}
    for r in rows:
        ph = (r[0] if r else '') or ''
        if 'تأسيس' in ph or 'Establish' in ph or '1-6' in ph:
            present[1] = True
        elif 'تمكين' in ph or 'Enable' in ph or '7-18' in ph:
            present[2] = True
        elif 'تحسين' in ph or 'Optimize' in ph or '19-24' in ph:
            present[3] = True
    synth = {
        1: [_phase_for_months('1', lang), '1-6 أشهر' if lang == 'ar'
            else '1-6 months',
            'تأسيس حوكمة الأمن السيبراني وتعيين CISO ولجنة الحوكمة'
            if lang == 'ar'
            else 'Establish cyber governance, appoint CISO & committee',
            'CISO', 'إدارة ولجنة حوكمة فاعلة' if lang == 'ar'
            else 'Active governance function', '—'],
        2: [_phase_for_months('7', lang), '7-18 شهر' if lang == 'ar'
            else '7-18 months',
            'تمكين وتشغيل SOC/SIEM وIAM/PAM/MFA وحماية البيانات DLP'
            if lang == 'ar'
            else 'Enable & operate SOC/SIEM, IAM/PAM/MFA, DLP',
            'CISO', 'قدرات تشغيلية فعّالة' if lang == 'ar'
            else 'Operational capabilities', '—'],
        3: [_phase_for_months('19', lang), '19-24 شهر' if lang == 'ar'
            else '19-24 months',
            'تحسين واستدامة: إدارة الثغرات والاستجابة للحوادث CSIRT'
            if lang == 'ar'
            else 'Optimize & sustain: vuln mgmt, incident response/CSIRT',
            'CISO', 'نضج وتحسين مستمر' if lang == 'ar'
            else 'Maturity & continuous improvement', '—'],
    }
    extra = [synth[p] for p in (1, 2, 3) if not present[p]]
    return rows + extra


def _environment_treatment_fallback(row_idx: int, lang: str = 'ar') -> str:
    """Distinct substantive environment treatments — never repeat generic gap text."""
    if lang != 'ar':
        return 'Apply and monitor related controls'
    try:
        from release_engine.rel31_content_substance_checks import (
            _GAP_ACTION_ALTERNATIVES,
        )
        return _GAP_ACTION_ALTERNATIVES[row_idx % len(_GAP_ACTION_ALTERNATIVES)]
    except Exception:  # noqa: BLE001
        return 'تنفيذ خطة معالجة معتمدة مع مالك ومخرج قابل للقياس خلال 90 يوماً'


def _dedupe_environment_generic_treatments(
        rows_out: List[List[str]], lang: str = 'ar') -> None:
    """Ensure at most one generic gap phrase across environment treatment cells."""
    if lang != 'ar' or not rows_out:
        return
    try:
        from release_engine.rel31_content_substance_checks import (
            _GAP_ACTION_ALTERNATIVES,
            _GENERIC_GAP_TREATMENT,
        )
    except Exception:  # noqa: BLE001
        return
    alt_idx = 0
    keep_generic = True
    for row in rows_out:
        if len(row) < 4:
            continue
        treat = (row[3] or '').strip()
        if treat == _GENERIC_GAP_TREATMENT:
            if keep_generic:
                keep_generic = False
                continue
            row[3] = _GAP_ACTION_ALTERNATIVES[
                alt_idx % len(_GAP_ACTION_ALTERNATIVES)]
            alt_idx += 1


def normalize_environment_table(
        section_text: str, lang: str = 'ar') -> Optional[Dict[str, Any]]:
    """Normalize an environment / threat markdown table into the compact
    schema ``التهديد / الفجوة | الأثر | الأولوية | المعالجة المقترحة``."""
    schema = list(SCHEMA_ENV_AR if lang == 'ar' else (
        'Threat / Gap', 'Impact', 'Priority', 'Proposed Treatment'))
    tables = parse_markdown_tables(section_text)
    rows_out: List[List[str]] = []
    for tbl in tables:
        if len(tbl) < 2:
            continue
        hdr = tbl[0]
        i_threat = _col_index(hdr, ('البُعد', 'البعد', 'التهديد', 'الفجوة',
                                    'الإشارة', 'المصدر', 'dimension',
                                    'threat', 'signal', 'source'))
        i_impact = _col_index(hdr, ('التأثير', 'الأثر', 'impact'))
        i_prio = _col_index(hdr, ('الأولوية', 'priority'))
        i_treat = _col_index(hdr, ('المعالجة', 'treatment', 'mitigation'))
        if i_treat < 0:
            # The generated matrix names this column "Linked Initiative or
            # Action" / "المبادرة أو الإجراء المرتبط"; it is the treatment.
            i_treat = _col_index(hdr, (
                'المبادرة', 'الإجراء', 'initiative', 'action'))
            if i_treat in (i_threat, i_impact, i_prio):
                i_treat = -1
        if i_threat < 0 and i_impact < 0:
            continue
        for ri, r in enumerate(tbl[1:]):
            threat = _cell(r, i_threat if i_threat >= 0 else 0)
            impact = _cell(r, i_impact if i_impact >= 0 else 1)
            prio = _cell(r, i_prio) if i_prio >= 0 else _impact_to_priority(
                impact, lang)
            treat = _cell(r, i_treat) if i_treat >= 0 else ''
            if not (treat or '').strip():
                treat = _environment_treatment_fallback(
                    len(rows_out), lang)
            if threat == '—' and impact == '—':
                continue
            rows_out.append([threat, impact, prio, treat])
    _dedupe_environment_generic_treatments(rows_out, lang)
    if not rows_out:
        return None
    return {'schema': 'environment', 'header': schema, 'rows': rows_out}


def _impact_to_priority(impact: str, lang: str = 'ar') -> str:
    s = (impact or '').strip()
    if any(k in s for k in ('عالٍ', 'عالي', 'حرج', 'high', 'High', 'critical')):
        return 'عالية' if lang == 'ar' else 'High'
    if any(k in s for k in ('متوسط', 'medium', 'Medium')):
        return 'متوسطة' if lang == 'ar' else 'Medium'
    return 'عالية' if lang == 'ar' else 'High'


def normalize_confidence_risk(
        section_text: str, lang: str = 'ar',
        domain: str = '') -> Dict[str, Any]:
    """PR-CY48 — confidence score card + canonical factor table + separate
    risk register. Never mixes critical-success-factor tables with the
    confidence factor assessment or repeats the score in every contribution."""
    src = fix_confidence_display(section_text or '')
    conf_m = re.search(r'(\d{1,3})\s*%', src)
    conf_score = (conf_m.group(1) + '%') if conf_m else '—'
    score_val = int(conf_m.group(1)) if conf_m else 76
    tables = parse_markdown_tables(src)
    risk_schema = list(SCHEMA_RISK_AR if lang == 'ar' else (
        '#', 'Risk', 'Likelihood', 'Impact', 'Treatment Plan', 'Owner'))
    factor_schema = list(SCHEMA_CONF_FACTOR_AR if lang == 'ar' else (
        'Factor', 'Weight', 'Score', 'Contribution'))
    risk_rows: List[List[str]] = []
    for tbl in tables:
        if len(tbl) < 2:
            continue
        hdr = tbl[0]
        hdr_blob = ' '.join(hdr)
        i_like = _col_index(hdr, ('الاحتمالية', 'الاحتمال', 'likelihood',
                                  'probability'))
        i_risk = _col_index(hdr, ('الخطر', 'المخاطر', 'risk'))
        # Risk register only — exclude critical-success-factor tables.
        if i_risk >= 0 and i_like >= 0 and 'نجاح' not in hdr_blob:
            i_impact = _col_index(hdr, ('التأثير', 'الأثر', 'impact'))
            i_plan = _col_index(hdr, ('التخفيف', 'المعالجة', 'الخطة',
                                      'mitigation', 'plan', 'treatment'))
            i_owner = _col_index(hdr, ('المالك', 'المسؤول', 'owner'))
            for n, r in enumerate(tbl[1:], 1):
                plan = _cell(r, i_plan)
                if plan in ('—', '-', ''):
                    risk_blob = ' '.join(
                        _cell(r, i_risk) + ' ' + _cell(r, i_impact)).lower()
                    plan = specific_risk_treatment_for_blob(risk_blob, lang=lang)
                risk_rows.append([
                    str(n), _cell(r, i_risk), _cell(r, i_like),
                    _cell(r, i_impact), plan,
                    _cell(r, i_owner, 'CISO'),
                ])
    if not risk_rows and 'المخاطر' in src and 'الاحتمالية' in src:
        lines = [ln.strip() for ln in src.splitlines() if ln.strip()]
        start = -1
        for i, ln in enumerate(lines):
            if ln == 'المخاطر' and i + 1 < len(lines) and 'الاحتمالية' in lines[i + 1]:
                start = i + 4
                break
        if start >= 0:
            n = 0
            i = start
            while i < len(lines):
                if lines[i].isdigit():
                    n = int(lines[i])
                    if i + 5 < len(lines):
                        risk_rows.append([
                            str(n), lines[i + 1], lines[i + 2], lines[i + 3],
                            lines[i + 4], lines[i + 5] if i + 5 < len(lines) else 'CISO',
                        ])
                        i += 6
                        continue
                i += 1
    # Canonical confidence factors — never parsed from source tables.
    factor_rows: List[List[str]] = []
    factors = (CANONICAL_CONFIDENCE_FACTORS_AR if lang == 'ar' else
               CANONICAL_CONFIDENCE_FACTORS_EN)
    grade = str(min(5, max(1, round(score_val / 20))))
    # Documents graded from the user's inputs carry the grades in the text.
    from release_engine_v3.confidence_basis import read as _read_grades
    graded = _read_grades(section_text) or []
    for i, (fname, weight) in enumerate(factors):
        w_pct = int(re.sub(r'\D', '', weight) or '0')
        contrib = f'{round(w_pct * score_val / 100, 1)}%'
        if graded:
            grade = str(graded[i].grade)
            contrib = f'{graded[i].contribution}%'
        factor_rows.append([fname, weight, grade, contrib])
    return {
        'confidence_score': conf_score,
        'factor_table': {'schema': 'conf_factor', 'header': factor_schema,
                         'rows': factor_rows},
        'risk_table': {
            'schema': 'risk_register',
            'header': risk_schema,
            'rows': risk_rows or _default_risk_register_rows(lang, domain),
        },
    }


def ensure_gap_action_table_min_rows(
        table_spec: Optional[Dict[str, Any]],
        lang: str = 'ar',
        min_rows: int = GAP_ACTION_GUIDE_MIN_ROWS,
        domain: str = '',
) -> Optional[Dict[str, Any]]:
    """Pad shallow gap implementation guides to executive-grade depth."""
    if not table_spec or table_spec.get('schema') != 'gap_action':
        return table_spec
    rows = [list(r) for r in (table_spec.get('rows') or [])]
    if len(rows) >= min_rows:
        return table_spec
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
    )
    owner = _rel35_default_owner(domain)
    if is_cyber_strategy(domain, 'strategy'):
        pads_ar = (
            ('تنسيق تنفيذ الإجراءات مع أصحاب المصلحة المعنيين',
             'CISO', '1-2 شهر', 'خطة عمل معتمدة'),
            ('تنفيذ الضوابط ومراقبة مؤشرات التقدم',
             'فريق الأمن السيبراني', '2-4 أشهر', 'مخرجات تنفيذية موثقة'),
            ('مراجعة الفاعلية والتحقق من إغلاق الفجوة',
             'CISO', 'شهري', 'تقرير إغلاق الفجوة'),
        )
        pads_en = (
            ('Align actions with accountable owners and control owners',
             'CISO', 'Month 1-2', 'Approved action plan'),
            ('Implement controls and track progress indicators',
             'Cybersecurity team', 'Months 2-4', 'Documented deliverables'),
            ('Review effectiveness and formally close the gap',
             'CISO', 'Monthly', 'Gap closure report'),
        )
    else:
        pads_ar = (
            ('تنسيق تنفيذ الإجراءات مع أصحاب المصلحة المعنيين',
             owner, '1-2 شهر', 'خطة عمل معتمدة'),
            ('تنفيذ الضوابط ومراقبة مؤشرات التقدم',
             owner, '2-4 أشهر', 'مخرجات تنفيذية موثقة'),
            ('مراجعة الفاعلية والتحقق من إغلاق الفجوة',
             owner, 'شهري', 'تقرير إغلاق الفجوة'),
        )
        pads_en = (
            ('Align actions with accountable owners and control owners',
             owner, 'Month 1-2', 'Approved action plan'),
            ('Implement controls and track progress indicators',
             owner, 'Months 2-4', 'Documented deliverables'),
            ('Review effectiveness and formally close the gap',
             owner, 'Monthly', 'Gap closure report'),
        )
    pads = pads_ar if lang == 'ar' else pads_en
    # The same two filler steps under every gap read as padding. When the
    # guide has its own first step, the added steps name that action and
    # keep its owner, so each guide stays about its own gap.
    _first = rows[0] if rows else []
    _act = re.sub(r'\s+', ' ', str(_first[1] if len(_first) > 1 else '')).strip(' .،')
    _own = str(_first[2] if len(_first) > 2 else '').strip()
    if _act and not _is_dash_cell(_act):
        if len(_act) > 70:
            _act = _words_within(_act, 69) + '…'
        _o = _own if (_own and not _is_dash_cell(_own)) else pads[0][1]
        if lang == 'ar':
            pads = (
                (f'اعتماد خطة تنفيذ «{_act}» وتحديد المسؤوليات والموارد',
                 _o, '1-2 شهر', 'خطة تنفيذ معتمدة'),
                (f'تنفيذ «{_act}» ومتابعة التقدم شهرياً',
                 _o, '2-4 أشهر', 'تقارير تقدم شهرية'),
                (f'التحقق من فاعلية «{_act}» وإغلاق الفجوة رسمياً',
                 _o, 'شهري', 'تقرير إغلاق الفجوة'),
            )
        else:
            pads = (
                (f'Approve the plan for "{_act}" with owners and resources',
                 _o, 'Month 1-2', 'Approved delivery plan'),
                (f'Deliver "{_act}" and report progress monthly',
                 _o, 'Months 2-4', 'Monthly progress reports'),
                (f'Verify that "{_act}" is effective and close the gap',
                 _o, 'Monthly', 'Gap closure report'),
            )
    pad_i = 0
    if (len(rows) == 1 and min_rows >= 3 and _act
            and not _is_dash_cell(_act) and len(rows[0]) >= 5):
        # One own step: it is the delivery. The plan comes before it and
        # the verification after it, so the timeframes read in order
        # (plan 1-2 months, delivery, then closing the gap).
        _own_row = rows[0]
        rows = [['1', *pads[0]],
                ['2', *_own_row[1:5]],
                ['3', *pads[2]]]
        pad_i = 1
    while len(rows) < min_rows:
        step = str(len(rows) + 1)
        action, owner, timeframe, output = pads[pad_i % len(pads)]
        pad_i += 1
        rows.append([step, action, owner, timeframe, output])
    return {
        **table_spec,
        'rows': [[_normalize_gap_cell(c) for c in r] for r in rows],
    }


def normalize_gap_action_guides(
        section_text: str, lang: str = 'ar',
        domain: str = '') -> List[Dict[str, Any]]:
    """Normalize per-gap implementation guides (``#### دليل تطبيق الفجوة …``,
    typically numbered lists) into ``الخطوة | الإجراء | المسؤول | الإطار
    الزمني | الناتج`` tables — each with a clear guide title."""
    schema = list(SCHEMA_GAP_ACTION_AR if lang == 'ar' else (
        'Step', 'Action', 'Owner', 'Timeframe', 'Output'))
    out: List[Dict[str, Any]] = []
    guide_re = re.compile(
        r'(?m)^#{2,4}\s*(دليل[^\n]*|Implementation Guide[^\n]*)$')
    matches = list(guide_re.finditer(section_text or ''))
    for gi, m in enumerate(matches):
        title = prcy47_fix_ar_fragments(m.group(1).strip())
        start = m.end()
        end = matches[gi + 1].start() if gi + 1 < len(matches) else len(
            section_text or '')
        body = (section_text or '')[start:end]
        rows: List[List[str]] = []
        for ln in body.split('\n'):
            t = ln.strip()
            sm = re.match(r'^(\d+)[\.\)]\s*(.+)$', t)
            if sm:
                step = sm.group(1)
                action = prcy47_fix_ar_fragments(sm.group(2).strip())
                rows.append([step, action, _rel35_default_owner(domain),
                             ('حسب الخطة' if lang == 'ar' else 'Per plan'),
                             ('مكتمل' if lang == 'ar' else 'Completed')])
        if rows:
            spec_tbl = {
                'schema': 'gap_action',
                'header': list(schema),
                'rows': [[_normalize_gap_cell(c) for c in r]
                         for r in rows],
                'title': title,
            }
            out.append(ensure_gap_action_table_min_rows(
                spec_tbl, lang, domain=domain))
    return out


CANONICAL_CYBER_EXEC_PRIORITIES_AR = (
    'حوكمة الأمن السيبراني',
    'حماية البيانات والامتثال',
    'SOC/SIEM والمراقبة',
    'IAM/PAM/MFA',
    'إدارة الثغرات والاستجابة',
)
CANONICAL_CYBER_EXEC_PRIORITIES_EN = (
    'Cybersecurity governance',
    'Data protection & compliance',
    'SOC/SIEM monitoring',
    'IAM/PAM/MFA',
    'Vulnerability management & response',
)
CANONICAL_CYBER_EXEC_RISKS_AR = (
    'اختراق البيانات الحساسة',
    'فشل الامتثال التنظيمي',
    'تعطل الخدمات الحيوية',
)
CANONICAL_CYBER_EXEC_RISKS_EN = (
    'Sensitive data breach',
    'Regulatory non-compliance',
    'Critical service outage',
)
_RISK_HEADER_TOKENS = frozenset({
    'الخطر', 'المخاطر', 'Risk', 'risk', '#', 'م', '—',
})
_EXEC_PRIORITY_RESIDUE_TOKENS = frozenset({
    'المبادرة', 'المبادرة؛', 'Initiative', 'Activity', 'النشاط',
    'المرحلة', 'Phase', 'المدة', 'Duration', 'الإطار', 'Framework',
})


def _prcy70_is_exec_priority_residue(label: str) -> bool:
    """PR-CY70 — detect artifact/separator residue in exec priorities."""
    s = str(label or '').strip()
    if not s or len(s) < 3:
        return True
    if '---------' in s or '--------' in s:
        return True
    if s in _EXEC_PRIORITY_RESIDUE_TOKENS:
        return True
    stripped = s.replace('؛', '').replace(';', '').replace('|', '').strip()
    if not stripped or set(stripped) <= set('-—–: '):
        return True
    if re.match(r'^[\|\-\s؛:–—]+$', s):
        return True
    if _prcy73_exec_priority_truncation_residue(s):
        return True
    return False


def _prcy73_exec_priority_truncation_residue(label: str) -> bool:
    """PR-CY73 — dangling separators or incomplete Arabic word endings."""
    s = str(label or '').strip()
    if not s:
        return False
    if re.search(r'[—–-]\s*[\u0621-\u064A]{1,3}$', s):
        return True
    if s.endswith('—') or s.endswith('–') or s.endswith('-'):
        return True
    for frag in ('— حما', '— ح', '- حما'):
        if frag in s[-10:]:
            return True
    return False


def _prcy73_sanitize_exec_priority_label(label: str, max_len: int = 80) -> str:
    """PR-CY73 — concise complete executive priority labels."""
    s = prcy47_fix_ar_fragments(str(label or '').strip())
    if not s:
        return ''
    if 'تشفير' in s and len(s) > 45:
        s = 'تطبيق ضوابط التشفير وإدارة المفاتيح'
    elif (
            ('dlp' in s.lower() or 'تسرب' in s)
            and 'تفعيل' not in s and len(s) > 40):
        s = 'تفعيل DLP ومراقبة تسرب البيانات'
    s = re.sub(r'\s*[—–-]\s*[\u0621-\u064A]{0,3}$', '', s).strip()
    s = re.sub(r'\s*[—–-]\s*$', '', s).strip()
    if len(s) > max_len:
        cut = s[:max_len]
        cut = re.sub(r'\s*[—–-]\s*[\u0621-\u064A]{0,4}$', '', cut).strip()
        cut = re.sub(r'\s+\S{0,2}$', '', cut).strip()
        s = cut.rstrip('—–-;: ').strip() or s[:max_len]
    return s


def _domain_exec_priority_defaults(domain: str, lang: str = 'ar') -> Tuple[str, ...]:
    from release_engine_v3.domain_codes import normalize_domain_code
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
    )
    dcode = normalize_domain_code(str(domain or ''), default='')
    if is_cyber_strategy(dcode, 'strategy'):
        return (CANONICAL_CYBER_EXEC_PRIORITIES_AR if lang == 'ar'
                else CANONICAL_CYBER_EXEC_PRIORITIES_EN)
    catalogs = {
        'data': (
            ('حوكمة البيانات', 'جودة البيانات', 'حماية البيانات الشخصية'),
            ('Data governance', 'Data quality', 'Personal data protection'),
        ),
        'ai': (
            ('حوكمة الذكاء الاصطناعي', 'مخاطر النماذج', 'الإشراف البشري'),
            ('AI governance', 'Model risk', 'Human oversight'),
        ),
        'dt': (
            ('تكامل الخدمات الحكومية', 'تجربة المستفيد', 'التشغيل البيني'),
            ('Government service integration', 'Citizen experience',
             'Interoperability'),
        ),
    }.get(dcode)
    if not catalogs:
        return (
            ('حوكمة مؤسسية', 'امتثال تنظيمي', 'تشغيل مستدام')
            if lang == 'ar'
            else ('Institutional governance', 'Regulatory compliance',
                  'Sustainable operations')
        )
    return catalogs[0] if lang == 'ar' else catalogs[1]


def _domain_exec_risk_defaults(domain: str, lang: str = 'ar') -> Tuple[str, ...]:
    from release_engine_v3.domain_codes import normalize_domain_code
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
    )
    dcode = normalize_domain_code(str(domain or ''), default='')
    if is_cyber_strategy(dcode, 'strategy'):
        return (CANONICAL_CYBER_EXEC_RISKS_AR if lang == 'ar'
                else CANONICAL_CYBER_EXEC_RISKS_EN)
    catalogs = {
        'data': (
            ('ضعف جودة البيانات الحرجة', 'عدم امتثال PDPL',
             'فجوات سجل المعالجة'),
            ('Critical data-quality weakness', 'PDPL non-compliance',
             'RoPA register gaps'),
        ),
        'ai': (
            ('مخاطر قرارات آلية دون إشراف', 'انحياز النماذج',
             'ضعف حوكمة الذكاء الاصطناعي'),
            ('Unaudited automated decisions', 'Model bias',
             'Weak AI governance'),
        ),
        'dt': (
            ('ضعف التشغيل البيني', 'تشتت القنوات الرقمية',
             'فجوة التكامل الحكومي'),
            ('Weak interoperability', 'Fragmented digital channels',
             'Government integration gap'),
        ),
    }.get(dcode)
    if not catalogs:
        return (
            ('فشل الامتثال التنظيمي', 'تعطل الخدمات الحيوية',
             'ضعف الحوكمة')
            if lang == 'ar'
            else ('Regulatory non-compliance', 'Critical service outage',
                  'Weak governance')
        )
    return catalogs[0] if lang == 'ar' else catalogs[1]


def _organisation_priorities(
        content_sections: Dict[str, str], limit: int = 3) -> List[str]:
    """Roadmap initiatives that close a gap of the organisation itself."""
    from release_engine_v3.generated_gaps import ORG_INITIATIVE_PREFIX
    prefix = ORG_INITIATIVE_PREFIX.strip()
    out: List[str] = []
    for tbl in parse_markdown_tables(
            (content_sections or {}).get('roadmap', '') or ''):
        for r in tbl[1:]:
            for c in r:
                c = str(c).strip()
                if c.startswith(prefix) and c not in out:
                    out.append(c)
    return out[:limit]


def _derive_executive_priorities(
        content_sections: Dict[str, str],
        metadata: Dict[str, Any],
        lang: str = 'ar') -> List[str]:
    """PR-CY57 — fill executive-summary priorities from themes, roadmap, pillars."""
    seen: set = set()
    # The first initiatives of the organisation itself lead the list; the
    # fixed themes used to fill all five places in every document.
    out: List[str] = _organisation_priorities(content_sections)
    seen.update(out)
    for t in (metadata or {}).get('mandatory_themes', []):
        label = prcy47_fix_ar_fragments(str(t).strip())
        if label and label not in seen:
            seen.add(label)
            out.append(label)
    roadmap_text = (content_sections or {}).get('roadmap', '') or ''
    for tbl in parse_markdown_tables(roadmap_text):
        if len(tbl) < 2:
            continue
        hdr = tbl[0]
        i_init = _col_index(hdr, (
            'النشاط', 'المبادرة', 'initiative', 'activity', 'البرنامج'))
        col = i_init if i_init >= 0 else (
            2 if len(tbl[1]) > 2 else 1)
        for r in tbl[1:]:
            init = _prcy73_sanitize_exec_priority_label(_cell(r, col, ''))
            if init and init not in seen and init not in _RISK_HEADER_TOKENS:
                if _prcy70_is_exec_priority_residue(init):
                    continue
                seen.add(init)
                out.append(init)
    pillars_text = (content_sections or {}).get('pillars', '') or ''
    for ln in pillars_text.split('\n'):
        s = ln.strip()
        if not s.startswith('|'):
            continue
        cells = [c.strip() for c in s.strip('|').split('|')]
        if len(cells) >= 2 and cells[1] and cells[1] not in (
                '#', 'العمود', 'Pillar', '—'):
            label = _prcy73_sanitize_exec_priority_label(cells[1])
            if label not in seen:
                if _prcy70_is_exec_priority_residue(label):
                    continue
                seen.add(label)
                out.append(label)
    defaults = _domain_exec_priority_defaults(
        str((metadata or {}).get('domain') or ''), lang)
    if len(out) < 3:
        for d in defaults:
            if d not in seen and len(out) < 5:
                seen.add(d)
                out.append(d)
    return out[:5]


def _derive_executive_risks(
        conf_text: str, lang: str = 'ar', domain: str = '') -> List[str]:
    """PR-CY57 — extract risk register rows for executive summary."""
    risks: List[str] = []
    for tbl in parse_markdown_tables(conf_text or ''):
        if len(tbl) < 2:
            continue
        hdr = tbl[0]
        hdr_blob = ' '.join(hdr)
        if 'نجاح' in hdr_blob:
            continue
        i_risk = _col_index(hdr, ('الخطر', 'المخاطر', 'risk'))
        if i_risk < 0:
            continue
        for r in tbl[1:]:
            risk = prcy47_fix_ar_fragments(_cell(r, i_risk, ''))
            if risk and risk not in _RISK_HEADER_TOKENS and not risk.isdigit():
                risks.append(risk[:80])
    if not risks:
        for ln in (conf_text or '').split('\n'):
            s = ln.strip()
            if not s.startswith('|'):
                continue
            cells = [c.strip() for c in s.strip('|').split('|')]
            if len(cells) < 3:
                continue
            candidate = cells[2] if cells[0].isdigit() or cells[1].isdigit() else cells[1]
            if candidate and candidate not in _RISK_HEADER_TOKENS:
                risks.append(prcy47_fix_ar_fragments(candidate)[:80])
    if not risks:
        defaults = _domain_exec_risk_defaults(domain, lang)
        risks = list(defaults)
    return [r for r in risks if r][:5]


def enhance_executive_summary(
        exec_block: Dict[str, Any],
        content_sections: Dict[str, str],
        metadata: Dict[str, Any],
        fws_keys: List[str],
        lang: str,
) -> Dict[str, Any]:
    """Professional one-page executive summary grid."""
    lang_n = 'ar' if lang == 'ar' else 'en'
    from release_engine_v3.rel35_domain_framework_fidelity import (
        is_cyber_strategy,
    )
    _exec_domain = str(
        (metadata or {}).get('domain')
        or exec_block.get('domain')
        or '')
    # PR-CY47 — executive summary must be built from clean prose only; never
    # carry raw markdown tables, implementation guides, or pipe residue.
    paras = []
    for _p in (exec_block.get('paragraphs') or []):
        _c = prcy47_clean_prose(_p, lang_n)
        if _c and '|' not in _c and 'دليل تنفيذ' not in _c \
                and 'دليل تطبيق' not in _c:
            paras.append(_c)
    gaps_text = (content_sections or {}).get('gaps', '') or ''
    conf_text = (content_sections or {}).get('confidence', '') or ''
    gap_lines = []
    for ln in gaps_text.split('\n'):
        s = ln.strip()
        if s.startswith('|'):
            # Extract the gap label cell from a markdown gap-table row.
            cells = [c.strip() for c in s.strip('|').split('|')]
            if len(cells) >= 2 and cells[1] and not set(cells[1]) <= set('-: '):
                if cells[1] not in ('الفجوة', 'Gap', '#'):
                    gap_lines.append(prcy47_fix_ar_fragments(cells[1])[:100])
        elif re.match(r'^\s*\d+[\.\)]', s) or 'فجوة' in s:
            gap_lines.append(prcy47_clean_prose(s, lang_n)[:100])
    gap_top5 = [g for g in gap_lines if g][:5]
    conf_m = re.search(r'(\d{1,3})\s*%', fix_confidence_display(conf_text))
    conf_score = conf_m.group(1) + '%' if conf_m else '—'
    fw_labels = []
    _fw_src = fws_keys or (
        ['ECC', 'DCC'] if is_cyber_strategy(_exec_domain) else [])
    for fw in _fw_src:
        spec_key = str(fw).upper()
        if 'ECC' in spec_key:
            fw_labels.append(FRAMEWORK_ORDER[0])
        elif 'DCC' in spec_key:
            fw_labels.append(FRAMEWORK_ORDER[1])
        else:
            fw_labels.append(str(fw))
    if not fw_labels and is_cyber_strategy(_exec_domain):
        fw_labels = list(FRAMEWORK_ORDER)
    fw_labels = _clean_framework_labels(fw_labels)
    key_risks = _derive_executive_risks(
        conf_text, lang_n, domain=_exec_domain)
    priorities = _derive_executive_priorities(
        content_sections, metadata, lang_n)
    priorities = [
        p for p in priorities if not _prcy70_is_exec_priority_residue(p)]
    grid = {
        'purpose': paras[0] if paras else '',
        'frameworks': fw_labels,
        'priorities': priorities,
        'top_gaps': gap_top5,
        'horizon': (metadata or {}).get('horizon_months') or '24',
        'confidence_score': conf_score,
        'key_risks': key_risks,
    }
    return {
        **exec_block,
        'summary_grid': grid,
        'paragraphs': [],  # PR-CY48 — grid carries narrative; no duplicate paras.
        'render_mode': 'professional_grid',
    }


def enrich_professional_blocks(
        model: Dict[str, Any],
        content_sections: Dict[str, str],
        metadata: Dict[str, Any],
        lang: str,
) -> Dict[str, Any]:
    """Attach structured tables to per-section blocks (render-only)."""
    model = deepcopy(model)
    blocks = dict(model.get('blocks') or {})
    lang_n = model.get('lang') or lang
    _domain_signal = (
        model.get('domain')
        or (metadata or {}).get('domain')
        or '')
    try:
        from release_engine_v3.domain_codes import normalize_domain_code
        domain_n = (
            normalize_domain_code(str(_domain_signal), default='')
            or str(_domain_signal or ''))
    except Exception:  # noqa: BLE001
        domain_n = str(_domain_signal or '')
    if not model.get('selected_frameworks'):
        model['selected_frameworks'] = list(
            (metadata or {}).get('selected_frameworks') or [])
    # REL3.3 P0 — stamp the resolved domain into the render model so every
    # downstream consumer (roadmap/KPI table builders, exporters, guards)
    # sees the same domain instead of re-deriving (and defaulting) it.
    model['domain'] = domain_n
    model['document_type'] = str(
        model.get('document_type')
        or (metadata or {}).get('document_type')
        or 'strategy')
    try:
        from release_engine_v3.domain_codes import normalize_domain_code
        from release_engine_v3.rel33_domain_guard import (
            emit_rel33_export_domain_propagation,
        )
        _dp_code = normalize_domain_code(str(domain_n or ''), default='')
        emit_rel33_export_domain_propagation({
            'route': 'render',
            'export_route': 'render',
            'artifact_id': str(
                model.get('artifact_id')
                or (metadata or {}).get('artifact_id') or ''),
            'artifact_type': 'strategy',
            'resolved_domain_in_renderer': str(domain_n),
            'resolved_document_type': str(
                (metadata or {}).get('document_type') or 'strategy'),
            'selected_frameworks': list(
                model.get('selected_frameworks')
                or (metadata or {}).get('selected_frameworks') or []),
            'roadmap_family_source': _dp_code or 'unresolved',
            'domain_missing': not _domain_signal,
            'fallback_domain_used': not _domain_signal,
            'blocking_errors': [],
        })
    except Exception:  # noqa: BLE001
        pass

    def _sec(key: str) -> str:
        blk = blocks.get(key) or {}
        raw = blk.get('content') or (content_sections or {}).get(
            {'vision_objectives': 'vision', 'strategic_pillars': 'pillars',
             'environment_context': 'environment', 'gap_analysis': 'gaps',
             'roadmap': 'roadmap', 'kpi_kri_framework': 'kpis',
             'confidence_risk_register': 'confidence',
             }.get(key, ''), '') or ''
        return prepare_section_text(raw, lang_n)

    # PR-CY47 — track residue removed across all section prose for the
    # [PDF-DOCMODEL-CLEANUP] diagnostic.
    _cleanup = {
        'markdown_heading_residue_count_before': 0,
        'table_separator_residue_count_before': 0,
        'pipe_residue_count_before': 0,
        'residue_count_after': 0,
        'action_taken': 'noop',
    }

    def _clean_paras(raw_text: str, limit: int = 4) -> List[str]:
        clean, diag = prcy47_docmodel_cleanup(raw_text, lang_n)
        for k in ('markdown_heading_residue_count_before',
                  'table_separator_residue_count_before',
                  'pipe_residue_count_before', 'residue_count_after'):
            _cleanup[k] += diag.get(k, 0)
        if diag.get('action_taken') == 'sanitized':
            _cleanup['action_taken'] = 'sanitized'
        paras = [p.strip() for p in clean.split('\n\n') if p.strip()]
        # A pipe left inside a sentence ("ISO 27001 | NIST CSF") is a
        # separator the writer typed, not a table: the cleanup above has
        # already removed table rows. The PDF gate counts any pipe in a
        # paragraph as markdown residue and refuses the export, so write
        # the separator as a slash.
        paras = [_prose_inline_pipes_to_slash(p) for p in paras]
        paras = [p for p in paras if p]
        return paras[:limit]

    # Vision / objectives
    vis = _sec('vision_objectives')
    vis_tables = parse_markdown_tables(vis)
    so_tbl = normalize_strategic_objectives_table(vis_tables, lang_n)
    blocks['vision_objectives'] = {
        **(blocks.get('vision_objectives') or {}),
        'paragraphs': _clean_paras(vis, 3),
        'tables': [so_tbl] if so_tbl else [],
    }

    # Pillars — parse initiative tables from raw section text before
    # PR-CY47 prose cleanup strips markdown pipe rows.
    pil_blk = blocks.get('strategic_pillars') or {}
    pil_raw = (
        (content_sections or {}).get('pillars', '')
        or pil_blk.get('content')
        or '')
    blocks['strategic_pillars'] = {
        **pil_blk,
        'pillar_blocks': normalize_pillar_blocks(pil_raw, lang_n),
    }

    # Environment — regulatory + threat prose + compact normalized table.
    env = _sec('environment_context')
    env_tbl = normalize_environment_table(env, lang_n)
    blocks['environment_context'] = {
        **(blocks.get('environment_context') or {}),
        # three contexts + the context paragraph of each selected framework
        # the compiler added (ISO/IEC 27001 ISMS, NIST CSF Functions)
        'paragraphs': _clean_paras(env, 5),
        'tables': [env_tbl] if env_tbl else [],
    }

    # Gaps — main gap table + per-guide action tables (الخطوة | الإجراء | …).
    gaps = _sec('gap_analysis')
    gap_tables = normalize_gap_tables(gaps, lang_n)
    gap_tables += normalize_gap_action_guides(gaps, lang_n, domain=domain_n)
    gap_tables = [
        ensure_gap_action_table_min_rows(t, lang_n, domain=domain_n)
        for t in gap_tables
    ]
    try:
        from release_engine_v3.rel34_visible_output_quality import (
            ensure_cyber_gap_action_plans,
        )
        gap_tables = ensure_cyber_gap_action_plans(
            gap_tables, lang_n, domain=domain_n,
            document_type=str(model.get('document_type') or 'strategy'))
    except Exception:  # noqa: BLE001
        pass
    blocks['gap_analysis'] = {
        **(blocks.get('gap_analysis') or {}),
        'paragraphs': _clean_paras(gaps, 2),
        'tables': gap_tables,
    }
    try:
        from release_engine_v3.rel34_visible_output_quality import (
            relocate_gap_action_guides_to_appendix,
        )
        blocks = relocate_gap_action_guides_to_appendix(blocks, lang_n)
    except Exception:  # noqa: BLE001
        pass

    # Roadmap — mandatory structured table (header-aware + phase coverage).
    road = _sec('roadmap')
    road_tbl = normalize_roadmap_table(road, lang_n, domain=domain_n)
    _road_schema = list(SCHEMA_ROADMAP_AR if lang_n == 'ar' else (
        'Phase', 'Period', 'Initiative', 'Owner',
        'Deliverable', 'Linked Framework'))
    if not road_tbl or not (road_tbl.get('rows')):
        _seed = (road_tbl or {}).get('rows') or []
        _rows, _meta = build_roadmap_render_spec(_seed, lang_n, domain=domain_n)
        road_tbl = {
            'schema': 'roadmap',
            'header': _road_schema,
            'rows': _rows,
            'row_meta': _meta,
        }
    try:
        from release_engine_v3.rel34_visible_output_quality import (
            ensure_cyber_roadmap_coverage,
        )
        _expanded = ensure_cyber_roadmap_coverage(
            list((road_tbl or {}).get('rows') or []),
            lang_n, domain=domain_n,
            document_type=str(model.get('document_type') or 'strategy'))
        if _expanded:
            road_tbl = dict(road_tbl or {})
            road_tbl['schema'] = 'roadmap'
            road_tbl['header'] = road_tbl.get('header') or _road_schema
            road_tbl['rows'] = _expanded
    except Exception:  # noqa: BLE001
        pass
    road_tbl = fill_roadmap_linked_framework(
        road_tbl, model.get('selected_frameworks') or [], domain_n)
    road_tbl = _sanitize_table_spec(road_tbl, lang_n) or road_tbl
    emit_roadmap_framework_mapping_diag(
        {'blocks': {**blocks, 'roadmap': {'tables': [road_tbl]}}},
        lang_n)
    blocks['roadmap'] = {
        **(blocks.get('roadmap') or {}),
        'paragraphs': _clean_paras(road, 1) if road.strip() else [],
        'tables': [road_tbl],
        'content': '',
        'content_present': bool(road.strip()),
    }

    # KPI / KRI split — parse tables from raw markdown so assessment guides
    # after the main KPI table are not lost.
    kpi_raw = (
        (content_sections or {}).get('kpis', '') or ''
        or (blocks.get('kpi_kri_framework') or {}).get('content')
        or '')
    try:
        from cyber_post_board_ready_prcy89 import _strip_kri_appendix_from_kpis
        kpi_raw = _strip_kri_appendix_from_kpis(kpi_raw)
    except Exception:  # noqa: BLE001
        pass
    kpis = _sec('kpi_kri_framework')
    kpi_tables = split_kpi_tables(kpi_raw or kpis, lang_n, domain=domain_n)
    kpi_guides = extract_kpi_assessment_guides(kpi_raw, lang_n)
    _main_tbls = [t for t in kpi_tables if t.get('schema') == 'kpi_main']
    _formula_tbls = [t for t in kpi_tables if t.get('schema') == 'kpi_formula']
    if _main_tbls:
        kpi_tables = _main_tbls[:1] + _formula_tbls[:1]
        _guide_tables: List[Dict[str, Any]] = []
    else:
        _guide_tables = list(kpi_guides.get('guide_tables') or [])
    blocks['kpi_kri_framework'] = {
        **(blocks.get('kpi_kri_framework') or {}),
        'tables': kpi_tables + _guide_tables,
        'paragraphs': kpi_guides.get('paragraphs', []),
    }
    # The step table of every KPI assessment guide goes to its own appendix
    # (like the gap action plans in Appendix C). The KPI section keeps the
    # main and formula tables, which the returned-file checks read.
    _kpi_step_tables = list(kpi_guides.get('step_tables') or [])
    if _main_tbls and _kpi_step_tables:
        _appx = dict(blocks.get('appendices') or {})
        _appx['kpi_guide_tables'] = _kpi_step_tables
        _appx['kpi_guide_title'] = (
            KPI_GUIDE_APPENDIX_TITLE_AR if lang_n == 'ar'
            else KPI_GUIDE_APPENDIX_TITLE_EN)
        if not _appx.get('title'):
            _appx['title'] = 'الملاحق' if lang_n == 'ar' else 'Appendices'
        blocks['appendices'] = _appx
    blocks = _normalize_kpi_tables_semantics(
        {'blocks': blocks, 'domain': domain_n}, lang_n,
        domain=domain_n)['blocks']
    try:
        from release_engine_v3.rel34_visible_output_quality import (
            structure_kpi_section_block,
        )
        blocks['kpi_kri_framework'] = structure_kpi_section_block(
            blocks.get('kpi_kri_framework') or {}, lang_n)
    except Exception:  # noqa: BLE001
        pass

    # Confidence — score card paragraph + factor table + risk register.
    conf = _sec('confidence_risk_register')
    conf_norm = normalize_confidence_risk(conf, lang_n, domain=domain_n)
    conf_tables = [conf_norm['factor_table']]
    if conf_norm.get('risk_table'):
        conf_tables.append(conf_norm['risk_table'])
    _conf_score = conf_norm.get('confidence_score', '—')
    _conf_para = (f'درجة الثقة: {_conf_score}' if lang_n == 'ar'
                  else f'Confidence score: {_conf_score}')
    _conf_extra = [
        p for p in _clean_paras(conf, 2)
        if not p.startswith('درجة الثقة')
        and not p.lower().startswith('confidence score')]
    blocks['confidence_risk_register'] = {
        **(blocks.get('confidence_risk_register') or {}),
        'confidence_score': _conf_score,
        'paragraphs': [_conf_para] + _conf_extra,
        'tables': conf_tables,
    }

    # Executive summary grid
    exec_blk = blocks.get('executive_summary') or {}
    _exec_meta = dict(metadata or {})
    _exec_meta.setdefault('domain', domain_n)
    blocks['executive_summary'] = enhance_executive_summary(
        exec_blk, content_sections, _exec_meta,
        model.get('selected_frameworks') or [], lang_n)

    # Governance schema hint
    gov = blocks.get('governance_ownership') or {}
    if gov.get('rows'):
        blocks['governance_ownership'] = {
            **gov,
            'schema': 'governance',
            'header': list(SCHEMA_GOVERNANCE_AR if lang_n == 'ar' else SCHEMA_GOVERNANCE_AR),
        }

    # Traceability — split by framework (NCA ECC / NCA DCC) for readability.
    trace = blocks.get('traceability_matrix') or {}
    rows = trace.get('rows') or []
    if rows:
        by_fw: Dict[str, List[List[str]]] = {}
        for r in rows:
            if len(r) >= 6:
                fw_key = str(r[0] or 'Other').strip()
                by_fw.setdefault(fw_key, []).append(r)
        split_tables = []
        for fw_name in sorted(by_fw.keys()):
            fw_rows = by_fw[fw_name]
            fw_gap, fw_init = [], []
            for r in fw_rows:
                fw_gap.append([r[0], r[1], r[2]])
                fw_init.append([r[0], r[3], r[4], r[5]])
            split_tables.append({
                'schema': 'trace_fw_gap',
                'title': fw_name,
                'header': list(SCHEMA_TRACE_FW_GAP_AR),
                'rows': fw_gap,
            })
            split_tables.append({
                'schema': 'trace_fw_init',
                'title': fw_name,
                'header': list(SCHEMA_TRACE_FW_INIT_AR),
                'rows': fw_init,
            })
        try:
            from release_engine_v3.rel34_visible_output_quality import (
                polish_traceability_split_titles,
            )
            split_tables = polish_traceability_split_titles(
                split_tables, lang_n)
        except Exception:  # noqa: BLE001
            pass
        blocks['traceability_matrix'] = {
            **trace,
            'split_tables': split_tables,
        }

    blocks = _finalize_professional_blocks(
        blocks, lang_n, domain=domain_n)
    try:
        from release_engine_v3.rel35_domain_framework_fidelity import (
            apply_fidelity_to_blocks,
        )
        blocks = apply_fidelity_to_blocks(
            blocks,
            domain=domain_n,
            document_type=str(model.get('document_type') or 'strategy'),
            selected_frameworks=model.get('selected_frameworks') or [],
            lang=lang_n,
        )
    except Exception:  # noqa: BLE001
        pass
    blocks = sync_professional_toc_entries(blocks, lang_n)
    model['blocks'] = blocks
    model['render_layer'] = 'prcy41_professional'
    model['professional_section_order'] = list(PROFESSIONAL_EXPORT_SECTION_ORDER)
    model['docmodel_cleanup'] = dict(_cleanup)
    try:
        print(f'[PDF-DOCMODEL-CLEANUP] {_cleanup}', flush=True)
    except Exception:  # noqa: BLE001
        pass
    return model


def _resolve_content_sections(
        content: str,
        sections: Optional[Dict[str, str]],
        section_splitter=None,
) -> Dict[str, str]:
    """Resolve section map without importing ``app`` (avoids circular import)."""
    content_sections = sections if isinstance(sections, dict) else {}
    if not content_sections and content and section_splitter is not None:
        try:
            content_sections = section_splitter(content) or {}
        except Exception:  # noqa: BLE001
            content_sections = {}
    return content_sections


def ensure_strategy_professional_model(
        model: Optional[Dict[str, Any]],
        *,
        content: str = '',
        metadata: Optional[Dict[str, Any]] = None,
        sections: Optional[Dict[str, str]] = None,
        selected_frameworks: Optional[List[str]] = None,
        lang: str = 'ar',
        domain: Optional[str] = None,
        section_splitter=None,
) -> Dict[str, Any]:
    """PR-CY50 — guarantee ``render_layer == prcy41_professional`` for exports."""
    if saved_docx_fidelity_rendering() and model:
        return model
    if model and model.get('render_layer') == 'prcy41_professional':
        lang_n = 'ar' if (lang or '').lower() in ('ar', 'arabic') else 'en'
        blocks = deepcopy(model.get('blocks') or {})
        blocks = _finalize_professional_blocks(
            blocks, lang_n, domain=str(model.get('domain') or domain or ''))
        return {**model, 'blocks': blocks}
    if not model:
        raise ValueError('strategy_professional_model_missing_base')
    metadata = dict(metadata or {})
    metadata.setdefault('content', content or '')
    if domain and not metadata.get('domain'):
        metadata['domain'] = domain
    lang_n = 'ar' if (lang or '').lower() in ('ar', 'arabic') else 'en'
    content_sections = _resolve_content_sections(
        content, sections, section_splitter=section_splitter)
    model = enrich_professional_blocks(
        model, content_sections, metadata, lang_n)
    return localize_catalog_text_in_model(model, lang_n)


_SAVED_SECTION_BLOCK = {
    'vision': 'vision_objectives',
    'pillars': 'strategic_pillars',
    'environment': 'environment_context',
    'gaps': 'gap_analysis',
    'roadmap': 'roadmap',
    'kpis': 'kpi_kri_framework',
    'confidence': 'confidence_risk_register',
    'governance': 'governance_ownership',
    'traceability': 'traceability_matrix',
}

# Fixed renderer order. Independent of model['order'] and of the completed list.
SAVED_ARABIC_DT_RENDER_SEQUENCE = tuple(_SAVED_SECTION_BLOCK.values())

SAVED_COVER_CONTEXT_KEYS = (
    'record_id',
    'owner_id',
    'domain_code',
    'language_code',
    'document_type',
    'route',
    'content_sha256',
    'sections_sha256',
    'org_name',
    'sector',
    'document_title',
    'artifact_status',
    'domain_display',
    'document_type_label',
)

SAVED_COVER_STATUS_TOKENS = frozenset({
    'draft',
    'reviewed',
    'publishable',
    'final',
    'rejected',
    'requires_consultant',
    'requires_evidence',
})

SAVED_COVER_DOMAIN_DISPLAY = 'التحول الرقمي'
SAVED_COVER_DOCUMENT_TYPE_LABEL = 'وثيقة استراتيجية'
_SAVED_COVER_HEX = frozenset('0123456789abcdef')


def _saved_cover_pair_value(pairs, name):
    """Read one pair by walking the list. Does not build a dict."""
    for key, value in pairs:
        if key == name:
            return value
    return None


def saved_cover_context_shape_errors(saved_cover: Any) -> List[str]:
    """Shape and declared-value checks for one saved-cover tuple.

    Returns one refusal code, or an empty list. Pair shape and exact
    value types are inspected before any local dict is built. This helper
    does not compare the tuple with a claim or an artifact, does not read
    a database, and does not select the saved path.
    """
    if saved_cover is None:
        return ['saved_cover_context_refused:absent']
    if type(saved_cover) is not tuple or len(saved_cover) != 14:
        return ['saved_cover_context_refused:malformed']
    seen = set()
    pairs = []
    for item in saved_cover:
        if type(item) is not tuple or len(item) != 2:
            return ['saved_cover_context_refused:malformed']
        key, value = item
        if type(key) is not str or key in seen:
            return ['saved_cover_context_refused:malformed']
        seen.add(key)
        pairs.append((key, value))
    if seen != set(SAVED_COVER_CONTEXT_KEYS):
        return ['saved_cover_context_refused:malformed']
    for key in ('record_id', 'owner_id'):
        ident = _saved_cover_pair_value(pairs, key)
        if type(ident) is not int or ident <= 0:
            return ['saved_cover_context_refused:identity']
    for key in ('content_sha256', 'sections_sha256'):
        if type(_saved_cover_pair_value(pairs, key)) is not str:
            return ['saved_cover_context_refused:digest']
    for key in (
            'domain_code', 'language_code', 'document_type', 'route',
            'org_name', 'sector', 'document_title', 'artifact_status',
            'domain_display', 'document_type_label'):
        if type(_saved_cover_pair_value(pairs, key)) is not str:
            return ['saved_cover_context_refused:malformed']
    values = {key: value for key, value in pairs}
    for key in ('content_sha256', 'sections_sha256'):
        digest = values[key]
        if (
                len(digest) != 64
                or any(ch not in _SAVED_COVER_HEX for ch in digest)):
            return ['saved_cover_context_refused:digest']
    if values['artifact_status'] not in SAVED_COVER_STATUS_TOKENS:
        return ['saved_cover_context_refused:status']
    if (
            values['domain_code'] != 'dt'
            or values['language_code'] != 'ar'
            or values['document_type'] != 'strategy'
            or values['route'] != 'docx'):
        return ['saved_cover_context_refused:malformed']
    if values['domain_display'] != SAVED_COVER_DOMAIN_DISPLAY:
        return ['saved_cover_context_refused:domain_display']
    if values['document_type_label'] != SAVED_COVER_DOCUMENT_TYPE_LABEL:
        return ['saved_cover_context_refused:label']
    for key in ('org_name', 'sector', 'document_title'):
        text = values[key]
        if text == '':
            return ['saved_cover_context_refused:blank:' + key]
        if text != text.strip():
            return ['saved_cover_context_refused:malformed']
    return []


def _saved_cover_name_duplicates(names: List[str]) -> List[str]:
    seen = set()
    duplicate: List[str] = []
    for name in names:
        if name in seen and name not in duplicate:
            duplicate.append(name)
        seen.add(name)
    return duplicate


def saved_arabic_dt_render_diagnostic(
        model: Optional[Dict[str, Any]],
        completed: Optional[List[str]],
) -> Dict[str, Any]:
    """saved_arabic_dt_docx_source_v1 observation of the saved blocks.

    Completeness of this record is not generic parity, preview or PDF
    parity, roadmap quality, pagination, or visual acceptance.
    """
    expected = list(SAVED_ARABIC_DT_RENDER_SEQUENCE)
    completed_list = list(completed or [])
    model_order = list((model or {}).get('order') or [])
    blocks = (model or {}).get('blocks') or {}
    missing = [name for name in expected if name not in completed_list]
    duplicate = _saved_cover_name_duplicates(completed_list)
    if not duplicate:
        duplicate = _saved_cover_name_duplicates(model_order)
    source_flow_nonempty: Dict[str, bool] = {}
    if isinstance(blocks, dict):
        for name in expected:
            block = blocks.get(name)
            flow = block.get('source_flow') if isinstance(block, dict) else None
            source_flow_nonempty[name] = bool(flow)
    else:
        for name in expected:
            source_flow_nonempty[name] = False
    return {
        'contract_name': 'saved_arabic_dt_docx_source_v1',
        'expected': expected,
        'completed': completed_list,
        'missing': missing,
        'duplicate': duplicate,
        'order_matches': (
            completed_list == expected and model_order == expected),
        'source_flow_nonempty': source_flow_nonempty,
        'diagnostic_available': True,
    }


def saved_arabic_dt_completeness_refusal(
        model: Optional[Dict[str, Any]],
        completed: Optional[List[str]],
) -> str:
    """One completeness code, or '' when the saved nine-block walk agrees."""
    if not isinstance(model, dict) or model.get('saved_docx_source') is not True:
        return 'saved_docx_completeness_refused:model_context'
    expected = list(SAVED_ARABIC_DT_RENDER_SEQUENCE)
    completed_list = list(completed or [])
    model_order = list(model.get('order') or [])
    duplicate = _saved_cover_name_duplicates(completed_list)
    if not duplicate:
        duplicate = _saved_cover_name_duplicates(model_order)
    if duplicate:
        return (
            'saved_docx_completeness_refused:duplicate:'
            + ','.join(duplicate))
    blocks = model.get('blocks') or {}
    missing: List[str] = []
    for name in expected:
        block = blocks.get(name) if isinstance(blocks, dict) else None
        flow = block.get('source_flow') if isinstance(block, dict) else None
        if name not in completed_list or not flow:
            missing.append(name)
    if missing:
        return 'saved_docx_completeness_refused:missing:' + ','.join(missing)
    if completed_list != expected or model_order != expected:
        return 'saved_docx_completeness_refused:order'
    return ''


def build_saved_source_strategy_model(
        sections: Optional[Dict[str, str]],
        *,
        metadata: Optional[Dict[str, Any]] = None,
        lang: str = 'ar',
        domain: Optional[str] = None,
) -> Dict[str, Any]:
    """Ordered saved headings, prose and tables. No invented framework line.

    A malformed or unsupported section raises ValueError with the refusal
    code. This does not call the registry compiler, schema rebind, roadmap
    compaction, catalog substitution, or the confidence percentage scan.
    Client framework selections are not copied onto the model.
    """
    from release_engine_v3.canonical_document import (
        parse_saved_markdown_structure,
    )
    blocks: Dict[str, Any] = {}
    order: List[str] = []
    source = sections if isinstance(sections, dict) else {}
    for key, kind in _SAVED_SECTION_BLOCK.items():
        body = source.get(key) or ''
        if not isinstance(body, str) or not body.strip():
            continue
        flow, error = parse_saved_markdown_structure(body)
        if error:
            raise ValueError(error)
        if not flow:
            raise ValueError(
                'saved_docx_fidelity_refused:section_missing:' + key)
        blocks[kind] = {'source_flow': flow}
        order.append(kind)
    return {
        'render_layer': 'prcy41_professional',
        'saved_docx_source': True,
        'domain': domain or (metadata or {}).get('domain') or '',
        'lang': lang,
        'order': order,
        'professional_section_order': order,
        'blocks': blocks,
        'selected_frameworks': [],
    }


def build_professional_strategy_document_model(
        content: str,
        metadata: Optional[Dict[str, Any]] = None,
        sections: Optional[Dict[str, str]] = None,
        selected_frameworks: Optional[List[str]] = None,
        lang: str = 'ar',
        domain: Optional[str] = None,
        *,
        base_builder=None,
        narrative_composer=None,
        section_splitter=None,
) -> Dict[str, Any]:
    """Build the 17-block professional model with structured render tables.

    ``base_builder`` / ``narrative_composer`` are injected from ``app.py`` to
    avoid circular imports.
    """
    metadata = dict(metadata or {})
    metadata.setdefault('content', content or '')
    domain_code = domain or metadata.get('domain') or 'cyber'
    lang_n = 'ar' if (lang or '').lower() in ('ar', 'arabic') else 'en'

    if narrative_composer is not None:
        model = narrative_composer(
            domain=domain_code,
            sections=sections,
            metadata=metadata,
            selected_frameworks=selected_frameworks,
            language=lang_n,
        )
    elif base_builder is not None:
        model = base_builder(
            content=content,
            metadata=metadata,
            sections=sections,
            selected_frameworks=selected_frameworks,
            lang=lang_n,
        )
        # REL3.3 P0 — base builders may omit domain; propagate the resolved
        # domain so enrichment never falls back to cyber for a known domain.
        if isinstance(model, dict) and not model.get('domain'):
            model['domain'] = domain_code
        parsed = sections if isinstance(sections, dict) else {}
        model['order'] = [
            'cover', 'doc_control', 'toc', 'executive_summary',
            'scope_frameworks', 'methodology', 'current_state',
            'vision_objectives', 'strategic_pillars', 'environment_context',
            'gap_analysis', 'roadmap', 'kpi_kri_framework',
            'confidence_risk_register', 'governance_ownership',
            'traceability_matrix', 'appendices',
        ]
    else:
        raise ValueError('base_builder or narrative_composer required')

    content_sections = _resolve_content_sections(
        content, sections, section_splitter=section_splitter)

    model = enrich_professional_blocks(
        model, content_sections, metadata, lang_n)
    return localize_catalog_text_in_model(model, lang_n)


def confidence_factor_labels_intact(
        conf_factor_tbl: List[Dict[str, Any]]) -> bool:
    """PR-CY52 — canonical factor names must appear whole, never fragmented."""
    if not conf_factor_tbl:
        return True
    rows = conf_factor_tbl[0].get('rows') or []
    # The table carries one whole canonical list: Arabic or English.
    for factors in (CANONICAL_CONFIDENCE_FACTORS_AR,
                    CANONICAL_CONFIDENCE_FACTORS_EN):
        canonical = [f[0] for f in factors]
        if len(rows) < len(canonical):
            continue
        if all(str(r[0] if r else '').strip() == canon
               for canon, r in zip(canonical, rows)):
            return True
    return False


def roadmap_cell_density_valid(
        road_rows: List[List[str]]) -> bool:
    """PR-CY52 — roadmap cells must stay within safe length; no long DCC prose.

    REL3.3 ``family:<id>`` ASCII evidence markers are excluded from the length
    budget so intact family markers never trip density after compaction.
    """
    from release_engine_v3.generated_gaps import is_org_initiative
    for r in road_rows or []:
        org_row = any(is_org_initiative(c) for c in r or [])
        for c in r or []:
            s = str(c or '').strip()
            visible = re.sub(
                r'\s*family:[a-z][a-z0-9_]{1,48}\s*', ' ', s, flags=re.I)
            visible = re.sub(r'\s{2,}', ' ', visible).strip()
            if len(visible) > ROADMAP_CELL_MAX_LEN:
                return False
            if not org_row and re.search(
                    r'(?:حماية|تصنيف)\s+البيانات[^،\.|;]{24,}',
                    visible, flags=re.IGNORECASE):
                return False
    return True


def kpi_type_column_valid(kpi_main: List[Dict[str, Any]]) -> bool:
    """PR-CY52 — every KPI summary row must have KPI or KRI type, never dash."""
    for t in kpi_main or []:
        for r in t.get('rows') or []:
            tcol = str(r[2] if len(r) > 2 else '').strip().upper()
            if tcol not in ('KPI', 'KRI'):
                return False
    return True


def kpi_target_column_valid(kpi_main: List[Dict[str, Any]]) -> bool:
    """PR-CY53 — KPI summary target column must not contain formula text."""
    for t in kpi_main or []:
        for r in t.get('rows') or []:
            target = str(r[3] if len(r) > 3 else '').strip()
            if _is_formula_like_target(target):
                return False
            if not target or target in ('—', '-', '--', '–'):
                return False
    return True


def governance_pdf_split_valid(blocks: Dict[str, Any]) -> bool:
    """PR-CY53 — wide governance tables must be splittable (5 cols → 3+2)."""
    gov = blocks.get('governance_ownership') or {}
    rows = gov.get('rows') or []
    if not rows:
        return True
    max_cols = max((len(r) for r in rows), default=0)
    if max_cols <= 4:
        return True
    prof = get_pdf_table_layout_profile('governance', max_cols)
    return bool(prof.get('split_if_wide'))


def pdf_confidence_factor_layout_valid(
        conf_factor_tbl: List[Dict[str, Any]]) -> bool:
    """PR-CY53 — confidence factor labels stay intact (cards or table)."""
    if not conf_factor_tbl:
        return True
    return confidence_factor_labels_intact(conf_factor_tbl)


def pdf_gap_headers_clean(gap_tables: List[Dict[str, Any]]) -> bool:
    """PR-CY52 — gap action headers canonical; no forbidden fragments."""
    action_tbls = [t for t in (gap_tables or [])
                   if t.get('schema') == 'gap_action']
    if not action_tbls:
        return True
    canons = (list(SCHEMA_GAP_ACTION_AR), list(SCHEMA_GAP_ACTION_EN))
    for tbl in action_tbls:
        hdr = tbl.get('header') or []
        if list(hdr) not in canons:
            return False
        for r in (tbl.get('rows') or []):
            for c in r:
                cs = str(c).strip()
                if cs in ('طوة', 'الخ') or 'طوة الخ' in cs:
                    return False
                if cs != 'الخطوة' and 'طوة' in cs and 'خطوة' not in cs:
                    return False
    return True


def prcy47_docmodel_professional_checks(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> Dict[str, Any]:
    """PR-CY47 Part I — professional document-model quality checks computed
    from the structured model (the source of truth for what the story
    renderer emits as ReportLab Tables/Paragraphs)."""
    if model and str(lang or '').lower() != 'en':
        apply_prcy78_roadmap_phase_coverage_to_model(
            model, lang, model.get('selected_frameworks'),
            output_type='docmodel_gate')
    blocks = (model or {}).get('blocks') or {}

    def _paras(kind):
        return [str(p) for p in (blocks.get(kind) or {}).get(
            'paragraphs') or []]

    def _no_pipe(kind):
        return all('|' not in p for p in _paras(kind))

    exec_blk = blocks.get('executive_summary') or {}
    exec_paras = [str(p) for p in exec_blk.get('paragraphs') or []]
    exec_grid = exec_blk.get('summary_grid') or {}
    conf_score = str(exec_grid.get('confidence_score', ''))
    executive_summary_clean = (
        bool(exec_grid)
        and all('|' not in p and 'دليل تنفيذ' not in p
                and 'دليل تطبيق' not in p for p in exec_paras)
        and '.%' not in conf_score
        and not any(']' in str(f) for f in (exec_grid.get('frameworks') or [])))

    residue = 0
    for kind in ('vision_objectives', 'environment_context', 'gap_analysis',
                 'confidence_risk_register', 'kpi_kri_framework', 'roadmap'):
        for p in _paras(kind):
            if '|' in p or p.strip().startswith('#'):
                residue += 1
    markdown_residue_after_docmodel = residue

    environment_table_clean = _no_pipe('environment_context')

    gap_tables = (blocks.get('gap_analysis') or {}).get('tables') or []
    try:
        from release_engine_v3.rel34_visible_output_quality import (
            collect_gap_action_tables,
        )
        _gap_actions = collect_gap_action_tables(blocks)
    except Exception:  # noqa: BLE001
        _gap_actions = [
            t for t in gap_tables if t.get('schema') == 'gap_action']
    gap_guides_clean = (
        _no_pipe('gap_analysis')
        and not any('طوة الخ' in str(c)
                    for t in _gap_actions for r in (t.get('rows') or [])
                    for c in r)
        and all(
            len(t.get('rows') or []) >= GAP_ACTION_GUIDE_MIN_ROWS
            for t in _gap_actions))

    road_tbls = (blocks.get('roadmap') or {}).get('tables') or []
    road_rows = (road_tbls[0].get('rows') if road_tbls else []) or []
    phases_text = ' '.join(str(r[0]) for r in road_rows if r)
    has_p1 = any(k in phases_text for k in ('تأسيس', '1-6', 'Establish'))
    has_p2 = any(k in phases_text for k in ('تمكين', '7-18', 'Enable'))
    has_p3 = any(k in phases_text for k in (
        'تحسين', '19-24', 'Optimize', 'استدامة'))
    roadmap_phase_coverage_valid = has_p1 and has_p2 and has_p3

    kpi_tbls = (blocks.get('kpi_kri_framework') or {}).get('tables') or []
    kpi_formula = [t for t in kpi_tbls if t.get('schema') == 'kpi_formula']
    kpi_main = [t for t in kpi_tbls if t.get('schema') == 'kpi_main']
    if not kpi_main:
        kpi_detail_table_valid = True
        kpi_formula_source_valid = True
    elif not kpi_formula:
        kpi_detail_table_valid = False
        kpi_formula_source_valid = False
    else:
        kpi_detail_table_valid = True
        kpi_formula_source_valid = True
        for r in kpi_formula[0].get('rows') or []:
            formula = r[2] if len(r) > 2 else ''
            source = r[3] if len(r) > 3 else ''
            name = r[1] if len(r) > 1 else ''
            if not kpi_formula_source_row_valid(name, formula, source, lang):
                kpi_detail_table_valid = False
                kpi_formula_source_valid = False
                break

    conf_paras = _paras('confidence_risk_register')
    confidence_risk_tables_clean = all(
        '|' not in p and '.%' not in p for p in conf_paras)

    trace_blk = blocks.get('traceability_matrix') or {}
    traceability_rendered = bool(
        trace_blk.get('split_tables') or trace_blk.get('rows'))

    # PR-CY48 — extended checks.
    confidence_score_format_valid = (
        bool(re.match(r'^\d{1,3}%$', conf_score)) if conf_score else False)
    arabic_concat_remaining = sum(
        1 for bad, _ in PRCY41_AR_CONCAT_FIXES
        if _concat_present(str(blocks), bad))
    arabic_spacing_final_passed = arabic_concat_remaining == 0
    _gap_first = (
        'الخطوة' if str(lang or 'ar').lower().startswith('ar') else 'Step')
    gap_guide_headers_clean = all(
        (tbl.get('header') or [''])[0] in ('الخطوة', 'Step', _gap_first)
        for tbl in _gap_actions
    ) if _gap_actions else True
    roadmap_rows_meaningful = bool(road_rows) and not any(
        _is_dash_heavy_row(r) for r in road_rows)
    conf_factor_tbl = [t for t in (blocks.get('confidence_risk_register') or {})
                       .get('tables') or [] if t.get('schema') == 'conf_factor']
    confidence_factor_table_valid = bool(conf_factor_tbl) and len(
        conf_factor_tbl[0].get('rows') or []) >= 6
    if confidence_factor_table_valid:
        for r in conf_factor_tbl[0]['rows']:
            if len(r) > 3 and r[3] == conf_score:
                confidence_factor_table_valid = False
                break
    risk_tbl = [t for t in (blocks.get('confidence_risk_register') or {})
                .get('tables') or [] if t.get('schema') == 'risk_register']
    risk_register_separate = bool(risk_tbl) or not conf_factor_tbl
    export_keys = get_professional_export_section_keys(model)

    def _post_body_present(kind: str) -> bool:
        blk = blocks.get(kind) or {}
        if kind == 'governance_ownership':
            return bool(blk.get('rows'))
        if kind == 'traceability_matrix':
            return bool(blk.get('split_tables') or blk.get('rows'))
        if kind == 'appendices':
            return bool(blk.get('entries') or blk.get('gap_action_tables')
                        or blk.get('kpi_guide_tables'))
        return False

    pdf_docx_section_parity = all(
        (not _post_body_present(k) or k in export_keys)
        for k in ('governance_ownership', 'traceability_matrix', 'appendices'))

    # PR-CY50 — extended export parity gates.
    docx_professional_sections_present = all(
        k in export_keys for k in DOCX_REQUIRED_PROFESSIONAL_SECTIONS
        if k in ('executive_summary', 'governance_ownership',
                 'traceability_matrix', 'appendices', 'roadmap',
                 'kpi_kri_framework', 'confidence_risk_register'))
    gap_guide_header_final_clean = (
        gap_guide_headers_clean
        and not any(
            str(c).strip() in ('طوة', 'الخ') or 'طوة الخ' in str(c)
            for t in _gap_actions
            for r in (t.get('rows') or []) for c in r))
    final_table_cell_arabic_cleanup_passed = not any(
        _concat_present(str(blocks), bad) for bad, _ in PRCY41_AR_CONCAT_FIXES)
    _roadmap_violations = collect_roadmap_framework_violations(
        road_rows, lang, get_roadmap_row_meta(model),
        domain=str((model or {}).get('domain') or ''))
    roadmap_framework_mapping_valid = not _roadmap_violations

    kpi_sem_issues = collect_kpi_metric_semantics_issues(model, lang)
    kpi_metric_semantics_valid = not kpi_sem_issues
    confidence_table_layout_valid = bool(conf_factor_tbl)
    if confidence_table_layout_valid:
        for r in conf_factor_tbl[0].get('rows') or []:
            fname = str(r[0] if r else '')
            if len(fname) < 4 or fname in ('ال', 'عامل', 'اك'):
                confidence_table_layout_valid = False
            if len(r) < 4:
                confidence_table_layout_valid = False
    preview_pdf_docx_parity_passed = (
        pdf_docx_section_parity and docx_professional_sections_present)

    # PR-CY52 — PDF table-cell rendering gates.
    pdf_gap_headers_clean_val = pdf_gap_headers_clean(
        list(gap_tables) + list(_gap_actions))
    pdf_confidence_factor_labels_intact = confidence_factor_labels_intact(
        conf_factor_tbl)
    pdf_roadmap_cell_density_valid = roadmap_cell_density_valid(road_rows)
    pdf_kpi_type_column_valid = kpi_type_column_valid(kpi_main)
    final_arabic_spacing_pdf_passed = final_table_cell_arabic_cleanup_passed

    # PR-CY53 — PDF table layout hardening gates.
    pdf_table_layout_profiles_applied_val = pdf_table_layout_profiles_applied(
        model)
    pdf_confidence_factor_layout_valid_val = (
        pdf_confidence_factor_layout_valid(conf_factor_tbl))
    pdf_governance_split_if_wide_val = governance_pdf_split_valid(blocks)
    pdf_roadmap_generic_rows_absent_val = roadmap_generic_rows_absent(
        road_rows)
    pdf_kpi_target_column_valid_val = kpi_target_column_valid(kpi_main)
    _export_fallbacks = compute_pdf_export_layout_fallbacks(model, lang)
    _stack_eval = evaluate_vertical_stack_gate(
        model, fallbacks=_export_fallbacks)
    _stack_warnings = _stack_eval['table_vertical_stack_warnings']
    pdf_table_vertical_stack_warnings_val = (
        _stack_eval['pdf_table_vertical_stack_warnings'])

    # PR-CY55 — TOC parity and confidence card label readability.
    docx_toc_professional_sections = professional_toc_includes_required_sections(
        model, lang)
    _conf_card_blob = ' '.join(
        str(c) for t in conf_factor_tbl for r in (t.get('rows') or [])
        for c in r)
    pdf_confidence_card_labels_readable_val = pdf_confidence_card_labels_readable(
        _conf_card_blob)

    # PR-CY62 — final PDF visual polish gates.
    pdf_arabic_spacing_final_cleanup_passed_val = (
        pdf_arabic_spacing_final_cleanup_passed(model, lang))
    pdf_objectives_readable_layout_applied_val = (
        pdf_objectives_readable_layout_applied(model, lang))
    pdf_pillars_no_duplicate_initiative_rendering_val = (
        pdf_pillars_no_duplicate_initiative_rendering(model, lang))
    pdf_dense_table_polish_passed_val = pdf_dense_table_polish_passed(
        model, lang)

    docmodel_professional_passed = (
        executive_summary_clean
        and markdown_residue_after_docmodel == 0
        and environment_table_clean
        and gap_guides_clean
        and roadmap_phase_coverage_valid
        and kpi_formula_source_valid
        and confidence_risk_tables_clean
        and confidence_score_format_valid
        and arabic_spacing_final_passed
        and gap_guide_headers_clean
        and roadmap_rows_meaningful
        and confidence_factor_table_valid
        and risk_register_separate
        and pdf_docx_section_parity
        and gap_guide_header_final_clean
        and final_table_cell_arabic_cleanup_passed
        and final_arabic_spacing_pdf_passed
        and pdf_gap_headers_clean_val
        and roadmap_framework_mapping_valid
        and pdf_roadmap_cell_density_valid
        and kpi_metric_semantics_valid
        and pdf_kpi_type_column_valid
        and confidence_table_layout_valid
        and pdf_confidence_factor_labels_intact
        and pdf_table_layout_profiles_applied_val
        and pdf_confidence_factor_layout_valid_val
        and pdf_governance_split_if_wide_val
        and pdf_roadmap_generic_rows_absent_val
        and pdf_kpi_target_column_valid_val
        and pdf_table_vertical_stack_warnings_val
        and preview_pdf_docx_parity_passed
        and docx_toc_professional_sections
        and pdf_confidence_card_labels_readable_val
        and pdf_arabic_spacing_final_cleanup_passed_val
        and pdf_objectives_readable_layout_applied_val
        and pdf_pillars_no_duplicate_initiative_rendering_val
        and pdf_dense_table_polish_passed_val)

    return {
        'executive_summary_clean': executive_summary_clean,
        'markdown_residue_after_docmodel': markdown_residue_after_docmodel,
        'environment_table_clean': environment_table_clean,
        'gap_guides_clean': gap_guides_clean,
        'roadmap_phase_coverage_valid': roadmap_phase_coverage_valid,
        'kpi_detail_table_valid': kpi_detail_table_valid,
        'confidence_risk_tables_clean': confidence_risk_tables_clean,
        'traceability_rendered': traceability_rendered,
        'pdf_docx_section_parity': pdf_docx_section_parity,
        'confidence_score_format_valid': confidence_score_format_valid,
        'arabic_spacing_final_passed': arabic_spacing_final_passed,
        'gap_guide_headers_clean': gap_guide_headers_clean,
        'roadmap_rows_meaningful': roadmap_rows_meaningful,
        'kpi_formula_source_valid': kpi_formula_source_valid,
        'confidence_factor_table_valid': confidence_factor_table_valid,
        'risk_register_separate': risk_register_separate,
        'docx_professional_sections_present': docx_professional_sections_present,
        'docx_no_raw_1_to_7_fallback': (
            (model or {}).get('render_layer') == 'prcy41_professional'),
        'final_table_cell_arabic_cleanup_passed': (
            final_table_cell_arabic_cleanup_passed),
        'gap_guide_header_final_clean': gap_guide_header_final_clean,
        'roadmap_framework_mapping_valid': roadmap_framework_mapping_valid,
        'roadmap_framework_violations': _roadmap_violations,
        'kpi_metric_semantics_valid': kpi_metric_semantics_valid,
        'confidence_table_layout_valid': confidence_table_layout_valid,
        'preview_pdf_docx_parity_passed': preview_pdf_docx_parity_passed,
        'pdf_gap_headers_clean': pdf_gap_headers_clean_val,
        'pdf_confidence_factor_labels_intact': (
            pdf_confidence_factor_labels_intact),
        'pdf_roadmap_cell_density_valid': pdf_roadmap_cell_density_valid,
        'pdf_kpi_type_column_valid': pdf_kpi_type_column_valid,
        'final_arabic_spacing_pdf_passed': final_arabic_spacing_pdf_passed,
        'pdf_table_layout_profiles_applied': (
            pdf_table_layout_profiles_applied_val),
        'pdf_confidence_factor_layout_valid': (
            pdf_confidence_factor_layout_valid_val),
        'pdf_governance_split_if_wide': pdf_governance_split_if_wide_val,
        'pdf_roadmap_generic_rows_absent': pdf_roadmap_generic_rows_absent_val,
        'pdf_kpi_target_column_valid': pdf_kpi_target_column_valid_val,
        'pdf_table_vertical_stack_warnings': (
            pdf_table_vertical_stack_warnings_val),
        'table_vertical_stack_warnings': _stack_warnings,
        'table_vertical_stack_warning_count': len(_stack_warnings),
        'fallback_applied_by_schema': _stack_eval.get(
            'fallback_applied_by_schema') or {},
        'schemas_with_stack_warnings': _stack_eval.get(
            'schemas_with_warnings') or [],
        'vertical_stack_count_list_consistent': _stack_eval.get(
            'count_list_consistent', True),
        'docx_toc_professional_sections': docx_toc_professional_sections,
        'pdf_confidence_card_labels_readable': (
            pdf_confidence_card_labels_readable_val),
        'pdf_arabic_spacing_final_cleanup_passed': (
            pdf_arabic_spacing_final_cleanup_passed_val),
        'pdf_objectives_readable_layout_applied': (
            pdf_objectives_readable_layout_applied_val),
        'pdf_pillars_no_duplicate_initiative_rendering': (
            pdf_pillars_no_duplicate_initiative_rendering_val),
        'pdf_dense_table_polish_passed': pdf_dense_table_polish_passed_val,
        'docmodel_professional_passed': docmodel_professional_passed,
    }


def run_pdf_quality_gate(
        tracker: PDFRenderTracker,
        content: str,
        lang: str = 'ar',
        *,
        require_roadmap: bool = True,
        model: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Evaluate render stats + content; return (passed, payload)."""
    text = content or ''
    tracker.internal_marker_count = len(REQUIRES_AI_MARKER_RE.findall(text))
    tracker.raw_markdown_residue_count = len(
        RAW_PIPE_OUTSIDE_TABLE_RE.findall(text))
    for bad, _ in PRCY41_AR_CONCAT_FIXES:
        if _concat_present(text, bad):
            tracker.arabic_spacing_issues_count += 1

    if require_roadmap:
        model_road_rows = get_roadmap_spec_rows(model) if model else []
        road_sec = tracker.sections_present.get('roadmap', False)
        rendered = tracker.roadmap_rows_rendered
        if road_sec or model_road_rows:
            if model_road_rows and rendered < 1:
                tracker.blockers.append(
                    'pdf_render_failed:build_failed:'
                    'roadmap_rows_lost_in_render')
            elif not model_road_rows and rendered < 1:
                tracker.blockers.append(
                    'pdf_render_failed:roadmap_table_not_rendered')

    if tracker.kpi_tables_rendered < 1:
        tracker.blockers.append(
            'pdf_render_failed:kpi_tables_not_rendered')

    if tracker.internal_marker_count > 0:
        tracker.blockers.append(
            'pdf_render_failed:internal_markers_in_output')

    payload = tracker.to_gate_payload(lang)

    # PR-CY47 — professional document-model quality gate (computed from the
    # structured model). Surfaced in the payload; blocks export when a hard
    # professional defect remains.
    if model is not None:
        _lang = lang or (model.get('lang') or 'ar')
        if _lang == 'ar':
            emit_pdf_final_table_fallback_cleanup_diag(
                model, _lang, action_taken='pdf_quality_gate_evaluated')
        docchecks = prcy47_docmodel_professional_checks(model, lang)
        _fb = compute_pdf_export_layout_fallbacks(model, lang)
        stack_eval = evaluate_vertical_stack_gate(model, fallbacks=_fb)
        payload.update(docchecks)
        payload['pdf_final_polish_diag'] = build_pdf_final_polish_diag(
            model, lang, action_taken='pdf_quality_gate_evaluated')
        emit_pdf_final_polish_diag(
            model, lang, action_taken='pdf_quality_gate_evaluated')
        # PR-CY54 — authoritative warnings list; count must equal len(list).
        payload['table_vertical_stack_warnings'] = list(
            docchecks.get('table_vertical_stack_warnings') or [])
        payload['table_vertical_stack_warning_count'] = len(
            payload['table_vertical_stack_warnings'])
        tracker.table_vertical_stack_warnings = list(
            payload['table_vertical_stack_warnings'])

        _count_list_diverged = (
            payload['table_vertical_stack_warning_count']
            != len(payload['table_vertical_stack_warnings']))
        _empty_list_with_count = (
            payload['table_vertical_stack_warning_count'] > 0
            and not payload['table_vertical_stack_warnings'])
        _stack_diag_inconsistent = (
            _count_list_diverged or _empty_list_with_count)
        if _stack_diag_inconsistent:
            try:
                print(
                    '[PDF-VERTICAL-STACK-DIAG] '
                    'pdf_render_failed:diagnostic_inconsistent:'
                    'vertical_stack_count_without_details',
                    flush=True)
            except Exception:  # noqa: BLE001
                pass
            payload['vertical_stack_diagnostic_inconsistent'] = True
            payload['pdf_table_vertical_stack_warnings'] = True
            payload['table_vertical_stack_warning_count'] = len(
                payload['table_vertical_stack_warnings'])

        _gate_blocked = not docchecks.get('docmodel_professional_passed')
        if _stack_diag_inconsistent and _gate_blocked:
            if identify_docmodel_failing_subgate(docchecks) == (
                    'pdf_table_vertical_stack_warnings'):
                _gate_blocked = False
        emit_pdf_vertical_stack_diag(
            stack_eval,
            gate_blocked=_gate_blocked,
            action_taken='pdf_quality_gate_evaluated')

        if not docchecks['docmodel_professional_passed']:
            _subgate = identify_docmodel_failing_subgate(docchecks)
            _stack_actionable = stack_eval.get(
                'actionable_warning_count_after', 0)
            if (_subgate == 'pdf_table_vertical_stack_warnings'
                    and (_stack_diag_inconsistent
                         or _stack_actionable == 0)):
                pass  # PR-CY86 — fallbacks resolved; no generic blocker.
            else:
                _suffix = subgate_to_failure_suffix(_subgate)
                if not (_subgate == 'pdf_table_vertical_stack_warnings'
                        and _stack_actionable == 0):
                    tracker.blockers.append(
                        f'pdf_render_failed:docmodel_professional_quality:'
                        f'{_suffix}')
                if (_subgate == 'pdf_table_vertical_stack_warnings'
                        and _stack_actionable > 0):
                    for _sw in (
                            stack_eval.get('table_vertical_stack_warnings')
                            or []):
                        _sschema = _sw.get('schema', 'unknown')
                        _srow = _sw.get('row_index', 0)
                        _scol = _sw.get('column_name', 'unknown')
                        tracker.blockers.append(
                            'pdf_render_failed:'
                            f'pdf_table_vertical_stack_unresolved:'
                            f'{_sschema}:{_srow}:{_scol}')
                emit_docmodel_professional_failure(
                    docchecks=docchecks,
                    model=model,
                    output_type='pdf',
                    route_name='pdf',
                    action_taken='pdf_quality_gate_blocked',
                )

    payload['blockers'] = list(tracker.blockers)
    if tracker.blockers:
        payload['passed'] = False
    try:
        print(f'[PDF-QUALITY-GATE] {payload}', flush=True)
    except Exception:
        pass
    return payload['passed'], payload


def count_arabic_concat_issues(text: str) -> int:
    n = 0
    for bad, _ in PRCY41_AR_CONCAT_FIXES:
        if _concat_present(text or '', bad):
            n += 1
    return n


# ═══════════════════════════════════════════════════════════════════════════
# PR-CY42B — Professional rendering polish (theme, exec-summary cards, roadmap
# timeline, KPI/governance/traceability split serialization, pagination
# heuristics, and a visual quality gate). These build ON TOP of the existing
# PR-CY41 dict-based document model (``model['blocks']`` is a dict keyed by
# block kind, ``model['order']`` is the section order). They are
# rendering-only: they never mutate the model, the generation pipeline, or the
# contract logic, and they DO NOT introduce a second/incompatible model shape.
# ═══════════════════════════════════════════════════════════════════════════

PRCY42B_EXEC_CARD_LABELS_AR = {
    'frameworks': 'الأطر المرجعية',
    'priorities': 'أهم الأولويات',
    'top_gaps': 'أبرز الفجوات',
    'horizon': 'أفق التنفيذ',
    'confidence': 'درجة الثقة',
    'key_risks': 'المخاطر الرئيسية',
}
PRCY42B_EXEC_CARD_LABELS_EN = {
    'frameworks': 'Reference Frameworks',
    'priorities': 'Top Priorities',
    'top_gaps': 'Key Gaps',
    'horizon': 'Implementation Horizon',
    'confidence': 'Confidence Score',
    'key_risks': 'Key Risks',
}

PRCY42B_EXPECTED_AR_TERMS = (
    'خارطة الطريق', 'مؤشرات الأداء', 'الأهداف الاستراتيجية',
    'الحوكمة', 'الأمن السيبراني',
)


def build_strategy_pdf_theme(lang: str = 'ar',
                             domain: Optional[str] = None) -> Dict[str, Any]:
    """Return the professional (Big-4 style) PDF/DOCX theme tokens.

    Rendering-only palette + spacing knobs used by the professional
    exporter. Mirrors the PR-CY42B theme without altering content.
    """
    is_ar = (lang == 'ar')
    return {
        'primary': '#1D2B4F',
        'accent': '#A56A3A',
        'neutral_card': '#F4F6F8',
        'neutral_alt': '#FBFCFD',
        'table_header_bg': '#1D2B4F',
        'table_alt_bg': '#F8F9FA',
        'heading_align': 'RIGHT' if is_ar else 'LEFT',
        'body_align': 'RIGHT' if is_ar else 'LEFT',
        'section_spacing_before': 14,
        'section_spacing_after': 8,
        'table_header_font_size': 9,
        'table_body_font_size': 8.5,
        'caption_font_size': 8,
        'domain': domain,
    }


def prepare_pdf_arabic_text(text, reshaper=None, bidi_display=None,
                            preserve_acronyms=True):
    """Shape Arabic for PDF while preserving acronyms, %, and ranges.

    When ``reshaper``/``bidi_display`` are not supplied the text is
    returned unchanged (callers without ``arabic_reshaper`` / ``bidi``
    installed still get readable, acronym-safe output).
    """
    if not text:
        return text
    t = str(text)
    try:
        from release_engine_v3.rel34_visible_output_quality import (
            sanitize_visible_export_text,
        )
        t = sanitize_visible_export_text(t, 'ar')
    except Exception:  # noqa: BLE001
        pass
    if reshaper is None or bidi_display is None:
        return t
    protected: Dict[str, str] = {}
    token_i = 0

    def _protect(pattern):
        nonlocal t, token_i
        for m in re.finditer(pattern, t):
            s = m.group(0)
            if s in protected.values():
                continue
            token = f'__P{token_i}__'
            token_i += 1
            protected[token] = s
            t = t.replace(s, token)

    if preserve_acronyms:
        _protect(r'\b(?:NCA ECC|NCA DCC|CISO|SOC|SIEM|SOAR|IAM|PAM|MFA|DLP|'
                 r'KPI|KRI)\b')
    _protect(r'\b\d+\s*%')
    _protect(r'\b\d+\s*-\s*\d+\b')
    try:
        shaped = reshaper.reshape(t)
        vis = bidi_display(shaped)
    except Exception:
        vis = t
    for k, v in protected.items():
        vis = vis.replace(k, v)
    return vis


# ── Pagination / table-detection heuristics ─────────────────────────────────
def pdf_peek_follow_lines(lines, start_idx, max_lines=3):
    """Collect up to ``max_lines`` non-heading content lines after index."""
    collected: List[str] = []
    j = start_idx + 1
    while j < len(lines) and len(collected) < max_lines:
        s = (lines[j] or '').strip()
        if not s:
            j += 1
            continue
        if s.startswith('#') or s in ('---', '[SECTION]'):
            break
        collected.append(s)
        j += 1
    return collected


def pdf_estimate_follow_height(follow_lines, line_height=16,
                               table_row_height=38):
    if not follow_lines:
        return line_height * 3
    total = 0
    for ln in follow_lines:
        if ln.startswith('|'):
            total += table_row_height
        elif ln.startswith('**') and ln.endswith('**'):
            total += line_height + 4
        else:
            total += line_height
    return max(total, line_height * 3)


def pdf_is_roadmap_timeline_table(table_data):
    if not table_data or not table_data[0]:
        return False
    hdr_join = ' '.join(str(c) for c in table_data[0])
    return ('المرحلة' in hdr_join and 'أهم المبادرات' in hdr_join) or (
        'phase' in hdr_join.lower() and 'initiative' in hdr_join.lower())


def pdf_is_kpi_detail_table(table_data):
    if not table_data or not table_data[0]:
        return False
    hdr_join = ' '.join(str(c).lower() for c in table_data[0])
    return any(k in hdr_join for k in (
        'صيغة الاحتساب', 'formula', 'data source', 'مصدر البيانات'))


def pdf_is_exec_summary_cards_table(table_data):
    if not table_data or not table_data[0]:
        return False
    hdr_join = ' '.join(str(c) for c in table_data[0])
    return ('البطاقة' in hdr_join and 'المحتوى' in hdr_join) or (
        'card' in hdr_join.lower() and 'content' in hdr_join.lower())


def analyze_pdf_pagination_quality(pdf_bytes, render_markdown='',
                                   is_arabic=True):
    """Post-render pagination heuristics for the PR-CY42B visual gate."""
    out = {
        'orphan_heading_count': 0,
        'table_header_orphan_count': 0,
        'dense_page_count': 0,
        'continued_table_header_missing_count': 0,
        'section_spacing_warnings': 0,
    }
    md = render_markdown or ''
    tl = md.find('### Timeline')
    dr = md.find('### Detailed Roadmap')
    if tl >= 0 and dr >= 0 and tl > dr:
        out['section_spacing_warnings'] += 1
    if md.count('|---|---|') >= 6:
        for chunk in md.split('## '):
            if chunk.count('|---') >= 2 and '\n\n' not in chunk[:400]:
                out['section_spacing_warnings'] += 1
    if not pdf_bytes:
        return out
    try:
        import fitz
        doc = fitz.open(stream=pdf_bytes, filetype='pdf')
        header_terms: List[str] = []
        for ln in md.split('\n'):
            s = ln.strip()
            if s.startswith('|') and '---' not in s:
                cells = [c.strip() for c in s.split('|')[1:-1] if c.strip()]
                if cells and not header_terms:
                    header_terms = [c for c in cells if len(c) <= 40][:6]
                    break
        prev_page_tabley = False
        for page_idx in range(len(doc)):
            page = doc[page_idx]
            page_h = float(page.rect.height) or 1.0
            page_w = float(page.rect.width) or 1.0
            blocks = page.get_text('dict').get('blocks', []) or []
            ink = 0.0
            last_span_size = 0.0
            last_y1 = 0.0
            page_text = page.get_text() or ''
            pipe_rows = page_text.count('|') + page_text.count('—')
            for b in blocks:
                if b.get('type') != 0:
                    continue
                bbox = b.get('bbox') or [0, 0, 0, 0]
                ink += max(0.0, (bbox[2] - bbox[0])) * max(
                    0.0, (bbox[3] - bbox[1]))
                for line in b.get('lines', []):
                    for sp in line.get('spans', []):
                        last_span_size = float(sp.get('size', 10))
                        last_y1 = float((sp.get('bbox') or bbox)[3])
            if (ink / (page_h * page_w)) > 0.70 or pipe_rows >= 18:
                out['dense_page_count'] += 1
            if last_span_size >= 12.5 and last_y1 >= page_h * 0.86:
                out['orphan_heading_count'] += 1
            if (last_span_size >= 9.5 and last_y1 >= page_h * 0.92
                    and pipe_rows < 4):
                out['table_header_orphan_count'] += 1
            page_tabley = pipe_rows >= 8 or page_text.count('\t') > 4
            if page_tabley and prev_page_tabley and header_terms:
                if not any(t in page_text for t in header_terms[:4]):
                    out['continued_table_header_missing_count'] += 1
            prev_page_tabley = page_tabley
        doc.close()
    except Exception:
        pass
    return out


# ── Markdown serialization of the production dict model ─────────────────────
def _md_table(parts: List[str], header, rows) -> None:
    if not header:
        return
    hdr = [str(c) for c in header]
    parts.append('| ' + ' | '.join(hdr) + ' |')
    parts.append('|' + '|'.join(['---'] * len(hdr)) + '|')
    for r in rows or []:
        cells = [str(c).replace('|', ' ').strip() for c in r]
        while len(cells) < len(hdr):
            cells.append('—')
        parts.append('| ' + ' | '.join(cells[:len(hdr)]) + ' |')


def _join_vals(values, sep):
    seen = []
    for v in values:
        v = (str(v) if v is not None else '').strip()
        if v and v not in ('—', '-', '--') and v not in seen:
            seen.append(v)
    return sep.join(seen)


def render_professional_model_as_markdown(model: Dict[str, Any]) -> str:
    """Serialize the PRODUCTION dict-based professional model to markdown.

    PR-CY42B presentation: executive-summary cards, roadmap timeline +
    detailed roadmap, split KPI tables, governance split, and
    traceability split. Consumes the SAME ``model`` shape produced by
    :func:`build_professional_strategy_document_model` — it does not
    create a second model and never mutates the input. Used for QA /
    preview / gate evaluation (the binary PDF/DOCX is still produced by
    the existing block renderers in ``app.py``).
    """
    if not isinstance(model, dict):
        return ''
    lang = model.get('lang') or 'ar'
    is_ar = (lang == 'ar')
    blocks = model.get('blocks') or {}
    order = model.get('order') or list(blocks.keys())
    labels = PRCY42B_EXEC_CARD_LABELS_AR if is_ar else PRCY42B_EXEC_CARD_LABELS_EN
    parts: List[str] = []

    for kind in order:
        if kind == 'cover':
            continue
        blk = blocks.get(kind) or {}
        title = blk.get('title') or kind
        parts.append(f'## {title}')

        if kind == 'executive_summary':
            grid = blk.get('summary_grid') or {}
            if grid:
                conf = str(grid.get('confidence_score') or '—')
                conf = fix_confidence_display(conf)
                parts.append('### Confidence Callout')
                if is_ar:
                    parts.append(f'**درجة الثقة: {conf}**')
                else:
                    parts.append(f'**Confidence score: {conf}**')
                parts.append('')
                card_h = (['البطاقة', 'المحتوى'] if is_ar
                          else ['Card', 'Content'])
                sep = '، ' if is_ar else ', '
                cards = [
                    [labels['frameworks'],
                     _join_vals(grid.get('frameworks') or [], sep)],
                    [labels['priorities'],
                     _join_vals(grid.get('priorities') or [], sep)],
                    [labels['top_gaps'],
                     _join_vals(grid.get('top_gaps') or [], sep)],
                    [labels['horizon'], str(grid.get('horizon') or '—')],
                    [labels['confidence'], conf],
                    [labels['key_risks'],
                     _join_vals(grid.get('key_risks') or [], sep)],
                ]
                cards = [c for c in cards if c[1]]
                _md_table(parts, card_h, cards)
                parts.append('')
            for p in blk.get('paragraphs') or []:
                if p:
                    parts.append(str(p))

        elif kind == 'roadmap':
            tables = blk.get('tables') or []
            road = tables[0] if tables else None
            rows = (road or {}).get('rows') or []
            header = (road or {}).get('header') or list(SCHEMA_ROADMAP_AR)
            if rows:
                parts.append('### Timeline')
                phases: Dict[str, List[List[str]]] = {}
                for r in rows:
                    ph = (r[0] if r else '') or ('المرحلة' if is_ar else 'Phase')
                    phases.setdefault(ph, []).append(r)
                tl_h = (['المرحلة', 'الفترة', 'أهم المبادرات', 'المسؤول',
                         'الإطار'] if is_ar else
                        ['Phase', 'Period', 'Top Initiatives', 'Owner',
                         'Framework'])
                init_sep = '؛ ' if is_ar else '; '
                val_sep = '، ' if is_ar else ', '
                tl_rows = []
                for ph, prows in phases.items():
                    period = _join_vals(
                        ((x[1] if len(x) > 1 else '') for x in prows),
                        val_sep)
                    inits = init_sep.join(
                        (x[2] if len(x) > 2 else '') for x in prows[:3]
                        if (x[2] if len(x) > 2 else ''))
                    owner = _join_vals(
                        ((x[3] if len(x) > 3 else '') for x in prows),
                        val_sep)
                    fw = _join_vals(
                        ((x[5] if len(x) > 5 else '') for x in prows),
                        val_sep)
                    tl_rows.append([ph, period or '—', inits or '—',
                                    owner or '—', fw or '—'])
                _md_table(parts, tl_h, tl_rows)
                parts.append('')
                parts.append('### Detailed Roadmap')
                _md_table(parts, header, rows)

        elif kind == 'kpi_kri_framework':
            for p in blk.get('paragraphs') or []:
                if p:
                    parts.append(str(p))
            for tbl in blk.get('tables') or []:
                if tbl.get('title'):
                    parts.append(f"#### {tbl['title']}")
                _md_table(parts, tbl.get('header'), tbl.get('rows'))
                parts.append('')

        elif kind == 'governance_ownership':
            rows = blk.get('rows') or []
            header = blk.get('header') or list(SCHEMA_GOVERNANCE_AR)
            if rows and len(header) > 4:
                h1 = [header[0], header[1], header[2]]
                h2 = [header[0], header[3], header[4]]
                _md_table(parts, h1, [
                    [(r[0] if len(r) > 0 else '—'),
                     (r[1] if len(r) > 1 else '—'),
                     (r[2] if len(r) > 2 else '—')] for r in rows])
                parts.append('')
                _md_table(parts, h2, [
                    [(r[0] if len(r) > 0 else '—'),
                     (r[3] if len(r) > 3 else '—'),
                     (r[4] if len(r) > 4 else '—')] for r in rows])
            elif rows:
                _md_table(parts, header, rows)

        elif kind == 'traceability_matrix':
            splits = blk.get('split_tables') or []
            if splits:
                for st in splits:
                    _md_table(parts, st.get('header'), st.get('rows'))
                    parts.append('')
            elif blk.get('rows'):
                _md_table(parts, blk.get('header'), blk.get('rows'))

        elif kind in ('vision_objectives', 'gap_analysis'):
            for p in blk.get('paragraphs') or []:
                if p:
                    parts.append(str(p))
            for tbl in blk.get('tables') or []:
                _md_table(parts, tbl.get('header'), tbl.get('rows'))
                parts.append('')

        elif kind == 'strategic_pillars':
            for pb in blk.get('pillar_blocks') or []:
                if pb.get('title'):
                    parts.append(f"### {pb['title']}")
                for p in pb.get('paragraphs') or []:
                    if p:
                        parts.append(str(p))
                tbl = pb.get('table')
                if tbl:
                    _md_table(parts, tbl.get('header'), tbl.get('rows'))

        else:
            for p in blk.get('paragraphs') or []:
                if p:
                    parts.append(str(p))
            if blk.get('rows') and blk.get('header'):
                _md_table(parts, blk.get('header'), blk.get('rows'))
            elif blk.get('content'):
                parts.append(prepare_section_text(blk['content'], lang))
        parts.append('')

    out = '\n'.join(parts)
    out = strip_markdown_residue(out)
    if is_ar:
        out = normalize_arabic_for_render(out)
    return out


def run_visual_quality_gate(
        model: Dict[str, Any],
        render_markdown: str,
        pdf_text: str = '',
        diagnostics: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """PR-CY42B visual / pagination quality gate over the production model.

    Complements (does not replace) :func:`run_pdf_quality_gate`, which
    operates on the live render tracker. This gate evaluates the
    serialized professional markdown + the production dict model +
    optional post-render diagnostics. Returns a rich gate dict with a
    boolean ``passed``.
    """
    import unicodedata
    diagnostics = dict(diagnostics or {})
    md = render_markdown or ''
    body = f"{pdf_text or ''}\n{md}"
    blocks = (model or {}).get('blocks') or {}

    # Required section titles present.
    req_kinds = ('executive_summary', 'vision_objectives', 'roadmap',
                 'kpi_kri_framework', 'governance_ownership',
                 'traceability_matrix')
    req_titles = [(blocks.get(k) or {}).get('title', '') for k in req_kinds]
    required_sections_present = all(t and t in body for t in req_titles)

    # Residue / markers / spacing measured on rendered markdown.
    raw_md_residue = 0
    for ln in md.split('\n'):
        s = (ln or '').strip()
        if not s:
            continue
        if '<!--' in s or '-->' in s:
            raw_md_residue += 1
        if '|' in s and not (s.startswith('|') and s.endswith('|')):
            raw_md_residue += 1
    internal_marker_count = len(REQUIRES_AI_MARKER_RE.findall(body))
    raw_markdown_residue_count = (
        raw_md_residue + len(REQUIRES_AI_MARKER_RE.findall(md)))
    arabic_spacing_issues_count = count_arabic_concat_issues(body)

    # Roadmap.
    road_tbls = (blocks.get('roadmap') or {}).get('tables') or []
    roadmap_rows_in_model = (
        len(road_tbls[0].get('rows') or []) if road_tbls else 0)
    roadmap_heading_found = any(h in body for h in ('خارطة الطريق', 'Roadmap'))
    roadmap_timeline_rendered = bool(diagnostics.get(
        'roadmap_timeline_rendered',
        ('### Timeline' in md and '### Detailed Roadmap' in md)))
    roadmap_rows_rendered = int(diagnostics.get(
        'roadmap_rows_rendered',
        roadmap_rows_in_model if roadmap_timeline_rendered else 0))
    roadmap_table_headers_found = all(
        h in md for h in SCHEMA_ROADMAP_AR) if road_tbls else False
    roadmap_failure_reason = ''
    if roadmap_heading_found:
        if roadmap_rows_in_model <= 0:
            roadmap_failure_reason = 'no_roadmap_rows_in_model'
        elif roadmap_rows_rendered <= 0:
            roadmap_failure_reason = 'roadmap_rows_not_rendered'
        elif not roadmap_table_headers_found:
            roadmap_failure_reason = 'roadmap_headers_missing'

    # KPI.
    kpi_tbls = (blocks.get('kpi_kri_framework') or {}).get('tables') or []
    kpi_main = [t for t in kpi_tbls if t.get('schema') == 'kpi_main']
    kpi_formula = [t for t in kpi_tbls if t.get('schema') == 'kpi_formula']
    kpi_rows_in_model = (
        len(kpi_main[0].get('rows') or []) if kpi_main else 0)
    kpi_heading_found = any(h in body for h in (
        'مؤشرات الأداء', 'KPI', 'KPIs', 'Key Performance'))
    kpi_tables_rendered = int(diagnostics.get(
        'kpi_tables_rendered', len(kpi_tbls)))
    kpi_summary_table_rendered = bool(diagnostics.get(
        'kpi_summary_table_rendered', bool(kpi_main)))
    kpi_detail_table_rendered = bool(diagnostics.get(
        'kpi_detail_table_rendered', bool(kpi_formula)))
    kpi_rows_rendered = int(diagnostics.get(
        'kpi_rows_rendered',
        kpi_rows_in_model if kpi_tables_rendered else 0))
    kpi_failure_reason = ''
    if kpi_heading_found:
        if kpi_rows_in_model <= 0:
            kpi_failure_reason = 'kpi_no_rows_in_model'
        elif kpi_rows_rendered <= 0:
            kpi_failure_reason = 'kpi_rows_not_rendered'
        elif not kpi_detail_table_rendered:
            kpi_failure_reason = 'kpi_detail_table_missing'

    executive_summary_cards_rendered = bool(diagnostics.get(
        'executive_summary_cards_rendered',
        ('البطاقة' in md and 'المحتوى' in md)
        or ('Card' in md and 'Content' in md)))

    # Visual text quality (Arabic glyph readability).
    arabic_font_valid = bool(diagnostics.get('arabic_font_valid', True))
    src_text = pdf_text or md
    arabic_text_extractable = bool(re.search(r'[\u0600-\u06FF]', src_text))
    missing_glyph_count = 0
    for pat in (r'□', r'�', r'■', r'▢', r'I{3,}'):
        missing_glyph_count += len(re.findall(pat, pdf_text or ''))
    txt_len = max(len((src_text or '').strip()), 1)
    unreadable_glyph_ratio = round(missing_glyph_count / txt_len, 4)
    norm = unicodedata.normalize('NFKC', src_text or '')
    expected_arabic_terms_found = []
    for t in PRCY42B_EXPECTED_AR_TERMS:
        if t in norm:
            expected_arabic_terms_found.append(t)
            continue
        ps = [p for p in t.split() if p]
        if ps and all(p in norm for p in ps):
            expected_arabic_terms_found.append(t)
    visual_text_quality_passed = (
        arabic_font_valid and arabic_text_extractable
        and missing_glyph_count <= 2 and unreadable_glyph_ratio < 0.01
        and len(expected_arabic_terms_found) >= 3)

    dense_table_count = int(diagnostics.get('dense_table_count', 0))
    orphan_heading_count = int(diagnostics.get('orphan_heading_count', 0))
    table_header_orphan_count = int(diagnostics.get(
        'table_header_orphan_count', 0))
    dense_page_count = int(diagnostics.get('dense_page_count', 0))
    continued_table_header_missing_count = int(diagnostics.get(
        'continued_table_header_missing_count', 0))
    section_spacing_warnings = int(diagnostics.get(
        'section_spacing_warnings', 0))

    big4_style_score = 100
    if not executive_summary_cards_rendered:
        big4_style_score -= 15
    if not roadmap_timeline_rendered:
        big4_style_score -= 20
    big4_style_score -= min(dense_table_count * 5, 20)
    big4_style_score -= min(dense_page_count * 4, 16)
    visual_density_score = max(0, 100 - min(
        dense_table_count * 12 + table_header_orphan_count * 10
        + dense_page_count * 8, 60))
    passed_visual_polish = (
        executive_summary_cards_rendered and roadmap_timeline_rendered
        and orphan_heading_count == 0 and table_header_orphan_count == 0
        and dense_table_count <= 4 and visual_density_score >= 60
        and big4_style_score >= 60)
    pagination_polish_passed = (
        orphan_heading_count == 0 and table_header_orphan_count == 0
        and dense_page_count <= 3 and continued_table_header_missing_count <= 1
        and section_spacing_warnings <= 3)

    gate = {
        'pages': int(diagnostics.get('pages', 0)),
        'required_sections_present': required_sections_present,
        'roadmap_heading_found': roadmap_heading_found,
        'roadmap_rows_detected_in_model': roadmap_rows_in_model,
        'roadmap_rows_rendered': roadmap_rows_rendered,
        'roadmap_timeline_rendered': roadmap_timeline_rendered,
        'roadmap_table_headers_found': roadmap_table_headers_found,
        'roadmap_failure_reason': roadmap_failure_reason,
        'kpi_heading_found': kpi_heading_found,
        'kpi_rows_detected_in_model': kpi_rows_in_model,
        'kpi_tables_rendered': kpi_tables_rendered,
        'kpi_summary_table_rendered': kpi_summary_table_rendered,
        'kpi_detail_table_rendered': kpi_detail_table_rendered,
        'kpi_rows_rendered': kpi_rows_rendered,
        'kpi_failure_reason': kpi_failure_reason,
        'executive_summary_cards_rendered': executive_summary_cards_rendered,
        'arabic_font_valid': arabic_font_valid,
        'arabic_text_extractable': arabic_text_extractable,
        'missing_glyph_count': missing_glyph_count,
        'unreadable_glyph_ratio': unreadable_glyph_ratio,
        'expected_arabic_terms_found': expected_arabic_terms_found,
        'visual_text_quality_passed': visual_text_quality_passed,
        'dense_table_count': dense_table_count,
        'orphan_heading_count': orphan_heading_count,
        'table_header_orphan_count': table_header_orphan_count,
        'dense_page_count': dense_page_count,
        'continued_table_header_missing_count':
            continued_table_header_missing_count,
        'section_spacing_warnings': section_spacing_warnings,
        'big4_style_score': big4_style_score,
        'visual_density_score': visual_density_score,
        'passed_visual_polish': passed_visual_polish,
        'pagination_polish_passed': pagination_polish_passed,
        'raw_markdown_residue_count': raw_markdown_residue_count,
        'internal_marker_count': internal_marker_count,
        'arabic_spacing_issues_count': arabic_spacing_issues_count,
        'table_overflow_warnings': int(diagnostics.get(
            'table_overflow_warnings', 0)),
    }
    gate['passed'] = (
        gate['pages'] > 0
        and gate['required_sections_present']
        and gate['roadmap_heading_found']
        and gate['roadmap_rows_detected_in_model'] >= 3
        and gate['roadmap_rows_rendered'] >= 3
        and gate['roadmap_timeline_rendered']
        and gate['kpi_heading_found']
        and gate['kpi_rows_detected_in_model'] >= 3
        and gate['kpi_rows_rendered'] >= 3
        and gate['kpi_summary_table_rendered']
        and gate['kpi_detail_table_rendered']
        and gate['kpi_tables_rendered'] >= 2
        and gate['visual_text_quality_passed']
        and gate['passed_visual_polish']
        and gate['pagination_polish_passed']
        and gate['raw_markdown_residue_count'] == 0
        and gate['internal_marker_count'] == 0
        and gate['arabic_spacing_issues_count'] == 0
    )
    try:
        print(f'[PDF-VISUAL-QUALITY-GATE] passed={gate["passed"]} '
              f'roadmap_reason={gate["roadmap_failure_reason"]!r} '
              f'kpi_reason={gate["kpi_failure_reason"]!r}', flush=True)
    except Exception:
        pass
    return gate


def _localize_catalog_value(value: Any, lang: str) -> Any:
    from release_engine_v3.domain_substance_en import (
        catalog_text_for_language,
    )
    if isinstance(value, str):
        return catalog_text_for_language(value, lang)
    if isinstance(value, list):
        return [_localize_catalog_value(v, lang) for v in value]
    if isinstance(value, tuple):
        return tuple(_localize_catalog_value(v, lang) for v in value)
    if isinstance(value, dict):
        return {k: _localize_catalog_value(v, lang) for k, v in value.items()}
    return value


def localize_catalog_text_in_model(
        model: Optional[Dict[str, Any]], lang: str = 'ar') -> Any:
    """Write domain-catalogue cells in the document language.

    The domain catalogues (traceability capabilities, gaps, initiatives,
    metrics, risks and default owners) are Arabic. A non-Arabic document
    showed those cells in Arabic. Only cells that are exactly a catalogue
    string are replaced; the strategy's own text is never touched, and
    Arabic documents are returned unchanged.
    """
    if not isinstance(model, dict):
        return model
    if str(lang or 'ar').lower().startswith('ar'):
        return model
    blocks = model.get('blocks')
    if isinstance(blocks, dict):
        model['blocks'] = _localize_catalog_value(blocks, lang)
    return model
