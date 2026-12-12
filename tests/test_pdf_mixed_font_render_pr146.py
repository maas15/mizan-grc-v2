"""Render real PDF bytes with the production Arabic/font/table helpers.

Each case runs in a subprocess because ReportLab font registration is global.
The Amiri case exposes only the bundled font to production font selection.
"""
import ast
import contextlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import unicodedata

import pytest

ROOT = Path(__file__).resolve().parents[1]
FUNCTIONS = {
    '_pdf_font_codepoints', '_pdf_font_runs', '_pdf_text_width',
    '_pdf_font_fallback_markup', '_arabic_pdf_font_candidates', '_ensure_arabic_pdf_font',
    '_arabic_bidi_line',
    '_process_arabic_layout', 'process_arabic', '_process_arabic_table_layout',
    'process_arabic_table', '_pro_text', '_pro_render_schema_table',
}


def _render_case(mode, output):
    from bidi.algorithm import get_display
    import arabic_reshaper
    import fitz
    from PyPDF2 import PdfReader
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_RIGHT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import cm, inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    sys.path.insert(0, str(ROOT))
    tree = ast.parse((ROOT / 'app.py').read_text())
    functions = [node for node in ast.walk(tree)
                 if isinstance(node, ast.FunctionDef) and node.name in FUNCTIONS]
    assert {node.name for node in functions} == FUNCTIONS
    namespace = {
        'FontRegistrationError': type('FontRegistrationError', (RuntimeError,), {}),
        '_ARABIC_PDF_FONT_REGISTERED': False, '_ARABIC_PDF_FONT_NAME': 'Helvetica',
        '_ARABIC_PDF_FONT_BOLD': 'Helvetica-Bold', '_ARABIC_PDF_FONT_PATH': '',
        'is_arabic': True, 'arabic_reshaper': arabic_reshaper, 'get_display': get_display,
        # The fixture is already accepted display text; isolate the rendering boundary.
        '_prepare_final_render_text': lambda text, lang: text,
        '_maybe_arabic_role_label': lambda text: text,
        'arabic_wrap_width': A4[0] - 3 * cm - 12,
        'Paragraph': Paragraph, 'ParagraphStyle': ParagraphStyle, 'Table': Table,
        'TableStyle': TableStyle, 'Spacer': Spacer, 'inch': inch, 'colors': colors,
        '_PRO_PAGE_W': A4[0] - 3 * cm, '_PRO_NAVY': colors.HexColor('#1D2B4F'),
    }
    exec(compile(ast.fix_missing_locations(ast.Module(body=functions, type_ignores=[])),
                 str(ROOT / 'app.py'), 'exec'), namespace)
    amiri = ROOT / 'static/fonts/Amiri-Regular.ttf'
    noto = Path('/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf')
    dejavu = Path('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')
    candidates = [str(amiri)] if mode == 'bundled' else [str(noto), str(amiri), str(dejavu)]
    namespace['_arabic_pdf_font_candidates'] = lambda: candidates
    with contextlib.redirect_stdout(io.StringIO()):
        regular, bold = namespace['_ensure_arabic_pdf_font'](required=True)
    namespace.update({
        'arabic_font_name': regular, 'arabic_font_bold': bold,
        '_pro_value_sty': ParagraphStyle('Value', fontName=regular, fontSize=10,
                                         leading=14, alignment=TA_RIGHT),
        '_pro_label_sty': ParagraphStyle('Label', fontName=bold, fontSize=10,
                                         leading=14, alignment=TA_RIGHT,
                                         textColor=colors.HexColor('#1D2B4F')),
    })
    if mode == 'complete':
        assert namespace['_ARABIC_PDF_FONT_PATH'] in {str(amiri), str(dejavu)}
        assert set(map(ord, 'NCA CCC CISO ≥≤÷×–—%/')) <= namespace['_pdf_font_codepoints'](regular)
    else:
        assert namespace['_ARABIC_PDF_FONT_PATH'] == str(amiri)
        assert namespace['_pdf_text_width']('≥', regular, 10) > 0
        # A newer bundled Amiri may acquire the operators. Exercise the fallback
        # when needed without rejecting a legitimate font coverage improvement.
        if ord('≥') not in namespace['_pdf_font_codepoints'](regular):
            assert '<font name="Symbol">' in namespace['_pdf_font_fallback_markup']('≥95%', regular)

    mixed = 'حوكمة NCA CCC وCISO وIAM/MFA/PAM بنسبة ≥ 95% وزمن ≤ 4 ساعات'
    body = namespace['process_arabic'](mixed, regular, 10)
    bold_body = namespace['process_arabic']('<b>معيار NCA CCC ≥ 95%</b>', bold, 10)
    cell = namespace['process_arabic_table']('مصدر SIEM/SOC وصيغة 100 ÷ 5 × 2 – 1', 400, 10)
    decimal_math = namespace['process_arabic'](
        'نتيجة -3.5 + 2.25 = -1.25 ونسبة ≥ 95.5%', regular, 10)
    assert not any(control in value for control in ('\u202a', '\u202c')
                   for value in (body, cell, decimal_math))
    table = namespace['_pro_render_schema_table']({
        'schema': 'font_regression',
        'header': ['#', 'المؤشر', 'القيمة المستهدفة', 'مصدر البيانات'],
        'rows': [
            ['1', 'ضوابط NCA CCC وCISO', '≥ 95% و≤ 4 ساعات', 'SIEM/SOC ÷ × – /'],
            ['2', 'مراجعة IAM/MFA/PAM', '≥ 90%', 'مصفوفة المسؤولية المشتركة'],
        ],
    })
    owner = 'مدير حوكمة الأمن السحابي'
    narrow_table = namespace['_pro_render_schema_table']({
        'schema': 'font_regression_narrow',
        'header': ['#', 'المسؤول', 'المخرج المتوقع'],
        'rows': [['1', owner, 'مصفوفة المسؤولية المشتركة وميثاق الحوكمة معتمدان']],
    }, col_weights=[0.08, 0.12, 0.80])
    assert '<br/>' in narrow_table[0]._cellvalues[1][1].text
    with pytest.raises(namespace['FontRegistrationError']):
        namespace['_pro_text']('حرف غير مدعوم \U0001f984')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    pdf_path = output / (mode + '-mixed-font.pdf')
    SimpleDocTemplate(str(pdf_path), pagesize=A4).build([
        Paragraph(body, namespace['_pro_value_sty']), Spacer(1, 14),
        Paragraph(bold_body, namespace['_pro_value_sty']), Spacer(1, 14),
        Paragraph(cell, namespace['_pro_value_sty']), Spacer(1, 14),
        Paragraph(decimal_math, namespace['_pro_value_sty']), Spacer(1, 18), *table,
        Spacer(1, 18), *narrow_table,
    ])
    reader = PdfReader(pdf_path)
    text = '\n'.join(page.extract_text() or '' for page in reader.pages)
    for token in ('NCA CCC', 'CISO', 'IAM/MFA/PAM', 'SIEM/SOC', '≥', '≤', '÷', '×', '–', '%'):
        assert token in text, (mode, token, text)
    assert '\x00' not in text, 'Missing-font glyphs must not be emitted as NUL'
    normalized = re.sub(r'\s+', ' ', unicodedata.normalize('NFKC', text))
    assert owner in normalized, ('Column wrapping must preserve Arabic line order', normalized)

    # Inspect the actual painted left-to-right glyph positions. Inverse bidi
    # decoding would hide a reversed arithmetic run or reverse a correct one.
    painted_lines = []
    with fitz.open(pdf_path) as rendered_pdf:
        for page in rendered_pdf:
            for block in page.get_text('rawdict')['blocks']:
                for line in block.get('lines', []):
                    glyphs = [glyph for span in line['spans'] for glyph in span['chars']]
                    glyphs.sort(key=lambda glyph: glyph['origin'][0])
                    painted_lines.append(''.join(glyph['c'] for glyph in glyphs))
    compact_lines = [re.sub(r'\s+', '', value) for value in painted_lines]
    for expression in ('100 ÷ 5 × 2 – 1', '≥ 95%', '≤ 4',
                       '-3.5 + 2.25 = -1.25', '≥ 95.5%'):
        assert any(re.sub(r'\s+', '', expression) in line for line in compact_lines), (
            'Painted arithmetic/threshold order differs from source', expression, painted_lines)

    # Inspect actual PDF drawing colors. A TableStyle TEXTCOLOR alone does not
    # override Paragraph textColor, which caused invisible navy-on-navy headers.
    white_text = []
    for page in reader.pages:
        state = [(0, 0, 0)]

        def before(operator, operands, cmatrix, tmatrix):
            if operator == b'q':
                state.append(state[-1])
            elif operator == b'Q' and len(state) > 1:
                state.pop()
            elif operator == b'rg':
                state[-1] = tuple(float(value) for value in operands)

        def visit(value, cmatrix, tmatrix, font, size):
            if value.strip() and state[-1] == (1, 1, 1):
                white_text.append(value.strip())

        page.extract_text(visitor_operand_before=before, visitor_text=visit)
    assert len(white_text) >= 4, white_text
    assert any('#' in value for value in white_text), white_text
    assert any(any('\u0600' <= char <= '\ufeff' for char in value) for value in white_text)
    return {'path': str(pdf_path), 'selected_font': namespace['_ARABIC_PDF_FONT_PATH'],
            'null_glyphs': text.count('\x00'), 'white_header_runs': len(white_text),
            'text': text}


@pytest.mark.parametrize('mode', ['complete', 'bundled'])
def test_real_pdf_preserves_mixed_scripts_operators_and_white_headers(mode, tmp_path):
    if mode == 'complete' and not Path('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf').is_file():
        pytest.skip('System DejaVu face unavailable; bundled-only case remains mandatory')
    proc = subprocess.run([sys.executable, str(Path(__file__).resolve()), mode, str(tmp_path)],
                          capture_output=True, text=True, cwd=ROOT, timeout=40)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    result = json.loads(proc.stdout)
    assert result['null_glyphs'] == 0 and result['white_header_runs'] >= 4


if __name__ == '__main__':
    print(json.dumps(_render_case(sys.argv[1], sys.argv[2]), ensure_ascii=False))
