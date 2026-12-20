"""Table header text in the strategy PDF must be readable.

Header rows of the structured tables have a navy background. The table
style sets ``TEXTCOLOR`` white for row 0, but that only applies to plain
strings; the header cells are Paragraphs and kept the navy label colour, so
the column titles were invisible (navy on navy).
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_pdf_header_visible_')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault(
    'DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')
os.environ.setdefault('REL2_SKIP_EXPORT_EVIDENCE', '1')

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tests.test_rel36_bilingual_preview_export_authority import (  # noqa: E402
    _cyber_en_sections,
    _export_pair,
)

_NAVY = 0x1D2B4F
_WHITE = 0xFFFFFF
_HEADER_LABELS = (
    'Strategic Objective', 'Measurable Target', 'Initiative',
    'Expected Deliverable', 'Calculation Formula', 'Likelihood',
)


def _pdf_bytes(export) -> bytes:
    for attr in ('pdf_bytes', 'bytes_data', 'data', 'content'):
        val = getattr(export, attr, None)
        if isinstance(val, (bytes, bytearray)) and val[:4] == b'%PDF':
            return bytes(val)
    if isinstance(export, (bytes, bytearray)):
        return bytes(export)
    raise AssertionError(f'no PDF bytes on {type(export).__name__}')


class PdfTableHeaderVisibleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import fitz  # noqa: F401
        except Exception as exc:  # pragma: no cover
            raise unittest.SkipTest(f'PyMuPDF unavailable: {exc}')
        out = _export_pair(_cyber_en_sections(), lang='en', domain='cyber')
        cls.pdf = _pdf_bytes(out['pdf_export'])

    def _header_spans(self):
        import fitz
        doc = fitz.open(stream=self.pdf, filetype='pdf')
        spans = []
        for page in doc:
            for block in page.get_text('dict')['blocks']:
                for line in block.get('lines', []):
                    for span in line['spans']:
                        text = span['text'].strip()
                        if (text in _HEADER_LABELS
                                and 'Bold' in span['font']
                                and span['size'] <= 9.5):
                            spans.append((text, span['color']))
        return spans

    def test_header_cells_are_found(self):
        self.assertTrue(self._header_spans(), 'no table header cells found')

    def test_header_text_is_white_not_navy(self):
        spans = self._header_spans()
        navy = sorted({t for t, c in spans if c == _NAVY})
        self.assertEqual(navy, [], f'navy-on-navy header text: {navy}')
        self.assertTrue(all(c == _WHITE for _t, c in spans), spans)


if __name__ == '__main__':
    unittest.main()
