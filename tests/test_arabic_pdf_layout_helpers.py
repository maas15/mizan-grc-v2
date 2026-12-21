"""Small, renderer-independent pieces of the Arabic PDF layout fixes."""
import importlib
import os
import sys


def _app():
    os.environ.setdefault('TESTING', '1')
    if 'app' in sys.modules:
        return sys.modules['app']
    return importlib.import_module('app')


def test_stuttered_conjunction_is_collapsed():
    app = _app()
    src = 'بتسرب البيانات الشخصية وووووووووووالمعلومات الحكومية'
    out = app._prepare_final_render_text(src, 'ar')
    assert 'ووو' not in out
    assert 'الشخصية والمعلومات' in out


def test_normal_double_waw_is_untouched():
    app = _app()
    out = app._prepare_final_render_text('وورد اسم الجهة في السجل', 'ar')
    assert out.startswith('وورد')


def test_bold_markup_maps_to_the_bold_arabic_face():
    app = _app()
    name, bold = app._ensure_arabic_pdf_font(required=False)
    if name != 'ArabicFont':
        return  # no Arabic font on this machine
    from reportlab.lib.fonts import tt2ps
    assert tt2ps('ArabicFont', 1, 0) == bold


def test_bundled_amiri_fonts_are_present():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for fname in ('Amiri-Regular.ttf', 'Amiri-Bold.ttf', 'OFL-Amiri.txt'):
        assert os.path.exists(os.path.join(root, 'static', 'fonts', fname))
