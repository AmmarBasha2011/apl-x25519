"""مولّد تلقائياً — مكتبة x25519 لـ APL.

مكتبة x25519 للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية x25519، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

X25519_FUNCS = {
    "كس_25519_دجبيك_H": "x25519.djbec.H",
    "كس_25519_دجبيك_أضف": "x25519.djbec.add",
    "كس_25519_دجبيك_بت_كسفورم": "x25519.djbec.pt_xform",
    "كس_25519_دجبيك_بت_ونكسفورم": "x25519.djbec.pt_unxform",
    "كس_25519_دجبيك_بوبليكي": "x25519.djbec.publickey",
    "كس_25519_دجبيك_بيت": "x25519.djbec.bit",
    "كس_25519_دجبيك_تشيكفاليد": "x25519.djbec.checkvalid",
    "كس_25519_دجبيك_جينكي": "x25519.djbec.genkey",
    "كس_25519_دجبيك_داوبل": "x25519.djbec.double",
    "كس_25519_دجبيك_دسا_تيست": "x25519.djbec.dsa_test",
    "كس_25519_دجبيك_ده_تيست": "x25519.djbec.dh_test",
    "كس_25519_دجبيك_ديكوديبوينت": "x25519.djbec.decodepoint",
    "كس_25519_دجبيك_ديكودينت": "x25519.djbec.decodeint",
    "كس_25519_دجبيك_سكالارمولت": "x25519.djbec.scalarmult",
    "كس_25519_دجبيك_سيجناتور": "x25519.djbec.signature",
    "كس_25519_دجبيك_كسبت_أضف": "x25519.djbec.xpt_add",
    "كس_25519_دجبيك_كسبت_داوبل": "x25519.djbec.xpt_double",
    "كس_25519_دجبيك_كسبت_مولت": "x25519.djbec.xpt_mult",
    "كس_25519_دجبيك_كسريكوفير": "x25519.djbec.xrecover",
    "كس_25519_دجبيك_كورف_25519": "x25519.djbec.curve25519",
    "كس_25519_دجبيك_هينت": "x25519.djbec.Hint",
    "كس_25519_دجبيك_يسونكورف": "x25519.djbec.isoncurve",
    "كس_25519_دجبيك_يكسبمود": "x25519.djbec.expmod",
    "كس_25519_دجبيك_ينف": "x25519.djbec.inv",
    "كس_25519_دجبيك_ينكوديبوينت": "x25519.djbec.encodepoint",
    "كس_25519_دجبيك_ينكودينت": "x25519.djbec.encodeint",
    "كس_25519_سكالار_أساس_مولت": "x25519.scalar_base_mult",
    "كس_25519_سكالار_مولت": "x25519.scalar_mult",
    "كس_25519_قيّد": "x25519.clamp",
    "كس_25519_كورف_25519": "x25519.curve25519",
}

X25519_CONSTS = {
    "كس_25519_BASE_POINT": "x25519.BASE_POINT",
    "كس_25519_POINT_SIZE": "x25519.POINT_SIZE",
    "كس_25519_دجبيك_A": "x25519.djbec.A",
    "كس_25519_دجبيك_I": "x25519.djbec.I",
    "كس_25519_دجبيك_P": "x25519.djbec.P",
    "كس_25519_دجبيك_PY3": "x25519.djbec.PY3",
    "كس_25519_سكالار_SIZE": "x25519.SCALAR_SIZE",
}

IMPORT_MODULES = ['x25519', 'x25519.djbec']
IMPORT_CHECK = r"(?<![\w.])(?:x25519)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

X25519_HELP = [
    "# x25519 - مكتبة x25519 للغة APL",
]

_X25519_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _x25519_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in X25519_CONSTS:
        return X25519_CONSTS[word]
    if word in X25519_FUNCS:
        return X25519_FUNCS[word] + (open_paren or "")
    return match.group(0)


def X25519_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _X25519_TOKEN.sub(_x25519_replace, text)
