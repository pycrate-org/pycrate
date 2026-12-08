# -*- coding: UTF-8 -*-
#/**
# * Software Name : pycrate
# * Version : 0.4
# *
# * This library is free software; you can redistribute it and/or
# * modify it under the terms of the GNU Lesser General Public
# * License as published by the Free Software Foundation; either
# * version 2.1 of the License, or (at your option) any later version.
# *
# * This library is distributed in the hope that it will be useful,
# * but WITHOUT ANY WARRANTY; without even the implied warranty of
# * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# * Lesser General Public License for more details.
# *
# * You should have received a copy of the GNU Lesser General Public
# * License along with this library; if not, write to the Free Software
# * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, 
# * MA 02110-1301  USA
# *
# *--------------------------------------------------------
# * File Name : test/test_asn1c.py
# * Created : 2026-12-06
# *--------------------------------------------------------
#*/

# regression tests for the ASN.1 compiler, compiling ASN.1 text inline

import importlib.util
import logging
import os
import tempfile
import unittest

from pycrate_asn1c.asnproc import GLOBAL, compile_text, generate_modules, \
     PycrateGenerator
from pycrate_asn1c.err     import ASN1Err, ASN1NotSuppErr
from pycrate_asn1rt.err    import ASN1Err as ASN1RtErr


def _compile(text):
    GLOBAL.clear()
    compile_text(text)


def _compile_fails(text):
    GLOBAL.clear()
    try:
        compile_text(text)
    except ASN1Err:
        return True
    return False


def _gen(text):
    """compile `text', generate the Python module and import it
    """
    _compile(text)
    d = tempfile.mkdtemp()
    p = os.path.join(d, 'gen_mod.py')
    generate_modules(PycrateGenerator, p)
    spec = importlib.util.spec_from_file_location('gen_mod', p)
    mod  = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestASN1C(unittest.TestCase):

    def tearDown(self):
        GLOBAL.clear()

    def test_objset_ref_keeps_ext(self):
        # issue 192: X.681 12.5, an object set referencing an extensible one
        # inherits its extension marker
        m = _gen('''ExtRef DEFINITIONS ::= BEGIN
C ::= CLASS { &id OBJECT IDENTIFIER UNIQUE, &Type }
E C ::= { { &id {1 2}, &Type INTEGER }, ... }
Referenced ::= SEQUENCE { id C.&id ({E}), value C.&Type ({E}{@.id}) }
V INTEGER ::= { 1..5, ... }
V7 INTEGER ::= { 1..5, ..., 7 }
W INTEGER ::= { V }
T ::= INTEGER (V)
T7 ::= INTEGER (V7)
Tu ::= INTEGER (V | 9)
Te ::= INTEGER (V, ...)
END''').ExtRef
        self.assertEqual(m.E._val.ext, [])
        # X.680 51.3.3 and 52.4: a set of values used as a contained subtype
        # does not pass its extension marker nor its extension additions on,
        # 3 is hence encoded in UPER without extension bit (X.691 13.2)
        self.assertIsNone(m.W._val.ext)
        for T, enc in ((m.T, '40'), (m.T7, '40'), (m.Tu, '20'), (m.Te, '20')):
            self.assertEqual(T.to_uper(3), bytes.fromhex(enc))
        self.assertEqual(m.Referenced._cont['value']._const_tab._val.ext, [])

    def test_containing_encoded_by_param(self):
        # issue 179: CONTAINING .. ENCODED BY must restore the parsing path
        m = _gen('''M DEFINITIONS ::= BEGIN
P{OBJECT IDENTIFIER:e, INTEGER:n} ::= SEQUENCE {
 f OCTET STRING (CONTAINING INTEGER ENCODED BY e), g INTEGER (0..n) }
T ::= P{{1 2 3}, 5}
END''').M
        self.assertEqual(m.T._cont['g']._const_val.ub, 5)

    def test_compof_type_mismatch_error(self):
        # issue 200: an invalid COMPONENTS OF must raise a compiler error
        self.assertTrue(_compile_fails('''M DEFINITIONS ::= BEGIN
Base ::= SEQUENCE { x INTEGER }
T ::= SET { COMPONENTS OF Base }
END'''))

    def test_real_range_exclusive_ub(self):
        # issue 164: X.680 51.4.1, "<" excludes the upper end value
        m = _gen('''M DEFINITIONS ::= BEGIN
R ::= REAL (0<..<10)
END''').M
        self.assertFalse(m.R._const_val._rr[0].ub_incl)

    def test_standalone_encoded_by(self):
        # issue 72: X.682 11.1, standalone ENCODED BY contents constraint
        _gen('''M DEFINITIONS ::= BEGIN
enc OBJECT IDENTIFIER ::= { 1 2 3 }
T ::= OCTET STRING (ENCODED BY enc)
U ::= OCTET STRING (ENCODED BY {1 2 4})
END''')
        T = GLOBAL.MOD['M']['T']
        self.assertEqual(T._const[0]['enc'], [1, 2, 3])
        self.assertEqual(GLOBAL.MOD['M']['U']._const[0]['enc'], [1, 2, 4])

    def test_alphabet_param_value_ref(self):
        # issue 180: formal parameter value inside a FROM constraint
        m = _gen('''M DEFINITIONS ::= BEGIN
letter{IA5String:ch} IA5String ::= ch
S{IA5String:c} ::= IA5String (FROM ("xy" | letter{c}))
T ::= S{"q"}
END''').M
        self.assertEqual(sorted(m.T._const_alpha.root), ['q', 'x', 'y'])

    def test_duplicate_named_numbers(self):
        # issues 177, 135: X.680 19.5, 20.3 and 22.3, distinct numbers
        for t in ('INTEGER { a(0), b(0) }',
                  'ENUMERATED { a(0), b(0) }',
                  'ENUMERATED { a, ..., b(2), c(2) }',
                  'BIT STRING { first(0), again(0), other(1) }'):
            self.assertTrue(_compile_fails(
                'M DEFINITIONS ::= BEGIN\nT ::= %s\nEND' % t), t)
        _compile('M DEFINITIONS ::= BEGIN\nT ::= ENUMERATED { a, b(0), ..., c }\nEND')

    def test_alphabet_ranges(self):
        # issue 88: X.680 51.7, value range in FROM on NumericString
        # issue 173: open endpoints in FROM ranges
        # issue 174: MIN / MAX in FROM ranges
        m = _gen('''M DEFINITIONS ::= BEGIN
Digits ::= NumericString (FROM ("0".."9"))
Low ::= NumericString (FROM (MIN.."5"))
N3 ::= NumericString (FROM (" ".."9"))
P ::= PrintableString (FROM ("A".."z"))
P2 ::= PrintableString (FROM ("/"<..<"A"))
P3 ::= PrintableString (FROM (MIN..MAX))
Xm ::= IA5String (FROM ("x"..MAX))
Ex ::= IA5String (FROM ("a"<.."d"))
Ex2 ::= IA5String (FROM ("a"..<"d"))
END''').M
        alpha = lambda T: ''.join(sorted(T._const_alpha.root))
        self.assertEqual(alpha(m.Digits), '0123456789')
        # X.680 43.5, 43.6: ranges go over the canonical order of the
        # characters of the type, 11 for NumericString, 74 for PrintableString
        self.assertEqual(alpha(m.Low), ' 012345')
        self.assertEqual(alpha(m.N3), ' 0123456789')
        self.assertEqual(alpha(m.P), 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz')
        self.assertEqual(alpha(m.P2), '0123456789:=?')
        self.assertEqual(len(alpha(m.P3)), 74)
        # X.691 30.5: "0 5" is 1, 0, 6 on 4 bits with the 11 characters, and
        # 1, 0, 6 on 3 bits (4 bits in the aligned variant) with the 7 ones of
        # Low ; "Az" is 0, 51 on 6 bits with the 52 characters of P
        self.assertEqual(m.N3.to_uper('0 5'), bytes.fromhex('031060'))
        self.assertEqual(m.N3.to_aper('0 5'), bytes.fromhex('031060'))
        self.assertEqual(m.Low.to_uper('0 5'), bytes.fromhex('032300'))
        self.assertEqual(m.Low.to_aper('0 5'), bytes.fromhex('031060'))
        self.assertEqual(m.P.to_uper('Az'), bytes.fromhex('020330'))
        self.assertEqual(alpha(m.Xm), 'xyz{|}~\x7f')
        self.assertEqual(alpha(m.Ex), 'bcd')
        self.assertEqual(alpha(m.Ex2), 'abc')
        m.Digits.from_uper(m.Digits.to_uper('0129'))
        self.assertEqual(m.Digits.get_val(), '0129')

    def test_quadruple_value(self):
        # issue 175: X.680 41.8, Quadruple for UniversalString, UTF8String
        # and BMPString
        for t in ('BMPString', 'UTF8String', 'UniversalString'):
            m = _gen('M DEFINITIONS ::= BEGIN\nv %s ::= {0,0,1,0}\nEND' % t).M
            self.assertEqual(m.v._val, 'Ā')
        self.assertTrue(_compile_fails(
            'M DEFINITIONS ::= BEGIN\nv BMPString ::= {0,1,0,0}\nEND'))

    def test_cstring_lexing(self):
        # issues 90, 123, 147: X.680 12.14.1, doubled quotes, spacing kept
        # within a line and removed around ends of line
        m = _gen('''M DEFINITIONS ::= BEGIN
q IA5String ::= "a""b"
s IA5String ::= "a  b"
t IA5String ::= "two  
   lines"
T ::= IA5String (FROM ("a""b"))
END''').M
        self.assertEqual(m.q._val, 'a"b')
        self.assertEqual(m.s._val, 'a  b')
        self.assertEqual(m.t._val, 'twolines')
        self.assertEqual(sorted(m.T._const_alpha.root), ['"', 'a', 'b'])

    def test_class_field_named_as_type(self):
        # issue 78: a class field may share its name with a type
        _compile('''EricssonMAP DEFINITIONS ::= BEGIN
MAP-EXTENSION ::= CLASS { &ExtensionType }
ExtensionSet MAP-EXTENSION ::= { { &ExtensionType ExtensionType } }
ExtensionType ::= CHOICE { one INTEGER }
END''')
        for t in ('T ::= T', 'T ::= U\nU ::= T'):
            self.assertTrue(_compile_fails(
                'M DEFINITIONS ::= BEGIN\n%s\nEND' % t))

    def test_extension_exception_spec(self):
        # issue 116: X.680 25.1 / 29.1, "..." ExceptionSpec
        for body in ('SEQUENCE { a INTEGER, ... ! 1, b BOOLEAN OPTIONAL }',
                     'SET { a INTEGER, ... ! 1, b BOOLEAN OPTIONAL }',
                     'CHOICE { a INTEGER, ... ! INTEGER:5, b BOOLEAN }',
                     'ENUMERATED { a, b, ... ! 1, c }'):
            m = _gen('M DEFINITIONS AUTOMATIC TAGS ::= BEGIN\nT ::= %s\nEND\n'
                     % body).M
            self.assertEqual(len(m.T._cont), 3 if body[0] == 'E' else 2, body)
            self.assertEqual(len(m.T._ext), 1, body)

    def test_param_single_letter_type(self):
        # issue 125: a one-letter (all upper-case) formal type parameter
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Small ::= INTEGER (0..255)
Box {T} ::= SEQUENCE { value T }
SmallBox ::= Box {Small}
END''').M
        self.assertEqual(m.SmallBox.to_uper({'value': 7}), b'\x07')

    def test_param_two_value_sets(self):
        # issue 185: two value set actual parameters in a single constraint
        m = _gen('''M DEFINITIONS ::= BEGIN
Pair{INTEGER:A,INTEGER:B} ::= INTEGER (A | B)
T ::= Pair{{1..5},{8}}
END''').M
        self.assertTrue(m.T._const_val.in_root(8))
        self.assertTrue(m.T._const_val.in_root(3))
        self.assertFalse(m.T._const_val.in_root(7))

    def test_param_type_without_actuals(self):
        # issue 184: X.683 8.1, a parameterized type reference requires actuals
        with self.assertLogs('pycrate.asn1c', level='WARNING') as cm:
            _compile('''M DEFINITIONS ::= BEGIN
P {INTEGER:n} ::= SEQUENCE { value INTEGER (0..n) }
Broken ::= SEQUENCE { nested P }
END''')
        self.assertTrue(any('missing actual parameters' in l for l in cm.output))

    def test_implicit_untagged_choice(self):
        # issue 190: X.680 31.2.9, IMPLICIT forbidden on untagged CHOICE,
        # open type and DummyReference
        for body in ('T ::= [0] IMPLICIT CHOICE { a INTEGER, b BOOLEAN }',
                     'C ::= CHOICE { a INTEGER, b BOOLEAN }\nT ::= [0] IMPLICIT C',
                     'P{Type} ::= [0] IMPLICIT Type',
                     'P{Type} ::= SEQUENCE { v [0] IMPLICIT Type }\nT ::= P{INTEGER}'):
            self.assertTrue(_compile_fails(
                'M DEFINITIONS ::= BEGIN\n%s\nEND' % body), body)
        # the CHOICE can be defined after its use, or in another module
        for body in ('T ::= [0] IMPLICIT Cc\nCc ::= CHOICE { a INTEGER, b BOOLEAN }',
                     'T ::= SEQUENCE { a [0] IMPLICIT C1 }\nC1 ::= C2\n'
                     'C2 ::= CHOICE { a INTEGER, b BOOLEAN }'):
            self.assertTrue(_compile_fails(
                'M DEFINITIONS ::= BEGIN\n%s\nEND' % body), body)
        m = _gen('''M DEFINITIONS ::= BEGIN
IMPORTS Ci FROM N;
T ::= [0] IMPLICIT Cc
S ::= SEQUENCE { a [0] IMPLICIT C1, b [1] IMPLICIT Ci }
C1 ::= Cc
Cc ::= [1] CHOICE { a INTEGER, b BOOLEAN }
END
N DEFINITIONS ::= BEGIN
Ci ::= [2] CHOICE { a INTEGER, b BOOLEAN }
END''').M
        # [0] replaces [1], which is explicit (X.680 31.2.7, X.690 8.14)
        self.assertEqual(m.T.to_ber(('a', 1)), bytes.fromhex('a003020101'))
        self.assertEqual(m.S.to_ber({'a': ('a', 1), 'b': ('b', True)}),
                         bytes.fromhex('300aa003020101a1030101ff'))
        _compile('''M DEFINITIONS ::= BEGIN
C ::= [1] CHOICE { a INTEGER, b BOOLEAN }
T ::= [0] IMPLICIT C
U ::= [0] IMPLICIT INTEGER
END''')

    def test_default_and_field_values_constraints(self):
        # issues 211 and 209: X.680 25.20 and X.681 10.5, DEFAULT values and
        # class fixed-type value fields must satisfy their constraints
        for body in ('S ::= SEQUENCE { v INTEGER (1..5) DEFAULT 9 }',
                     'C ::= CLASS { &value INTEGER (1..5) DEFAULT 9 }',
                     'C ::= CLASS { &value INTEGER (1..5) }\no C ::= { &value 9 }',
                     'S ::= SEQUENCE { v REAL (0..10) DEFAULT 11 }',
                     'S ::= SEQUENCE { v REAL (0<..10) DEFAULT 0 }',
                     'R ::= REAL (0..10)\nr R ::= 10.5',
                     'C ::= CLASS { &value INTEGER (1..5) }\nS C ::= { {&value 1} | {&value 9} }',
                     "S ::= SEQUENCE { v OCTET STRING (SIZE(2)) DEFAULT '00'H }",
                     "S ::= SEQUENCE { v BIT STRING (SIZE(2)) DEFAULT '000'B }"):
            self.assertTrue(_compile_fails(
                'M DEFINITIONS ::= BEGIN\n%s\nEND' % body), body)
        _compile('''M DEFINITIONS ::= BEGIN
S ::= SEQUENCE { v INTEGER (1..5) DEFAULT 3 }
S2 ::= SEQUENCE { w INTEGER (1..5, ...) DEFAULT 9 }
S3 ::= SEQUENCE { b BIT STRING (SIZE(4)) DEFAULT '0000'B }
S5 ::= SEQUENCE { v REAL (0..10) DEFAULT 5 }
S6 ::= SEQUENCE { v REAL (-1.0..1.0) DEFAULT 0.5E0 }
S7 ::= SEQUENCE { v REAL (0..10) DEFAULT {mantissa 5, base 10, exponent 0} }
R ::= REAL (0..10)
r R ::= 5
S4 ::= SEQUENCE { b BIT STRING {app(0), enrol(1)} (SIZE(8)) DEFAULT {app} }
C ::= CLASS { &value INTEGER (1..5) DEFAULT 4 }
o C ::= { &value 2 }
END''')

    def test_import_not_exported(self):
        # issue 219: X.680 13.13, only exported symbols can be imported
        src = '''Source { 1 2 3 } DEFINITIONS ::= BEGIN
%s
T ::= INTEGER
Other ::= BOOLEAN
END
Uses { 1 2 4 } DEFINITIONS ::= BEGIN
IMPORTS T FROM Source { 1 2 3 };
U ::= T
END'''
        for exports in ('EXPORTS;', 'EXPORTS Other;'):
            with self.assertLogs('pycrate.asn1c', level='WARNING') as cm:
                _compile(src % exports)
            self.assertTrue(any('does not export' in l for l in cm.output), exports)
        for exports in ('', 'EXPORTS ALL;', 'EXPORTS T, Other;'):
            # assertNoLogs() needs Python 3.10: log a marker and check it is
            # the only warning
            with self.assertLogs('pycrate.asn1c', level='WARNING') as cm:
                _compile(src % exports)
                logging.getLogger('pycrate.asn1c').warning('marker')
            self.assertEqual(cm.output, ['WARNING:pycrate.asn1c:marker'], exports)

    def test_external_ref_requires_import(self):
        # issue 128: X.680 13.16 c) and d), External<X>Reference and IMPORTS
        src = """Other DEFINITIONS ::= BEGIN
Payload ::= BOOLEAN
Request ::= SEQUENCE { flag BOOLEAN }
val INTEGER ::= 1
END
Owner DEFINITIONS ::= BEGIN
%s
Qualified ::= Other.Payload
v INTEGER ::= Other.val
END"""
        for clause in ('IMPORTS;', 'IMPORTS Request FROM Other;'):
            self.assertTrue(_compile_fails(src % clause), clause)
        for clause in ('', 'IMPORTS Payload, val FROM Other;'):
            _compile(src % clause)

    def test_components_of_root_only(self):
        # issue 191: X.680 25.5, COMPONENTS OF excludes extension additions
        m = _gen('''M DEFINITIONS ::= BEGIN
Part ::= SEQUENCE { a NULL, ..., e [0] INTEGER OPTIONAL, f [1] INTEGER OPTIONAL }
T ::= SEQUENCE { COMPONENTS OF Part, c [0] INTEGER }
END''').M
        self.assertEqual(list(m.T._cont.keys()), ['a', 'c'])

    def test_seq_tags_distinct_in_optional_run(self):
        # issue 183: X.680 25.6.1, tags of a run of OPTIONAL components and
        # of the following one must all be distinct, not only adjacent ones
        self.assertTrue(_compile_fails('''M DEFINITIONS ::= BEGIN
T ::= SEQUENCE { a [0] INTEGER OPTIONAL, b [1] INTEGER OPTIONAL, c [0] INTEGER }
END'''))
        _compile('''M DEFINITIONS ::= BEGIN
T ::= SEQUENCE { a [0] INTEGER OPTIONAL, b [1] INTEGER, c [0] INTEGER OPTIONAL, d [2] INTEGER }
END''')

    def test_curlybrack_within_cstring(self):
        # issue 208: brackets and comas within cstrings are not delimiters
        m = _gen('''M DEFINITIONS ::= BEGIN
C ::= CLASS { &text IA5String, &n INTEGER }
o C ::= { &text "}, {", &n 1 }
S ::= SEQUENCE { a IA5String, b INTEGER }
s S ::= { a "(}", b 2 }
END''').M
        self.assertEqual(m.o._val, {'text': '}, {', 'n': 1})
        self.assertEqual(m.s._val, {'a': '(}', 'b': 2})

    def test_class_field_settings_order(self):
        # issue 201: X.681 11.5, field settings in any order
        # issue 204: variable-type value field set before its type field
        m = _gen('''M DEFINITIONS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &Type }
one C ::= { &Type INTEGER, &id 1 }
D ::= CLASS { &value &Type, &Type }
o D ::= { &value 5, &Type INTEGER }
END''').M
        self.assertEqual(m.one._val['id'], 1)
        self.assertEqual(m.one._val['Type'].TYPE, 'INTEGER')
        self.assertEqual(list(m.o._val.keys()), ['value', 'Type'])
        self.assertEqual(m.o._val['value'], 5)
        for body in ('one C ::= { &id 1, &id 2, &Type INTEGER }',
                     'one C ::= { &id 1, &Typo INTEGER }'):
            self.assertTrue(_compile_fails('''M DEFINITIONS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &Type }
%s
END''' % body), body)

    def test_assignment_shadowing_constructor(self):
        # issue 108: an assignment named like a runtime constructor (OID)
        m = _gen('''OIDProbe DEFINITIONS ::= BEGIN
OID ::= OBJECT IDENTIFIER
C ::= CLASS { &T }
x C ::= { &T OID }
INT ::= INTEGER
S ::= SEQUENCE { a INTEGER, b OID }
END''').OIDProbe
        self.assertEqual(m.x._val['T'].TYPE, 'OBJECT IDENTIFIER')
        self.assertEqual(m.S.to_ber({'a': 1, 'b': (1, 2)}), bytes.fromhex('300602010106012a'))

    def test_formal_params_across_lines(self):
        # issue 131: the formal parameter list can span several lines
        m = _gen('''Probe DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Use ::= Box{INTEGER}
Box{
    Payload
} ::= SEQUENCE { value Payload }
Pair {
  A, B } ::= SEQUENCE { a A, b B }
Use2 ::= Pair{INTEGER, BOOLEAN}
END''').Probe
        self.assertEqual(m.Use.to_uper({'value': 1}), b'\x01\x01')
        self.assertEqual(list(m.Use2._cont.keys()), ['a', 'b'])

    def test_comments_lexing(self):
        # issue 111: X.680 12.6.3 and 12.6.4, "--" comments end at the next
        # pair of hyphens, C-style comments nest, and "--" within a C-style
        # comment or a cstring is not a comment
        defined = lambda t: (_compile(t), sorted(k for k in GLOBAL.MOD['M']
                                                 if not k.startswith('_')))[1]
        self.assertEqual(defined(
            'M DEFINITIONS ::= BEGIN\nU ::= INTEGER\n---- T ::= BOOLEAN\nEND\n'),
            ['T', 'U'])
        # banner lines closed by hyphens are tolerated as comments
        self.assertEqual(defined(
            'M DEFINITIONS ::= BEGIN\nU ::= INTEGER\n---- Section ----\n'
            'V ::= BOOLEAN ---- end of V ---\n-------- Section --------\n'
            '---- W ::= NULL\nEND\n'),
            ['U', 'V', 'W'])
        self.assertEqual(defined(
            'M DEFINITIONS ::= BEGIN\nU ::= INTEGER\n/* outer /* inner */\n'
            'T ::= BOOLEAN\n-- */\nEND\n'),
            ['U'])
        self.assertEqual(defined(
            'M DEFINITIONS ::= BEGIN\n------------------\nU ::= INTEGER -- c -- (0..2)\n'
            's IA5String ::= "a--b"\nEND\n'), ['U', 's'])
        self.assertEqual(GLOBAL.MOD['M']['s']._val, 'a--b')

    def test_contained_subtype_param(self):
        # issue 130: X.680 51.3 / X.683 9.7, a dummy type used as a contained
        # subtype is replaced by the actual type, also through WITH COMPONENTS
        # and through a parameter pass-through
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Small ::= INTEGER (0..255)
Box{Payload} ::= SEQUENCE { value INTEGER (Payload) }
Use ::= Box{Small}
END''').M
        m.Use.set_val({'value': 255})
        self.assertRaises(ASN1RtErr, m.Use.set_val, {'value': 256})
        _compile('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Small ::= INTEGER (0..255)
S ::= SEQUENCE { a INTEGER, b BOOLEAN }
Sub{Payload} ::= S (WITH COMPONENTS {..., a (Payload)})
Sub2{Pay} ::= Sub{Pay}
Use2 ::= Sub2{Small}
END''')
        self.assertEqual(repr(GLOBAL.MOD['M']['Use2']._const[0]['root'][0]['a']\
                              ['const'][0]['root']), '[ASN1RangeInt(0..255)]')

    def test_alphabet_contained_subtype(self):
        # issue 176: X.680 51.7.3, contained subtype within FROM
        m = _gen('''M DEFINITIONS IMPLICIT TAGS ::= BEGIN
Lower ::= IA5String (FROM ("a".."z"))
T ::= IA5String (FROM (Lower))
Abc ::= IA5String (FROM ("abc"))
U ::= IA5String (FROM (Abc | "x"))
Vals ::= IA5String ("ab" | "cd")
V ::= IA5String (FROM (Vals))
END''').M
        alpha = lambda T: ''.join(sorted(T._const_alpha.root))
        self.assertEqual(alpha(m.T), 'abcdefghijklmnopqrstuvwxyz')
        self.assertEqual(alpha(m.U), 'abcx')
        self.assertEqual(alpha(m.V), 'abcd')

    def test_serial_size_on_seqof(self):
        # issue 59: serial extensible SIZE constraints on SEQUENCE OF
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
PS ::= SEQUENCE { polygon SO (SIZE(3..16,...)) }
SO ::= SEQUENCE (SIZE(1..16, ...)) OF CP
CP ::= SEQUENCE { x CC, y CC }
CC ::= INTEGER { neg (-32768), pos (32767) } (-32768..32767)
END''').M
        v = {'polygon': [{'x': 1, 'y': 2}] * 3}
        # X.691 20.4, 11.9, 13.2: extension bit 0, length 3 - 3 on 4 bits,
        # then 3 times 0x8001 and 0x8002 on 16 bits
        self.assertEqual(m.PS.to_uper(v),
                         bytes.fromhex('04000c0014000c0014000c0010'))
        m.PS.from_uper(m.PS.to_uper(v))
        self.assertEqual(m.PS.get_val(), v)

    def test_instance_of_type_identifier(self):
        # issue 170: X.681 annex C, INSTANCE OF the built-in TYPE-IDENTIFIER
        m = _gen('''M DEFINITIONS ::= BEGIN
I ::= INSTANCE OF TYPE-IDENTIFIER
END''').M
        buf = bytes.fromhex('280906022a03a003020105')
        m.I.from_ber(buf)
        self.assertEqual(m.I.get_val()['type-id'], (1, 2, 3))
        self.assertEqual(m.I.to_ber(), buf)

    def test_parenthesized_element_sets(self):
        # issue 172: X.680 50.1 NOTE 3, parenthesized element sets
        # issue 41: parenthesized union of WITH COMPONENTS constraints
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
T ::= INTEGER ((1..3) | (5..7))
N3 ::= INTEGER ((1..4 | 9))
O ::= OCTET STRING (SIZE ((1..10) | (12..15)))
A ::= IA5String (FROM (("a") | ("b")))
S ::= SEQUENCE { a INTEGER OPTIONAL, b INTEGER OPTIONAL } ((WITH COMPONENTS {..., a PRESENT}) | (WITH COMPONENTS {..., b PRESENT}))
END''').M
        self.assertTrue(m.T._const_val.in_root(6))
        self.assertFalse(m.T._const_val.in_root(4))
        # the example of X.680 50.1 NOTE 3 ; 9 within 1..9 is 8 on 4 bits
        self.assertEqual(repr(m.N3._const_val.root), '[ASN1RangeInt(1..4), 9]')
        self.assertEqual(m.N3.to_uper(9), b'\x80')
        self.assertTrue(m.O._const_sz.in_root(12))
        self.assertFalse(m.O._const_sz.in_root(11))
        self.assertEqual(sorted(m.A._const_alpha.root), ['a', 'b'])
        S = GLOBAL.MOD['M']['S']
        self.assertEqual([c['_pre'] for c in S._const[0]['root']], [['a'], ['b']])

    def test_param_type_tag_once(self):
        # issue 134: the tag of a parameterized type applies once to instances
        m = _gen('''M DEFINITIONS IMPLICIT TAGS ::= BEGIN
P {Payload} ::= [APPLICATION 3] EXPLICIT SEQUENCE { id Payload }
Holder ::= SEQUENCE { p P {INTEGER} }
Plain ::= [APPLICATION 3] EXPLICIT SEQUENCE { id INTEGER }
PlainHolder ::= SEQUENCE { p Plain }
Q {Payload} ::= [4] SEQUENCE { id Payload }
H2 ::= SEQUENCE { q Q {BOOLEAN} }
END''').M
        v = {'p': {'id': 7}}
        self.assertEqual(m.Holder.to_ber(v), m.PlainHolder.to_ber(v))
        self.assertEqual(m.Holder.to_ber(v), bytes.fromhex('300763053003020107'))
        self.assertEqual(m.H2.to_ber({'q': {'id': True}}), bytes.fromhex('3005a4030101ff'))

    def test_table_constraint_value_field(self):
        # issue 213: X.682 10.6 b), fixed-type value field selected by the
        # table constraint
        # with an extensible object set, a value differing from the row is
        # not an error (X.680 clause 6): it decodes and re-encodes
        m = _gen('''ScalarExt DEFINITIONS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &number INTEGER }
E C ::= { { &id 7, &number 11 }, ... }
Use ::= SEQUENCE { id C.&id ({E}), number C.&number ({E}{@.id}) }
END''').ScalarExt
        m.Use.from_ber(bytes.fromhex('300602010702010c'))
        self.assertEqual(m.Use.get_val(), {'id': 7, 'number': 12})
        m.Use.set_val({'id': 7, 'number': 12})
        self.assertEqual(m.Use.to_ber(), bytes.fromhex('300602010702010c'))
        # with an object set which is not extensible, it is an error
        m = _gen('''Scalar DEFINITIONS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &number INTEGER }
E C ::= { { &id 7, &number 11 } }
Use ::= SEQUENCE { id C.&id ({E}), number C.&number ({E}{@.id}) }
END''').Scalar
        m.Use.from_ber(bytes.fromhex('300602010702010b'))
        self.assertEqual(m.Use.get_val(), {'id': 7, 'number': 11})
        self.assertRaises(ASN1RtErr, m.Use.from_ber,
                          bytes.fromhex('300602010702010c'))

    def test_table_constraint_link_field(self):
        # issue 210: X.681 13.2 b) and 14.1, field selected through a link field
        m = _gen('''Example DEFINITIONS ::= BEGIN
I ::= CLASS { &Type }
C ::= CLASS { &obj I, &id INTEGER UNIQUE }
E C ::= { { &obj { &Type INTEGER }, &id 7 } }
Use ::= SEQUENCE { id C.&id ({E}), value C.&obj.&Type ({E}{@.id}) }
END''').Example
        m.Use.from_ber(bytes.fromhex('300602010702010b'))
        self.assertEqual(m.Use.get_val(), {'id': 7, 'value': ('INTEGER', 11)})

    def test_contained_subtype_size_in_withcomps(self):
        # issue 8: a contained subtype with its own SIZE constraint, within
        # WITH COMPONENTS (IEEE 1609.2.1 SignerSingleCert)
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
SO ::= SEQUENCE OF INTEGER
S ::= CHOICE { c SO, d NULL }
T ::= S (WITH COMPONENTS { c (SO (SIZE (1))) })
U ::= SO (SO (SIZE (1)))
END''').M
        m.U.set_val([1])
        self.assertRaises(ASN1RtErr, m.U.set_val, [1, 2])

    def test_contained_subtype_size(self):
        # issue 176: X.680 51.3.2, a contained subtype keeps the SIZE
        # constraint of the contained type
        m = _gen('''M DEFINITIONS ::= BEGIN
S1 ::= OCTET STRING (SIZE(1..5))
T ::= OCTET STRING (S1)
Vals ::= IA5String ("ab" | "cd")
V ::= IA5String (Vals)
Se ::= IA5String (SIZE(1..4, ...))
S2 ::= IA5String (Se)
S3 ::= IA5String (Se, ...)
Fe ::= IA5String (FROM ("a".."d"), ...)
F2 ::= IA5String (Fe)
END''').M
        # X.680 52.4: the extension marker of the contained type is not
        # inherited, an outer one makes the new type extensible
        # X.691 30.5.7, 11.9: "ab" within SIZE(1..4) is 01 1100001 1100010,
        # preceded by a 0 bit when extensible ; aligned variant: X.691 30.5.7
        for T, uper, aper in ((m.S2, '70e2', '406162'), (m.S3, '387100', '206162')):
            self.assertEqual(T.to_uper('ab'), bytes.fromhex(uper))
            self.assertEqual(T.to_aper('ab'), bytes.fromhex(aper))
        # the alphabet a..d not being extensible, 2 bits per character
        self.assertEqual(m.F2.to_uper('ab'), bytes.fromhex('0210'))
        for l in (1, 5):
            m.T.set_val(l * b'a')
        for l in (0, 6):
            self.assertRaises(ASN1RtErr, m.T.set_val, l * b'a')
        m.V.set_val('cd')
        self.assertRaises(ASN1RtErr, m.V.set_val, 'ef')

    def test_param_type_derived_from_typeref(self):
        # issue 8: a parameterized type derived from another type reference
        # (IEEE 1609.2.1 Ieee1609Dot2Data-Signed) keeps its content and tag
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
S ::= SEQUENCE { a INTEGER, b BOOLEAN }
Sub{INTEGER:x} ::= [3] S (WITH COMPONENTS {..., a (x)})
Use ::= Sub{1}
END''').M
        m.Use.set_val({'a': 1, 'b': True})
        self.assertEqual(m.Use.to_ber(), bytes.fromhex('a3068001018101ff'))

    def test_table_relative_at_within_choice(self):
        # issue 67: X.682 10.10 b), "@." starts from the innermost enclosing
        # SEQUENCE or SET, not from a CHOICE; each additional "." goes one up
        m = _gen('''Nested DEFINITIONS AUTOMATIC TAGS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &Type }
E C ::= { { &id 7, &Type INTEGER } | { &id 8, &Type BOOLEAN } }
X ::= SEQUENCE { id C.&id ({E}), p CHOICE { specific C.&Type ({E}{@.id}), all NULL } }
Y ::= SEQUENCE { id C.&id ({E}), s SEQUENCE { v C.&Type ({E}{@..id}) } }
END''').Nested
        m.X.set_val({'id': 8, 'p': ('specific', ('BOOLEAN', True))})
        buf = m.X.to_ber()
        m.X.from_ber(buf)
        self.assertEqual(m.X.get_val(), {'id': 8, 'p': ('specific', ('BOOLEAN', True))})
        # the example of X.682 10.10: each additional "." goes up by one level,
        # which can be a SEQUENCE OF
        hdr = '''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
ERROR ::= CLASS { &id INTEGER UNIQUE, &severity INTEGER, &Type }
Errors ERROR ::= { { &id 1, &severity 3, &Type BOOLEAN } |
                   { &id 2, &severity 4, &Type INTEGER (0..255) } }
'''
        n = _gen(hdr + '''ErrorMessage ::= SEQUENCE {
    severity       ERROR.&severity({Errors}),
    parameters     SEQUENCE OF SEQUENCE {
         errorId ERROR.&id({Errors}),
         data      SEQUENCE OF SEQUENCE {
              value   ERROR.&Type({Errors}{@...errorId}),
              text VisibleString}}}
END''').M
        val = {'severity': 3, 'parameters': [
            {'errorId': 1, 'data': [{'value': ('BOOLEAN', True), 'text': 'a'}]},
            {'errorId': 2, 'data': [{'value': ('INTEGER', 65), 'text': 'b'},
                                    {'value': ('INTEGER', 66), 'text': 'c'}]}]}
        # X.691: all lengths and unconstrained integers on 1 octet, open types
        # 80, 41 and 42, characters on 7 bits
        buf = bytes.fromhex('010302010101018001c20204040282038805080718')
        self.assertEqual(n.ErrorMessage.to_uper(val), buf)
        n.ErrorMessage.from_uper(buf)
        self.assertEqual(n.ErrorMessage.get_val(), val)
        # the SEQUENCE OF has no component, and there is no level above L
        for at in ('@..errorId', '@....errorId'):
            self.assertTrue(_compile_fails(hdr + '''L ::= SEQUENCE {
 errorId ERROR.&id({Errors}),
 l SEQUENCE OF SEQUENCE { value ERROR.&Type({Errors}{%s}) } }
END''' % at), at)
        self.assertEqual(m.X._cont['p']._cont['specific']._const_tab_at, ('..', '..', 'id'))
        self.assertEqual(m.Y._cont['s']._cont['v']._const_tab_at, ('..', '..', 'id'))

    def test_param_objset_instance(self):
        # issue 121: an object set assigned from a parameterized object set
        m = _gen('''M DEFINITIONS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE }
one C ::= { &id 1 }
two C ::= { &id 2 }
Items C ::= { one }
MoreObjects{C : Other} C ::= { Other | two }
Concrete C ::= MoreObjects{Items}
Braced C ::= { MoreObjects{{Items}} }
END''').M
        ids = lambda S: sorted(o['id'] for o in S._val.root)
        # X.680 16.7, X.681 12.3: only a set reference is tolerated without
        # curly brackets
        for body in ('V INTEGER ::= 5',
                     'C ::= CLASS { &id INTEGER UNIQUE }\none C ::= { &id 1 }\n'
                     'Items C ::= one'):
            self.assertTrue(_compile_fails(
                'M DEFINITIONS ::= BEGIN\n%s\nEND' % body), body)
        self.assertEqual(ids(m.Concrete), [1, 2])
        self.assertEqual(ids(m.Braced), [1, 2])

    def test_param_objset_alias_passthrough(self):
        # issue 194: X.683 9.7, a formal parameter passed through a
        # parameterized alias of a parameterized object set
        m = _gen('''M DEFINITIONS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &Type }
E{INTEGER:n} C ::= { { &id n, &Type INTEGER }, ... }
Alias{INTEGER:n} C ::= { E{n} }
Use ::= SEQUENCE { id C.&id ({Alias{7}}), value C.&Type ({Alias{7}}{@.id}) }
END''').M
        tab = m.Use._cont['value']._const_tab
        self.assertEqual([o['id'] for o in tab._val.root], [7])
        self.assertEqual(tab._val.ext, [])
        m.Use.from_ber(bytes.fromhex('3006020107020105'))
        self.assertEqual(m.Use.get_val(), {'id': 7, 'value': ('INTEGER', 5)})

    def test_param_tagged_dummy_as_component(self):
        # issue 195: X.683 8.10 / 9.7, a template whose body is a tagged dummy
        # used as a component; a body consisting solely of the dummy is invalid
        m = _gen('''M DEFINITIONS ::= BEGIN
P{Payload} ::= [1] EXPLICIT Payload
H ::= SEQUENCE { a P{BOOLEAN}, b P{INTEGER} OPTIONAL }
W ::= P{BOOLEAN}
END''').M
        m.H.set_val({'a': True})
        self.assertEqual(m.H.to_ber(), bytes.fromhex('3005a1030101ff'))
        m.W.set_val(True)
        self.assertEqual(m.W.to_ber(), bytes.fromhex('a1030101ff'))
        # X.680 31.2.7: an implicit tag, textual or automatic, replaces the tag
        # of the parameterized type and keeps its explicit mode, as it does
        # with the named type Pb ::= [1] EXPLICIT BOOLEAN
        hdr = 'P{Pl} ::= [1] Pl\nPb ::= [1] EXPLICIT BOOLEAN\nFoo ::= [3] EXPLICIT INTEGER\n'
        m = _gen('M DEFINITIONS IMPLICIT TAGS ::= BEGIN\n' + hdr + '''
H ::= SEQUENCE { a [5] P{BOOLEAN}, b [6] P{Foo}, c P{Foo} }
Hc ::= SEQUENCE { a [5] Pb }
END''').M
        self.assertEqual(m.H.to_ber({'a': True, 'b': 1, 'c': 1}),
            bytes.fromhex('3013a5030101ffa605a303020101a105a303020101'))
        self.assertEqual(m.Hc.to_ber({'a': True}), bytes.fromhex('3005a5030101ff'))
        # X.680 25.2, 25.3: a reference is not a textually tagged type and
        # does not disable the automatic tagging
        m = _gen('M DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n' + hdr + '''
H ::= SEQUENCE { a P{BOOLEAN}, b INTEGER }
Hc ::= SEQUENCE { a Pb, b INTEGER }
Q{T} ::= SEQUENCE { a P{T}, b INTEGER }
U ::= Q{BOOLEAN}
END''').M
        for T in (m.H, m.Hc, m.U):
            self.assertEqual(T.to_ber({'a': True, 'b': 5}),
                             bytes.fromhex('3008a0030101ff810105'))
        # an explicit tag or a tagged actual parameter would require 2 tags
        # within a single object (expected: 3007a505a1030101ff for H)
        for body in ('H ::= SEQUENCE { a [5] P{BOOLEAN} }', 'W ::= [7] P{BOOLEAN}',
                     'W ::= P{[7] BOOLEAN}'):
            self.assertRaises(ASN1Err, _compile,
                'M DEFINITIONS ::= BEGIN\nP{Pl} ::= [1] Pl\n%s\nEND' % body)
        self.assertTrue(_compile_fails('''M DEFINITIONS ::= BEGIN
P{Payload} ::= Payload
END'''))

    def test_param_objset_formal_in_objset(self):
        # issue 196: X.683 8.3 c), object set formal parameters within a
        # parameterized object set, X.681 12.5 for the extension marker
        hdr = '''M DEFINITIONS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &Type }
Closed C ::= { { &id 1, &Type INTEGER } }
E C ::= { { &id 7, &Type INTEGER }, ... }
'''
        m = _gen(hdr + '''One{C:A} C ::= { A }
Use ::= SEQUENCE { id C.&id ({One{{E}}}), value C.&Type ({One{{E}}}{@.id}) }
END''').M
        tab = m.Use._cont['value']._const_tab
        self.assertEqual([o['id'] for o in tab._val.root], [7])
        self.assertEqual(tab._val.ext, [])
        # X.680 51.3.3: unlike an object set, a set of values does not pass
        # its extension marker on (3 in UPER: 3 bits, no extension bit)
        m = _gen('''M DEFINITIONS ::= BEGIN
V INTEGER ::= { 1..5, ... }
P{INTEGER:Set} ::= INTEGER (Set)
T ::= P{{V}}
T2 ::= P{{1..5, ...}}
T3 ::= P{{1..5, ..., 7}}
END''').M
        for T in (m.T, m.T2, m.T3):
            self.assertEqual(T.to_uper(3), b'\x40')
        m = _gen(hdr + '''Join{C:A,C:B} C ::= { A | B }
Use ::= SEQUENCE { id C.&id ({Join{{Closed},{E}}}), value C.&Type ({Join{{Closed},{E}}}{@.id}) }
END''').M
        tab = m.Use._cont['value']._const_tab
        self.assertEqual(sorted(o['id'] for o in tab._val.root), [1, 7])
        self.assertEqual(tab._val.ext, [])

    def test_table_at_later_component(self):
        # issue 215: X.682 10.10, the AtNotation can reference a component
        # following the constrained one
        m = _gen('''LateDirect DEFINITIONS AUTOMATIC TAGS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &Type }
E C ::= { { &id 7, &Type INTEGER } }
Late ::= SEQUENCE { value C.&Type ({E}{@.id}), id C.&id ({E}) }
Nested ::= SEQUENCE { s SEQUENCE { v C.&Type ({E}{@..id}) }, id C.&id ({E}) }
END''').LateDirect
        m.Late.set_val({'value': ('INTEGER', 5), 'id': 7})
        m.Late.from_ber(m.Late.to_ber())
        self.assertEqual(m.Late.get_val(), {'value': ('INTEGER', 5), 'id': 7})
        # the open type is decoded with the key of the PDU being decoded, not
        # with the one of the previous PDU ; encodings as per X.691 11.2 and
        # 13.2 (open type and INTEGER (0..255) on 1 octet), X.690 8.14, X.696
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &Type }
E C ::= { { &id 7, &Type INTEGER (0..255) } | { &id 8, &Type OCTET STRING (SIZE(1)) } }
Late ::= SEQUENCE { value C.&Type ({E}{@.id}), id C.&id ({E}) }
END''').M
        v7 = {'value': ('INTEGER', 65), 'id': 7}
        v8 = {'value': ('OCTET STRING', b'A'), 'id': 8}
        for codec, e7, e8 in (
            ('uper', '01410107', '01410108'),
            ('aper', '01410107', '01410108'),
            ('oer',  '01410107', '01410108'),
            ('ber',  '3008a003020141810107', '3008a003040141810108')):
            e7, e8 = bytes.fromhex(e7), bytes.fromhex(e8)
            for ws in ('', '_ws'):
                dec = getattr(m.Late, 'from_' + codec + ws)
                for v, e in ((v8, e8), (v7, e7), (v7, e7), (v8, e8)):
                    dec(e)
                    self.assertEqual(m.Late.get_val(), v, codec + ws)
                    self.assertEqual(getattr(m.Late, 'to_' + codec)(), e)
        for v, e in ((v8, '{"id": 8, "value": "41"}'), (v7, '{"id": 7, "value": 65}')):
            m.Late.from_jer(e)
            self.assertEqual(m.Late.get_val(), v)
        self.assertTrue(_compile_fails('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &Type }
E C ::= { { &id 7, &Type INTEGER } }
Late ::= SEQUENCE { value C.&Type ({E}{@.idx}), id C.&id ({E}) }
END'''))

    def test_param_tagged_actual_diagnostic(self):
        # issue 129: a tagged actual type for an automatically tagged dummy
        # reports an error instead of an AssertionError
        # X.680 25.10 NOTE 1: the automatic tag of the dummy is explicit
        m = _gen('''P DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Box{Payload} ::= SEQUENCE { value Payload }
Use ::= Box{INTEGER}
END''').P
        self.assertEqual(m.Use.to_ber({'value': 1}), bytes.fromhex('3005a003020101'))
        try:
            _compile('''P DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Box{Payload} ::= SEQUENCE { value Payload }
Use ::= Box{[0] INTEGER}
END''')
            # WNG: the expected encoding of value 1 would be 3005a003800101
            self.fail('tagged actual type for a tagged dummy not reported')
        except ASN1NotSuppErr:
            pass

    def test_param_object_forwarded_through_value(self):
        # issue 171: X.683 9.7, an object parameter forwarded through a
        # parameterized INTEGER value assignment
        _compile('''M DEFINITIONS ::= BEGIN
C ::= CLASS { &n INTEGER }
num{C:o} INTEGER ::= o.&n
t{C:o} INTEGER ::= num{o}
o C ::= { &n 7 }
v INTEGER ::= t{o}
END''')
        self.assertEqual(GLOBAL.MOD['M']['v']._val, 7)

    def test_instof_table_constraint(self):
        # issue 181: X.682 A.2 / A.4, simple table constraint on INSTANCE OF
        m = _gen('''M DEFINITIONS IMPLICIT TAGS ::= BEGIN
MY ::= CLASS { &id OBJECT IDENTIFIER UNIQUE, &Type } WITH SYNTAX { &Type IDENTIFIED BY &id }
T ::= INSTANCE OF MY ({ObjSet})
ObjSet MY ::= { { INTEGER IDENTIFIED BY {1 2} } }
END''').M
        # a tag on an INSTANCE OF component replaces (IMPLICIT) or precedes
        # the UNIVERSAL 8 one (X.681 C.4, X.680 31.2.7), and OPTIONAL applies
        n = _gen('''M DEFINITIONS IMPLICIT TAGS ::= BEGIN
MY ::= CLASS { &id OBJECT IDENTIFIER UNIQUE, &Type } WITH SYNTAX { &Type IDENTIFIED BY &id }
ObjSet MY ::= { { INTEGER IDENTIFIED BY {1 2} } }
S ::= SEQUENCE { a [1] INSTANCE OF MY ({ObjSet}), b INSTANCE OF MY OPTIONAL }
S3 ::= SEQUENCE { a [1] EXPLICIT INSTANCE OF MY ({ObjSet}), c INTEGER }
END''').M
        inst = {'type-id': (1, 2), 'value': ('INTEGER', 5)}
        for T, v, e in ((n.S, {'a': inst}, '300aa10806012aa003020105'),
                        (n.S3, {'a': inst, 'c': 1}, '300fa10a280806012aa003020105020101')):
            self.assertEqual(T.to_ber(v), bytes.fromhex(e))
            T.from_ber(bytes.fromhex(e))
            self.assertEqual(T.get_val(), v)
        # X.682 A.3: several constraints are all applied to the components
        # WNG: as for class fields, only the 1st table constraint is compiled
        _compile('''M DEFINITIONS IMPLICIT TAGS ::= BEGIN
MY ::= CLASS { &id OBJECT IDENTIFIER UNIQUE, &Type } WITH SYNTAX { &Type IDENTIFIED BY &id }
A MY ::= { { INTEGER IDENTIFIED BY {1 2} } | { BOOLEAN IDENTIFIED BY {1 3} } }
B MY ::= { { INTEGER IDENTIFIED BY {1 2} } | { NULL IDENTIFIED BY {1 4} } }
T2 ::= INSTANCE OF MY ({A})({B})
END''')
        for Comp in GLOBAL.MOD['M']['T2'].get_cont().values():
            self.assertEqual([[r['id'] for r in c['tab'].get_val()['root']]
                              for c in Comp._const if c['type'] == 'TABLE'],
                             [[[1, 2], [1, 3]], [[1, 2], [1, 4]]])
        m.T.from_ber(bytes.fromhex('280806012aa003020105'))
        self.assertEqual(m.T.get_val(), {'type-id': (1, 2), 'value': ('INTEGER', 5)})

    def test_class_field_type_through_object_field(self):
        # issue 207: X.681 9.8 / 9.10, the type of a variable-type value or
        # value set field selected through an object field
        m = _gen('''M DEFINITIONS ::= BEGIN
Inner ::= CLASS { &Type }
C ::= CLASS { &value &obj.&Type, &obj Inner, &Set &obj.&Type }
o C ::= { &value 5, &obj { &Type INTEGER }, &Set {1 | 2} }
D ::= CLASS { &Type, &Set &Type }
p D ::= { &Type INTEGER, &Set {1 | 2} }
END''').M
        self.assertEqual(m.o._val['value'], 5)
        self.assertEqual(m.o._val['Set'].root, [1, 2])
        self.assertEqual(m.p._val['Set'].root, [1, 2])

    def test_set_algebra(self):
        # issues 73, 93: X.680 50.1, UNION / INTERSECTION keywords, intersections
        # within a set and within SIZE, union of SIZE constraints
        # issues 74, 28: EXCEPT and ALL EXCEPT exclusions, not PER-visible
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
T ::= OCTET STRING (SIZE (1..10 ^ 2..5))
T2 ::= OCTET STRING (SIZE (1..10 INTERSECTION 2..5))
I1 ::= INTEGER (1..4 UNION 6..8)
I2 ::= INTEGER (1..4 ^ 2..6)
S1 ::= IA5String (SIZE (1..4, ...) INTERSECTION FROM ("a".."z"))
S2 ::= IA5String (SIZE (1..2) UNION SIZE (4))
U ::= IA5String ("UNION" | "x")
P ::= INTEGER (1..5 EXCEPT 2..4)
Q ::= INTEGER (1..10 EXCEPT 4 ^ 3..12)
Q2 ::= INTEGER (5 ^ 4..6)
Q3 ::= INTEGER (0..7 ^ 2..5 | 10)
R1 ::= INTEGER ((1..10) ^ (5..20))
R2 ::= OCTET STRING (SIZE ((1..10) ^ (2..5)))
R3 ::= INTEGER (1..10 ^ (2..3 | 5..20))
R4 ::= INTEGER ((1..3 | 5..7) ^ 2..6)
R5 ::= INTEGER (1..5 EXCEPT (2 | 4))
E ::= ENUMERATED { r, g, b }
R6 ::= E ((r | g) ^ (g | b))
C ::= INTEGER (1..5EXCEPT 3)
A ::= INTEGER (ALL EXCEPT 3)
END''').M
        rr = lambda S: repr(S.root)
        self.assertEqual(rr(m.T._const_sz), '[ASN1RangeInt(2..5)]')
        self.assertEqual(rr(m.T2._const_sz), '[ASN1RangeInt(2..5)]')
        self.assertEqual(rr(m.I1._const_val), '[ASN1RangeInt(1..4), ASN1RangeInt(6..8)]')
        self.assertEqual(rr(m.I2._const_val), '[ASN1RangeInt(2..4)]')
        self.assertEqual(rr(m.S1._const_sz), '[ASN1RangeInt(1..4)]')
        self.assertEqual(rr(m.S2._const_sz), '[ASN1RangeInt(1..2), 4]')
        self.assertEqual(m.U._const_val.root, ['UNION', 'x'])
        # X.680 50.1: EXCEPT binds to the preceding elements, then "^", then "|"
        # X.691 10.3.21: the EXCEPT part is ignored in PER, 5 in 3..10 is 010
        self.assertEqual(rr(m.Q._const_val), '[ASN1RangeInt(3..10)]')
        self.assertEqual(m.Q.to_uper(5), b'\x40')
        self.assertRaises(ASN1RtErr, m.Q.set_val, 4)
        self.assertRaises(ASN1RtErr, m.Q.set_val, 2)
        self.assertEqual(rr(m.Q2._const_val), '[5]')
        self.assertEqual(rr(m.Q3._const_val), '[ASN1RangeInt(2..5), 10]')
        # X.680 50.5: parenthesized sets of elements as operands
        self.assertEqual(rr(m.R1._const_val), '[ASN1RangeInt(5..10)]')
        self.assertEqual(rr(m.R2._const_sz), '[ASN1RangeInt(2..5)]')
        self.assertEqual(rr(m.R3._const_val), '[ASN1RangeInt(2..3), ASN1RangeInt(5..10)]')
        self.assertEqual(rr(m.R4._const_val), '[ASN1RangeInt(2..3), ASN1RangeInt(5..6)]')
        self.assertEqual(rr(m.R5._const_val), '[ASN1RangeInt(1..5)]')
        self.assertEqual(rr(m.R5._const_val_excl), '[2, 4]')
        self.assertEqual(m.R6._const_val.root, ['g'])
        # 5 within 2..6 is 3 on 3 bits
        self.assertEqual(m.R4.to_uper(5), b'\x60')
        for v in (1, 5):
            m.P.set_val(v)
        # PER encoding stays based on 1..5
        self.assertEqual(m.P.to_uper(), b'\x80')
        for v in (2, 3, 4):
            self.assertRaises(ASN1RtErr, m.P.set_val, v)
        m.C.set_val(4)
        self.assertRaises(ASN1RtErr, m.C.set_val, 3)
        m.A.set_val(1000)
        self.assertRaises(ASN1RtErr, m.A.set_val, 3)

    def test_objset_union_ext_additions(self):
        # issue 198: X.680 50.5, root values are not extension additions
        m = _gen('''M DEFINITIONS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &Type }
D C ::= { { &id 1, &Type INTEGER }, ..., { &id 7, &Type INTEGER } }
E C ::= { { &id 7, &Type INTEGER } }
U C ::= { D | E }
Use ::= SEQUENCE { id C.&id ({D | E}), value C.&Type ({D | E}{@.id}) }
I ::= INTEGER (1..4, ..., 3 | 9)
END''').M
        for S in (m.U._val, m.Use._cont['value']._const_tab._val):
            self.assertEqual(sorted(o['id'] for o in S.root), [1, 7])
            self.assertEqual(S.ext, [])
        self.assertEqual(m.I._const_val.ext, [9])

    def test_reduce_rangelist_linear(self):
        # issue 212: reducing a list of ranges is not quadratic
        from pycrate_asn1c import setobj as cset
        from pycrate_asn1rt import setobj as rset
        for mod in (cset, rset):
            calls = [0]
            unite = mod.ASN1RangeInt.unite
            def counted(self, ra):
                calls[0] += 1
                return unite(self, ra)
            mod.ASN1RangeInt.unite = counted
            try:
                n = 2000
                red = mod.reduce_rangelist([mod.ASN1RangeInt(3*i, 3*i+1) for i in range(n)])
                self.assertEqual(len(red), n)
                self.assertLess(calls[0], 2*n)
                red = mod.reduce_rangelist([mod.ASN1RangeInt(5, 9), mod.ASN1RangeInt(None, 1),
                                            mod.ASN1RangeInt(0, 6), mod.ASN1RangeInt(20, None),
                                            mod.ASN1RangeInt(30, 40)])
                self.assertEqual([(r.lb, r.ub) for r in red], [(None, 9), (20, None)])
            finally:
                mod.ASN1RangeInt.unite = unite

    def test_several_assignments_on_a_line(self):
        # issue 103: X.680 12.1.4, assignments need not start on a new line
        # the definition before a following assignment can end with a type
        # reference, a value or a set, and the left part of the assignment
        # can have a governor, made of several words or constrained
        _compile('''M DEFINITIONS ::= BEGIN
T ::= Foo Baz ::= NULL Foo ::= BOOLEAN
Aa ::= INTEGER Bb ::= Aa Cc ::= Bb Dd ::= NULL
A ::= INTEGER o OBJECT IDENTIFIER ::= {1 2} b BIT STRING ::= '01'B
s SEQUENCE OF INTEGER ::= {1, 2} x INTEGER ::= 1 y INTEGER (0..5) ::= 2
I ::= INTEGER Vs I ::= { 1 | 2 } K ::= CLASS { &id INTEGER UNIQUE }
k K ::= { &id 1 } Ks K ::= { k } E ::= ENUMERATED { red, blue } e E ::= red F ::= E
END''')
        M = GLOBAL.MOD['M']
        self.assertEqual(sorted(M['_obj_']), sorted(['T', 'Baz', 'Foo', 'Aa', 'Bb',
            'Cc', 'Dd', 'A', 'o', 'b', 's', 'x', 'y', 'I', 'Vs', 'K', 'k', 'Ks',
            'E', 'e', 'F']))
        self.assertEqual(M['T']._typeref.called, ('M', 'Foo'))
        self.assertEqual(M['Cc']._typeref.called, ('M', 'Bb'))
        self.assertEqual((M['Baz']._type, M['Dd']._type), ('NULL', 'NULL'))
        self.assertEqual((M['o']._val, M['x']._val, M['y']._val, M['e']._val),
                         ([1, 2], 1, 2, 'red'))
        self.assertEqual(M['Vs']._val['root'], [1, 2])
        self.assertEqual([dict(v) for v in M['Ks']._val['root']], [{'id': 1}])
        # a line which cannot be split is an error
        self.assertTrue(_compile_fails('M DEFINITIONS ::= BEGIN\nT ::= ::= NULL\nEND'))
        _compile('''M DEFINITIONS ::= BEGIN
A ::= INTEGER B ::= BOOLEAN
C ::= INTEGER (0..7) c C ::= 3 P{X} ::= SEQUENCE {x X} D ::= P{BOOLEAN}
END''')
        self.assertEqual(sorted(GLOBAL.MOD['M']['_obj_']), ['A', 'B', 'C', 'D', 'P', 'c'])
        self.assertEqual(GLOBAL.MOD['M']['c']._val, 3)

    def test_seq_tags_untagged_open_type(self):
        # issue 183: X.680 25.6.1 / X.681 14.2 b), an untagged open type has an
        # indeterminate tag within a run of optional components
        hdr = '''M DEFINITIONS ::= BEGIN
C ::= CLASS { &id INTEGER UNIQUE, &Type }
Rows C ::= { { &id 1, &Type INTEGER } }
'''
        for body in ('id C.&id, arg C.&Type({Rows}{@id}) OPTIONAL, z [9] INTEGER OPTIONAL',
                     'id C.&id, arg C.&Type({Rows}{@id}) OPTIONAL, z [9] INTEGER',
                     'id C.&id, z [9] INTEGER OPTIONAL, arg C.&Type({Rows}{@id})'):
            self.assertTrue(_compile_fails(hdr + 'T ::= SEQUENCE { %s }\nEND' % body))
        # a dummy reference is not an open type, and the legacy ANY is tolerated
        _compile(hdr + '''P{Tp} ::= SEQUENCE { a [0] INTEGER OPTIONAL, b Tp }
Q{Tp} ::= SEQUENCE { b Tp OPTIONAL, a [0] INTEGER }
U ::= P{BOOLEAN}
V ::= Q{BOOLEAN}
L ::= SEQUENCE { x [0] INTEGER OPTIONAL, y ANY }
END''')
        self.assertTrue(_compile_fails(hdr + 'P{Tp} ::= SEQUENCE '
            '{ a [0] INTEGER OPTIONAL, b Tp OPTIONAL, c [0] INTEGER }\nEND'))
        _compile(hdr + 'T ::= SEQUENCE { id C.&id, arg C.&Type({Rows}{@id}) OPTIONAL }\nEND')

    def test_param_class_with_class_formal(self):
        # issue 132: X.683 8.3 a), a dummy reference standing for a class
        # yields an object field
        for frm in ('C', 'CLASSPARAM'):
            _compile('''M DEFINITIONS ::= BEGIN
K ::= CLASS { &id INTEGER UNIQUE }
HOLDER{%s} ::= CLASS { &item %s }
CONCRETE ::= HOLDER{K}
k1 K ::= { &id 5 }
c1 CONCRETE ::= { &item k1 }
END''' % (frm, frm))
            self.assertEqual(GLOBAL.MOD['M']['CONCRETE']._cont['item']._mode, 'VALUE')
            self.assertEqual(dict(GLOBAL.MOD['M']['c1']._val['item']), {'id': 5})

    def test_tag_mode_forward_refs_and_dummies(self):
        # issues 98, 178: X.680 31.2.7 and 25.10 NOTE 1, an automatic tag is
        # implicit on a tagged CHOICE and explicit on an untagged one, whether
        # the CHOICE is defined before or after its use, or through another
        # reference ; it is explicit on a DummyReference, whatever its name
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Q ::= SEQUENCE { t OCTET STRING, r R }
R ::= [65] CHOICE { ok SEQUENCE { dummy INTEGER }, err INTEGER }
Q2 ::= SEQUENCE { t OCTET STRING, r R2 }
R2 ::= R3
R3 ::= CHOICE { ok SEQUENCE { dummy INTEGER }, err INTEGER }
Box{D} ::= SEQUENCE { v D }
T ::= Box{INTEGER}
Box2{Dd} ::= SEQUENCE { v Dd }
T2 ::= Box2{INTEGER}
END''').M
        val = {'t': b'\x01', 'r': ('err', 1)}
        # r is [1], replacing [65] which is explicit as it tags a CHOICE
        self.assertEqual(m.Q.to_ber(val), bytes.fromhex('3008800101a103810101'))
        self.assertEqual(m.Q2.to_ber(val), bytes.fromhex('3008800101a103810101'))
        for T in (m.T, m.T2):
            self.assertEqual(T.to_ber({'v': 1}), bytes.fromhex('3005a003020101'))

    def test_value_set_size_not_extensible(self):
        # issue 205: X.680 16.8 and 52.4, a value set used as a contained
        # subtype brings the SIZE constraint of its governor without its
        # extension marker, an outer extension marker being required
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
VS OCTET STRING (SIZE(1, ...)) ::= {'00'H | '01'H}
T ::= OCTET STRING (VS)
Te ::= OCTET STRING (VS, ...)
END''').M
        # X.691 17.6: a single octet, preceded by a 0 bit when extensible
        self.assertEqual(m.T.to_uper(b'\x01'), bytes.fromhex('01'))
        self.assertEqual(m.Te.to_uper(b'\x01'), bytes.fromhex('0080'))

    def test_serial_constraints_extensibility(self):
        # issue 92: X.680 50.11 and X.691 10.3.20, the extensibility comes from
        # the last constraint serially applied
        # WNG: X.691 10.3.20 NOTE 1 states that a final constraint which is not
        # PER-visible makes the type not extensible, whereas the NOTE of X.680
        # 50.11 states that a general constraint (X.682) does not affect the
        # extensibility of the parent type ; Erlang/OTP keeps the extension
        # bit, asn1c drops it. The NOTE of X.680 50.11 is applied.
        m = _gen('''M DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Y1 ::= OCTET STRING (SIZE(1..4, ...)) (CONTAINING INTEGER)
Y2 ::= OCTET STRING (SIZE(1..4, ...)) (CONSTRAINED BY {})
C ::= CLASS { &id OCTET STRING (SIZE(1..4, ...)) UNIQUE, &Type }
S C ::= { { &id '0105'H, &Type INTEGER } }
Y3 ::= SEQUENCE { id C.&id ({S}), v C.&Type ({S}{@id}) }
I1 ::= INTEGER (1..10, ...) (CONSTRAINED BY {})
A17 ::= IA5String (FROM("A".."D"), ...) (SIZE(1..10))
A17r ::= A17
END''').M
        # extension bit 0, length 2 - 1 on 2 bits, then both octets
        for T in (m.Y1, m.Y2):
            self.assertEqual(T.to_uper(b'\x01\x05'), bytes.fromhex('2020a0'))
        # followed by the open type: length 2, INTEGER 0 of length 1
        self.assertEqual(m.Y3.to_uper({'id': b'\x01\x05', 'v': ('INTEGER', 0)}),
                         bytes.fromhex('2020a0402000'))
        # extension bit 0, then 3 - 1 on 4 bits
        self.assertEqual(m.I1.to_uper(3), b'\x10')
        # X.691 B.3, A17: the alphabet constraint is not extensible because
        # of the serial application of the SIZE: length 2 - 1 on 4 bits, then
        # A and B on 2 bits
        for T in (m.A17, m.A17r):
            self.assertEqual(T.to_uper('AB'), b'\x11')
