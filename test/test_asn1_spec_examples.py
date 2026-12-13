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
# *--------------------------------------------------------
# * File Name : test/test_asn1_spec_examples.py
# * Created : 2026-12-06
# *--------------------------------------------------------
#*/

"""
Ground-truth tests transcribed from the worked examples of the ITU-T ASN.1
encoding rules recommendations (all in their 02/2021 edition, the latest one
in force):

- Rec. ITU-T X.690 (02/2021) | ISO/IEC 8825-1:2021, BER / CER / DER
- Rec. ITU-T X.691 (02/2021) | ISO/IEC 8825-2:2021, PER
- Rec. ITU-T X.696 (02/2021) | ISO/IEC 8825-7:2021, OER
- Rec. ITU-T X.697 (02/2021) | ISO/IEC 8825-8:2021, JER

Each test encodes the value given in the recommendation and compares the bytes
with the encoding given in the recommendation, then decodes those bytes and
compares the result with the value.

Hexadecimal encodings are copied as laid out in the recommendations, white
spaces being ignored.

Examples that are not transcribed:
- X.690 Annex C (REAL): describes an algorithm without any encoding;
- X.696 12.4 EXAMPLES (REAL): describe the encoding format without any encoding;
- X.697 Annex B: requires JER encoding instructions, not supported by pycrate.
"""

import json
import unittest
from binascii import unhexlify

from test.test_asn1rt import _compile_inline


def _h(txt):
    return unhexlify(''.join(txt.split()))


#------------------------------------------------------------------------------#
# Personnel record, common to X.690 Annex A, X.691 A.1, X.696 Annex A and
# X.697 Annex A
#------------------------------------------------------------------------------#

_PERSONNEL_RECORD_MOD = '''%s DEFINITIONS ::= BEGIN

PersonnelRecord ::= [APPLICATION 0] IMPLICIT SET {
    name                Name,
    title           [0] VisibleString,
    number              EmployeeNumber,
    dateOfHire      [1] Date,
    nameOfSpouse    [2] Name,
    children        [3] IMPLICIT
        SEQUENCE OF ChildInformation DEFAULT {} }

ChildInformation ::= SET
    { name              Name,
      dateOfBirth   [0] Date}

Name ::= [APPLICATION 1] IMPLICIT SEQUENCE
    { givenName         VisibleString,
      initial           VisibleString,
      familyName        VisibleString}

EmployeeNumber ::= [APPLICATION 2] IMPLICIT INTEGER

Date ::= [APPLICATION 3] IMPLICIT VisibleString -- YYYYMMDD

END
'''

# X.691 A.2.1: same record, with subtype constraints
_PERSONNEL_RECORD_CONST_MOD = '''%s DEFINITIONS ::= BEGIN

PersonnelRecord ::= [APPLICATION 0] IMPLICIT SET {
    name                Name,
    title           [0] VisibleString,
    number              EmployeeNumber,
    dateOfHire      [1] Date,
    nameOfSpouse    [2] Name,
    children        [3] IMPLICIT
        SEQUENCE OF ChildInformation DEFAULT {} }

ChildInformation ::= SET
    { name              Name,
      dateOfBirth   [0] Date}

Name ::= [APPLICATION 1] IMPLICIT SEQUENCE
    { givenName         NameString,
      initial           NameString (SIZE(1)),
      familyName        NameString}

EmployeeNumber ::= [APPLICATION 2] IMPLICIT INTEGER

Date ::= [APPLICATION 3] IMPLICIT VisibleString
    (FROM("0".."9") ^ SIZE(8)) -- YYYYMMDD

NameString ::= VisibleString (FROM("a".."z" | "A".."Z" | "-.") ^ SIZE(1..64))

END
'''

# X.691 A.3.1: same record, with extension markers
_PERSONNEL_RECORD_EXT_MOD = '''%s DEFINITIONS ::= BEGIN

PersonnelRecord ::= [APPLICATION 0] IMPLICIT SET {
    name                Name,
    title           [0] VisibleString,
    number              EmployeeNumber,
    dateOfHire      [1] Date,
    nameOfSpouse    [2] Name,
    children        [3] IMPLICIT
        SEQUENCE (SIZE(2, ...)) OF ChildInformation OPTIONAL,
    ...
}

ChildInformation ::= SET
    { name              Name,
      dateOfBirth   [0] Date,
      ...,
      sex           [1] IMPLICIT ENUMERATED {male(1), female(2),
                            unknown(3)} OPTIONAL
    }

Name ::= [APPLICATION 1] IMPLICIT SEQUENCE
    { givenName         NameString,
      initial           NameString (SIZE(1)),
      familyName        NameString,
      ...
    }

EmployeeNumber ::= [APPLICATION 2] IMPLICIT INTEGER (0..9999, ...)

Date ::= [APPLICATION 3] IMPLICIT VisibleString
    (FROM("0".."9") ^ SIZE(8, ..., 9..20)) -- YYYYMMDD

NameString ::= VisibleString
    (FROM("a".."z" | "A".."Z" | "-.") ^ SIZE(1..64, ...))

END
'''


def _name(given, initial, family):
    return {'givenName': given, 'initial': initial, 'familyName': family}


def _personnel_record_val():
    return {
        'name': _name('John', 'P', 'Smith'),
        'title': 'Director',
        'number': 51,
        'dateOfHire': '19710917',
        'nameOfSpouse': _name('Mary', 'T', 'Smith'),
        'children': [
            {'name': _name('Ralph', 'T', 'Smith'), 'dateOfBirth': '19571111'},
            {'name': _name('Susan', 'B', 'Jones'), 'dateOfBirth': '19590717'}
            ]
        }


class _SpecTestCase(unittest.TestCase):

    def _check(self, Obj, val, enc, codec):
        self.assertEqual(getattr(Obj, 'to_' + codec)(val), enc)
        getattr(Obj, 'from_' + codec)(enc)
        self.assertEqual(Obj._val, val)

    def _check_dec(self, Obj, val, enc, codec):
        # decoding only, for alternative encodings allowed as sender's options
        getattr(Obj, 'from_' + codec)(enc)
        self.assertEqual(Obj._val, val)


#------------------------------------------------------------------------------#
# Rec. ITU-T X.690 (02/2021), BER / CER / DER
#------------------------------------------------------------------------------#

class TestX690Examples(_SpecTestCase):

    @classmethod
    def setUpClass(cls):
        cls.Mod = _compile_inline('''X690-Examples DEFINITIONS ::= BEGIN
Bool ::= BOOLEAN
Null ::= NULL
Seq ::= SEQUENCE {name IA5String, ok BOOLEAN}
Bits ::= BIT STRING
Octs ::= OCTET STRING
Type1 ::= VisibleString
Type2 ::= [APPLICATION 3] IMPLICIT Type1
Type3 ::= [2] Type2
Type4 ::= [APPLICATION 7] IMPLICIT Type3
Type5 ::= [2] IMPLICIT Type2
Oid ::= OBJECT IDENTIFIER
ROid ::= RELATIVE-OID
Name ::= VisibleString
GTime ::= GeneralizedTime
UTime ::= UTCTime
END''', 'X690-Examples')
        cls.PR = getattr(_compile_inline(_PERSONNEL_RECORD_MOD % 'X690-AnnexA',
                         'X690-AnnexA'), 'PersonnelRecord')

    def test_8_1_3_4_short_length(self):
        # X.690 (02/2021) 8.1.3.4 EXAMPLE: L = 38 encoded as 00100110
        val = 38 * b'\xAA'
        self._check(self.Mod.Octs, val, b'\x04\x26' + val, 'ber')

    def test_8_1_3_5_long_length(self):
        # X.690 (02/2021) 8.1.3.5 EXAMPLE: L = 201 encoded as 10000001 11001001
        val = 201 * b'\xAA'
        self._check(self.Mod.Octs, val, b'\x04\x81\xC9' + val, 'ber')

    def test_8_2_boolean(self):
        # X.690 (02/2021) 8.2.2 EXAMPLE
        for codec in ('ber', 'cer', 'der'):
            self._check(self.Mod.Bool, True, _h('01 01 FF'), codec)

    def test_8_6_4_2_bit_string(self):
        # X.690 (02/2021) 8.6.4.2 Example, primitive form, and constructed form
        # (indefinite length) as a sender's option, for decoding
        val = (0x0A3B5F291CD, 44)
        self._check(self.Mod.Bits, val, _h('03 07 040A3B5F291CD0'), 'ber')
        self._check_dec(self.Mod.Bits, val,
                        _h('23 80 03 03 000A3B 03 05 045F291CD0 00 00'), 'ber')

    def test_8_8_null(self):
        # X.690 (02/2021) 8.8.2 EXAMPLE
        self._check(self.Mod.Null, 0, _h('05 00'), 'ber')

    def test_8_9_sequence(self):
        # X.690 (02/2021) 8.9.3 EXAMPLE
        self._check(self.Mod.Seq, {'name': 'Smith', 'ok': True},
                    _h('30 0A 16 05') + b'Smith' + _h('01 01 FF'), 'ber')

    def test_8_14_tagging(self):
        # X.690 (02/2021) 8.14.4 EXAMPLE
        jones = _h('4A6F6E6573')
        for Obj, enc in (
                (self.Mod.Type1, _h('1A 05') + jones),
                (self.Mod.Type2, _h('43 05') + jones),
                (self.Mod.Type3, _h('A2 07 43 05') + jones),
                (self.Mod.Type4, _h('67 07 43 05') + jones),
                (self.Mod.Type5, _h('82 05') + jones)):
            self._check(Obj, 'Jones', enc, 'ber')

    def test_8_19_oid(self):
        # X.690 (02/2021) 8.19.5 EXAMPLE: {2 999 3}
        self._check(self.Mod.Oid, (2, 999, 3), _h('06 03 883703'), 'ber')

    def test_8_20_relative_oid(self):
        # X.690 (02/2021) 8.20.5 EXAMPLE: {8571 3 2}
        self._check(self.Mod.ROid, (8571, 3, 2), _h('0D 04 C27B0302'), 'ber')

    def test_8_23_5_visible_string(self):
        # X.690 (02/2021) 8.23.5 EXAMPLE: primitive form, and the two
        # constructed forms as sender's options, for decoding
        jones = _h('4A6F6E6573')
        self._check(self.Mod.Name, 'Jones', _h('1A 05') + jones, 'ber')
        self._check_dec(self.Mod.Name, 'Jones',
                        _h('3A 09 04 03 4A6F6E 04 02 6573'), 'ber')
        self._check_dec(self.Mod.Name, 'Jones',
                        _h('3A 80 04 03 4A6F6E 04 02 6573 00 00'), 'ber')

    def test_11_7_generalized_time(self):
        # X.690 (02/2021) 11.7.5 Example: valid DER representations
        for txt in ('19920521000000Z', '19920622123421Z', '19920722132100.3Z'):
            enc = bytes([0x18, len(txt)]) + txt.encode()
            self.Mod.GTime.from_der(enc)
            self.assertEqual(self.Mod.GTime.to_der(), enc)

    def test_11_8_utc_time(self):
        # X.690 (02/2021) 11.8.4 Examples of valid DER representations
        for txt in ('920521000000Z', '920622123421Z', '920722132100Z'):
            enc = bytes([0x17, len(txt)]) + txt.encode()
            self.Mod.UTime.from_der(enc)
            self.assertEqual(self.Mod.UTime.to_der(), enc)

    def test_annex_a_personnel_record(self):
        # X.690 (02/2021) Annex A.3, definite length BER
        def vs(s):
            return _h('1A') + bytes([len(s)]) + s.encode()
        def name(g, i, f):
            cont = vs(g) + vs(i) + vs(f)
            return _h('61') + bytes([len(cont)]) + cont
        def date(d):
            return _h('43 08') + d.encode()
        child1 = name('Ralph', 'T', 'Smith') + _h('A0 0A') + date('19571111')
        child2 = name('Susan', 'B', 'Jones') + _h('A0 0A') + date('19590717')
        enc = _h('60 8185') + \
              name('John', 'P', 'Smith') + \
              _h('A0 0A') + vs('Director') + \
              _h('42 01 33') + \
              _h('A1 0A') + date('19710917') + \
              _h('A2 12') + name('Mary', 'T', 'Smith') + \
              _h('A3 42') + _h('31 1F') + child1 + _h('31 1F') + child2
        # lengths given in the annex
        self.assertEqual(len(child1), 0x1F)
        self.assertEqual(len(enc), 3 + 0x85)
        # in BER, SET components can be in any order (8.11.2), the annex uses
        # the order of the definition
        self._check_dec(self.PR, _personnel_record_val(), enc, 'ber')
        # in DER, SET components are in the canonical order of their tags
        # (X.690 10.3, X.680 8.6): APPLICATION 1, 2, then context 0, 1, 2, 3
        enc_der = _h('60 8185') + \
                  name('John', 'P', 'Smith') + \
                  _h('42 01 33') + \
                  _h('A0 0A') + vs('Director') + \
                  _h('A1 0A') + date('19710917') + \
                  _h('A2 12') + name('Mary', 'T', 'Smith') + \
                  _h('A3 42') + _h('31 1F') + child1 + _h('31 1F') + child2
        self._check(self.PR, _personnel_record_val(), enc_der, 'der')


#------------------------------------------------------------------------------#
# Rec. ITU-T X.691 (02/2021), PER, Annex A
#------------------------------------------------------------------------------#

class TestX691Examples(_SpecTestCase):

    def test_a1_no_constraint(self):
        # X.691 (02/2021) A.1, record that does not use subtype constraints
        PR = getattr(_compile_inline(_PERSONNEL_RECORD_MOD % 'X691-A1',
                     'X691-A1'), 'PersonnelRecord')
        # A.1.3.1, ALIGNED, 94 octets
        aper = _h('''
 80044A6F        686E0150       05536D69        74680133       08446972        6563746F        72083139         37313039
 3137044D        61727901       5405536D        69746802       0552616C        70680154        05536D69         74680831
 39353731        31313105       53757361        6E014205       4A6F6E65        73083139        35393037         3137''')
        # A.1.4.1, UNALIGNED, 84 octets
        uper = _h('''
    824ADFA3     700D005A       7B74F4D0        02661113       4F2CB8FA        6FE410C5        CB762C1C         B16E0937
    0F2F2035     0169EDD3       D340102D        2C3B3868       01A80B4F        6E9E9A02        18B96ADD         8B162C41
    69F5E787     700C2059       5BF765E6        10C5CB57       2C1BB16E''')
        self.assertEqual((len(aper), len(uper)), (94, 84))
        self._check(PR, _personnel_record_val(), aper, 'aper')
        self._check(PR, _personnel_record_val(), uper, 'uper')

    def test_a2_constraints(self):
        # X.691 (02/2021) A.2, record that uses subtype constraints
        PR = getattr(_compile_inline(_PERSONNEL_RECORD_CONST_MOD % 'X691-A2',
                     'X691-A2'), 'PersonnelRecord')
        # A.2.3.1, ALIGNED, 74 octets
        aper = _h('''
 864A6F68       6E501053       6D697468       01330844       69726563       746F7219       7109170C       4D617279
 5410536D       69746802       1052616C       70685410       536D6974       68195711       11105375       73616E42
 104A6F6E       65731959       0717''')
        # A.2.4.1, UNALIGNED, 61 octets
        uper = _h('''
    865D51D2     888A5125       F1809984        44D3CB2E       3E9BF90C        B8848B86        7396E8A8         8A5125F1
    81089B93     D71AA229       4497C632        AE222222       985CE521        885D54C1        70CAC838         B8''')
        self.assertEqual((len(aper), len(uper)), (74, 61))
        self._check(PR, _personnel_record_val(), aper, 'aper')
        self._check(PR, _personnel_record_val(), uper, 'uper')

    def test_a3_extension_markers(self):
        # X.691 (02/2021) A.3, record that uses extension markers
        PR = getattr(_compile_inline(_PERSONNEL_RECORD_EXT_MOD % 'X691-A3',
                     'X691-A3'), 'PersonnelRecord')
        val = _personnel_record_val()
        val['children'][1]['sex'] = 'female'
        # A.3.3.1, ALIGNED, 83 octets
        aper = _h('''
    40C04A6F       686E5008     536D6974        68000033       08446972        6563746F       72001971        0917034D
    61727954       08536D69     74680100        52616C70       68540853        6D697468       00195711        11820053
    7573616E       42084A6F     6E657300        19590717       010140''')
        # A.3.4.1, UNALIGNED, 65 octets
        uper = _h('''
    40CBAA3A    5108A512      5F180330       889A7965       C7D37F20        CB8848B8        19CE5BA2        A114A24B
    E3011372    7AE35422      94497C61       95711118       22985CE5        21842EAA        60B832B2        0E2E0202
    80''')
        self.assertEqual((len(aper), len(uper)), (83, 65))
        self._check(PR, val, aper, 'aper')
        self._check(PR, val, uper, 'uper')

    def test_a4_extension_addition_groups(self):
        # X.691 (02/2021) A.4, record that uses extension addition groups
        Ax = getattr(_compile_inline('''X691-A4 DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Ax ::= SEQUENCE {
    a    INTEGER (250..253),
    b    BOOLEAN,
    c    CHOICE {
         d     INTEGER,
         ...,
         [[
             e BOOLEAN,
             f IA5String
         ]],
         ...
    },
    ...,
    [[
       g NumericString (SIZE(3)),
       h BOOLEAN OPTIONAL
    ]],
    ...,
    i    BMPString OPTIONAL,
    j    PrintableString OPTIONAL
}
END''', 'X691-A4'), 'Ax')
        val = {'a': 253, 'b': True, 'c': ('e', True), 'g': '123', 'h': True}
        # A.4.3.1, ALIGNED
        self._check(Ax, val, _h('9E000180 010291A4'), 'aper')
        # A.4.4.1, UNALIGNED
        self._check(Ax, val, _h('9E000600 040A4690'), 'uper')


#------------------------------------------------------------------------------#
# Rec. ITU-T X.696 (02/2021), OER, Annex A
#------------------------------------------------------------------------------#

class TestX696Examples(_SpecTestCase):

    def test_annex_a_personnel_record(self):
        # X.696 (02/2021) A.3.1, BASIC-OER and CANONICAL-OER, 95 octets
        PR = getattr(_compile_inline(_PERSONNEL_RECORD_MOD % 'X696-AnnexA',
                     'X696-AnnexA'), 'PersonnelRecord')
        enc = _h('''
80044A6F     686E0150       05536D69   74680133         08446972          6563746F        72083139          37313039
3137044D     61727901       5405536D   69746801         02055261          6C706801        5405536D          69746808
31393537     31313131       05537573   616E0142         054A6F6E          65730831        39353930          373137''')
        self.assertEqual(len(enc), 95)
        self._check(PR, _personnel_record_val(), enc, 'oer')
        self._check(PR, _personnel_record_val(), enc, 'coer')


#------------------------------------------------------------------------------#
# Rec. ITU-T X.697 (02/2021), JER, Annex A
#------------------------------------------------------------------------------#

class TestX697Examples(_SpecTestCase):

    # JSON members can occur in any order, and any JSON string or number
    # denoting the same value can be used (X.697 A.4), hence JSON texts are
    # compared after being parsed

    @classmethod
    def setUpClass(cls):
        cls.Mod = _compile_inline('''X697-A4 DEFINITIONS AUTOMATIC TAGS ::= BEGIN
MyInteger ::= INTEGER (0..1500)
MyEnumerated ::= ENUMERATED { red, yellow, green }
MyBitString1 ::= BIT STRING (SIZE (10))
MyBitString2 ::= BIT STRING (SIZE (10), ...)
MyOctetString ::= OCTET STRING (SIZE (4))
MySequence1 ::= SEQUENCE {
     a    INTEGER OPTIONAL,
     b    BOOLEAN,
     c    UTF8String
}
MySequenceOf1 ::= SEQUENCE (SIZE (1..16)) OF INTEGER
MySequenceOf2 ::= SEQUENCE OF MySequence1
MyChoice ::= CHOICE {
     a    MySequence1,
     b    UniversalString
}
Bool ::= BOOLEAN
Int ::= INTEGER
Real ::= REAL
Bits ::= BIT STRING
Octs ::= OCTET STRING
Null ::= NULL
Oid ::= OBJECT IDENTIFIER
Vis ::= VisibleString
IA5 ::= IA5String
BMP ::= BMPString
UTF8 ::= UTF8String
Univ ::= UniversalString
Print ::= PrintableString
END''', 'X697-A4')

    def _check_jer(self, Obj, val, txt, hexstr=False):
        enc, ref = Obj.to_jer(val), txt
        if hexstr:
            # hexadecimal digits can be in upper or lower case (X.697 24.2.1,
            # 25.3)
            enc, ref = enc.upper(), ref.upper()
        self.assertEqual(json.loads(enc), json.loads(ref))
        Obj.from_jer(txt)
        self.assertEqual(Obj._val, val)

    def test_a3_personnel_record(self):
        # X.697 (02/2021) A.3
        # WNG: the member name of the 2nd child is not quoted in the
        # recommendation (name : {), which is not valid JSON; it is quoted here
        PR = getattr(_compile_inline(_PERSONNEL_RECORD_MOD % 'X697-AnnexA',
                     'X697-AnnexA'), 'PersonnelRecord')
        txt = '''
       {
               "name" : {
                    "givenName" : "John",
                    "initial" : "P",
                    "familyName" : "Smith"
               },
               "title" : "Director",
               "number" : 51,
               "dateOfHire" : "19710917",
               "nameOfSpouse" : {
                    "givenName" : "Mary",
                     "initial" : "T",
                     "familyName" : "Smith"
              },
              "children" : [
                   {
                         "name" : {
                              "givenName" : "Ralph",
                              "initial" : "T",
                              "familyName" : "Smith"
                         },
                         "dateOfBirth": "19571111"
                   },
                   {
                         "name" : {
                              "givenName" : "Susan",
                              "initial" : "B",
                              "familyName" : "Jones"
                         },
                         "dateOfBirth" : "19590717"
                   }
              ]
       }'''
        self._check_jer(PR, _personnel_record_val(), txt)

    def test_a4_simple(self):
        # X.697 (02/2021) A.4
        M = self.Mod
        self._check_jer(M.Bool, True, 'true')
        self._check_jer(M.Int, 100, '100')
        self._check_jer(M.MyInteger, 100, '100')
        self._check_jer(M.MyEnumerated, 'red', '"red"')
        self._check_jer(M.Null, 0, 'null')

    def test_a4_real(self):
        # X.697 (02/2021) A.4
        M = self.Mod
        self._check_jer(M.Real, (14, 10, 0), '{ "base10Value" : 14 }')
        self._check_jer(M.Real, (14, 2, 0), '14')
        self._check_jer(M.Real, (0, None, None), '"NaN"')

    def test_a4_bit_string(self):
        # X.697 (02/2021) A.4: '0101010101'B
        M = self.Mod
        self._check_jer(M.MyBitString1, (0x155, 10), '"5540"', hexstr=True)
        self._check_jer(M.Bits, (0x155, 10), '{ "length" : 10, "value" : "5540" }', hexstr=True)
        self._check_jer(M.MyBitString2, (0x155, 10), '{ "length" : 10, "value" : "5540" }', hexstr=True)

    def test_a4_octet_string(self):
        # X.697 (02/2021) A.4
        M = self.Mod
        self._check_jer(M.Octs, _h('EABC001E'), '"EABC001E"', hexstr=True)
        self._check_jer(M.MyOctetString, _h('EABC001E'), '"EABC001E"', hexstr=True)

    def test_a4_constructed(self):
        # X.697 (02/2021) A.4
        M = self.Mod
        self._check_jer(M.MySequence1, {'a': 123, 'b': True, 'c': 'Hello'},
                        '{ "a" : 123, "b" : true, "c" : "Hello" }')
        self._check_jer(M.MySequence1, {'b': True, 'c': 'Hello'},
                        '{ "b" : true, "c" : "Hello" }')
        self._check_jer(M.MySequenceOf1, [1, 2, 3], '[ 1, 2, 3 ]')
        self._check_jer(M.MySequenceOf2,
                        [{'b': True, 'c': 'one'}, {'a': 99, 'b': False, 'c': 'two'}],
                        '[{ "b" : true, "c" : "one" }, { "a" : 99, "b" : false, "c" : "two" }]')
        self._check_jer(M.MyChoice, ('b', 'mouse'), '{ "b" : "mouse" }')

    # WNG: pycrate_asn1c does not support inner subtyping (WITH COMPONENTS)
    # on REAL, which makes a base-10 REAL a JSON number (X.697 23.2)
    @unittest.expectedFailure
    def test_a4_real_constrained(self):
        # X.697 (02/2021) A.4
        # WNG: the exponent range of MyReal is broken over two lines in the
        # recommendation, as "(-" and "100..100)", it is joined here
        M = _compile_inline('''X697-A4-Real DEFINITIONS AUTOMATIC TAGS ::= BEGIN
MyReal ::= REAL (0 |
     WITH COMPONENTS { mantissa (-999999999999.. 999999999999), base (10), exponent (-100..100)})
MySequence1 ::= SEQUENCE {
     a    INTEGER OPTIONAL,
     b    BOOLEAN,
     c    UTF8String
}
MySequence2 ::= SEQUENCE {
     x    MyReal,
     y    MySequence1,
     ...
}
END''', 'X697-A4-Real')
        self._check_jer(M.MyReal, (1456, 10, -2), '14.56')
        # alternative JSON number given in the recommendation, for decoding
        M.MyReal.from_jer('0.145600e2')
        self.assertEqual(M.MyReal._val, (1456, 10, -2))
        self._check_jer(M.MySequence2,
                        {'x': (-31415, 10, -4), 'y': {'b': True, 'c': 'Hello'}},
                        '{ "x" : -3.1415, "y" : { "b" : true, "c" : "Hello" }}')
    
    def test_a4_oid(self):
        # X.697 (02/2021) A.4: { iso standard 8571 application-context (1) }
        self._check_jer(self.Mod.Oid, (1, 0, 8571, 1), '"1.0.8571.1"')

    def test_a4_strings(self):
        # X.697 (02/2021) A.4
        M = self.Mod
        for Obj in (M.Vis, M.IA5, M.BMP, M.UTF8, M.Univ, M.Print):
            self._check_jer(Obj, 'ABCDEabcde12345(/)', '"ABCDEabcde12345(/)"')


if __name__ == '__main__':
    unittest.main()
