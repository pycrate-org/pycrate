#!/usr/bin/env python3

# -*- coding: UTF-8 -*-
#/**
# * Software Name : pycrate
# * Version : 0.4
# *
# * This program is free software: you can redistribute it and/or modify
# * it under the terms of the GNU General Public License version 2 as published
# * by the Free Software Foundation.
# *
# *--------------------------------------------------------
# * File Name : tools/asn1_erlang_crosscheck.py
# *--------------------------------------------------------
#*/

"""Differential cross-check of the pycrate ASN.1 runtime against Erlang/OTP asn1

For each ASN.1 module of a corpus (inline test modules exercising PER
extensions, SET / CHOICE ordering, restricted strings, REAL, DEFAULT, extension
groups, fragmentation, recursive types and CONTAINING, plus bundled 3GPP
specifications), this script:

1. compiles the module with pycrate_asn1c and with Erlang erlc, once per
   encoding rule (erlc -bper, -buper, -bber, -bder, -bjer),
2. generates random values with pycrate (honouring the root constraints),
3. converts each value to an Erlang term,
4. encodes it on both sides and compares the encodings,
5. decodes the pycrate encoding with Erlang (and re-encodes it), and decodes
   the Erlang encoding with pycrate (and re-encodes it).

Differences that are explained are listed in ALLOWED_DIFFS (and erlc failures
in KNOWN_ERLC_FAILURES), each matching only the affected construct, and only
when the difference observed is the documented one: the encodings are equal
once the difference is normalised (DEFAULT values, CHOICE index), or Erlang
fails with the documented error. They are reported, with the number of
comparisons excused for each of them, but do not count as failures. Any other
difference, erlc failure or pycrate encoding error makes the script fail. They
are of three kinds.

Allowed by the standard (sender's options):

- ber-default: X.690 8.9.3 (and 8.11.3) "The encoding of a data value may, but
  need not, be present for a type which was referenced with the keyword
  OPTIONAL or the keyword DEFAULT." pycrate encodes a BER component equal to
  its DEFAULT value, Erlang/OTP omits it.
- ber-set-order: X.690 8.11.2 "... in an order chosen by the sender ...":
  pycrate uses the canonical order of SET components, Erlang/OTP their
  definition order.
- jer-default: X.697 27.3.1 "... one member for each component of the sequence
  value that is present ...": Erlang/OTP decodes an absent DEFAULT component to
  its value, and re-encodes it as a member.

Erlang/OTP limitations (unsupported features, OTP 29):

- jer-real: JER REAL only as floats, e.g. R ::= SEQUENCE { r REAL },
  {r (1, 2, -1)}: pycrate 7b0a202272223a2035652d310a7d ({"r": 5e-1}), Erlang
  fails to encode {1,2,-1} and to decode it.
- jer-univ: no JER BMPString nor UniversalString.
- jer-containing: contents constraints (CONTAINING) are ignored, JER encodes
  hex digits of an encoding instead of the contained JSON value.
- uper-single-char: erlc -buper generates Erlang code that does not compile
  ("bit type {unit,0} undefined") for a string with a single character
  alphabet, e.g. S ::= SEQUENCE { a IA5String (FROM ("z")) }.

Known Erlang/OTP deviations (observed with OTP 29):

- per-choice-index, X.691 23.2: "Each component of a choice has an index
  associated with it which has the value zero for the first alternative in the
  root of the choice (taking the alternatives in the canonical order specified
  in Rec. ITU-T X.680 | ISO/IEC 8824-1, 8.6), one for the second, and so on up
  to the last component in the extension root of the choice."
  Erlang/OTP uses the definition order, as pycrate does with
  ASN1CodecPER.CHOICE_IDX_TEXTUAL enabled.
    Ch ::= CHOICE { q [5] INTEGER, p [1] BOOLEAN }  (IMPLICIT TAGS)
    p TRUE, UPER: pycrate 40, Erlang c0
- per-ext-group, X.691 19.1: "The bit shall be one if values of extension
  additions are present in this encoding, and zero otherwise." and 19.7: "The
  bits of the bit-field shall, taken in order, encode the presence or absence
  of an encoding of each extension addition in the type being encoded."
  After an extension addition group of several components, Erlang/OTP drops
  the following extension additions or misplaces their presence bits.
    S ::= SEQUENCE { o BOOLEAN, ..., [[ g1 BOOLEAN, g2 BOOLEAN ]],
                     h1 BOOLEAN OPTIONAL }
    {o FALSE, h1 FALSE}, UPER: pycrate 80a02000, Erlang 00
- per-ext-default, X.691 19.5: "For CANONICAL-PER, encodings of components
  marked DEFAULT shall always be absent if the value to be encoded is the
  default value. For BASIC-PER, encodings of components marked DEFAULT shall
  always be absent if the value to be encoded is the default value of a simple
  type (see 3.7.25), otherwise it is a sender's option whether or not to encode
  it." Erlang/OTP encodes an extension addition equal to its DEFAULT value (and
  decodes an absent one to it); it omits such a root component.
    S ::= SEQUENCE { a BOOLEAN, ..., x INTEGER (0..3) DEFAULT 1 }
    {a TRUE, x 1}, UPER: pycrate 40, Erlang c0405000
- uper-containing-pad, X.691 11.1.3.2: "(The result of the encoding is
  contained in an ASN.1 bitstring) If the result of encoding the outermost
  value is an empty bit string, the bit string shall be replaced with a single
  bit set to 0. No padding bits shall be appended." Erlang/OTP ignores
  CONTAINING, the contents being a complete UPER encoding padded as per
  11.1.3.1 (pycrate issue #76).
    Inner ::= SEQUENCE { a BOOLEAN, b BOOLEAN }
    Outer ::= SEQUENCE { x BIT STRING (CONTAINING Inner) }
    {x {a TRUE, b FALSE}}, UPER: pycrate 0280, Erlang 0880
- der-set-decode, X.690 10.3: "The encodings of the component values of a set
  value shall appear in an order determined by their tags as specified in 8.6
  of Rec. ITU-T X.680 | ISO/IEC 8824-1." Erlang/OTP DER decodes SET components
  positionally in their definition order, swapping their values.
    S ::= SET { b [1] BOOLEAN, a [0] BOOLEAN }  (IMPLICIT TAGS)
    {b TRUE, a FALSE}, DER: pycrate and Erlang 31068001008101ff, Erlang
    re-encoding of its decoding 31068001ff810100 (b FALSE, a TRUE)
- der-set-choice, X.690 10.3 (as above): Erlang/OTP DER fails (badarg) to
  encode a SET with an untagged CHOICE component and an absent OPTIONAL one.
    S ::= SET { a [2] BOOLEAN OPTIONAL, u CHOICE { x [7] BOOLEAN, y [6] NULL } }
    {u y NULL}, DER: pycrate 31028600, Erlang error
- ext-group-absent, X.680 25.13: "The value corresponding to an
  "ExtensionAdditionGroup" (all components together) is optional. However, if
  such a value is present, then the value corresponding to the components
  within the bracketed "ComponentTypeList" that are not marked OPTIONAL or
  DEFAULT shall be present." Erlang/OTP BER, DER and JER reject an absent group
  having a mandatory component.
    S ::= SEQUENCE { a BOOLEAN, ..., [[ g1 INTEGER (0..7), g2 BOOLEAN OPTIONAL ]] }
    {a TRUE}, BER: pycrate 30038001ff, Erlang error (asn1_NOVALUE)

With --self-test, each of these minimal examples is run, and the script fails
if pycrate or Erlang/OTP does not give the documented result anymore, e.g.
when a newer Erlang/OTP fixes a deviation, so that its entry can be dropped.

Running it (Erlang/OTP with its asn1 application is needed, e.g. via
`brew install erlang`):

    python tools/asn1_erlang_crosscheck.py                 # whole corpus
    python tools/asn1_erlang_crosscheck.py -n 50 -s 1      # 50 values / type, seed 1
    python tools/asn1_erlang_crosscheck.py -m Xc-Ext -r uper -v
    python tools/asn1_erlang_crosscheck.py --erl-bin /path/to/erlang/bin
    python tools/asn1_erlang_crosscheck.py --self-test      # known deviations

It exits with 0 when no unexpected mismatch is found, 1 otherwise, and 0 with a
skip message when erlc cannot be found. It is not part of the unittest suite.
"""

import os
import sys
import re
import json
import random
import shutil
import tempfile
import argparse
import copy
import subprocess
import importlib
import importlib.util

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if hasattr(sys, 'set_int_max_str_digits'):
    sys.set_int_max_str_digits(0)

from pycrate_core.log import logging, logger
logger.setLevel(logging.ERROR)

from pycrate_asn1rt.asnobj_basic     import NULL, BOOL, INT, REAL, ENUM, OID, REL_OID
from pycrate_asn1rt.asnobj_str       import BIT_STR, OCT_STR, _String, STR_UTF8, \
     STR_NUM, STR_PRINT, STR_IA5, STR_VIS, STR_BMP, STR_UNIV
from pycrate_asn1rt.asnobj_construct import CHOICE, SEQ, SET, SEQ_OF, SET_OF
from pycrate_asn1rt.asnobj_ext       import OPEN
from pycrate_asn1rt.setobj           import ASN1RangeStr
from pycrate_asn1rt.refobj           import ASN1RefType
from pycrate_asn1rt.codecs           import ASN1CodecPER


#------------------------------------------------------------------------------#
# corpus
#------------------------------------------------------------------------------#

CORPUS = {

# PER extension bits, extensible constraints, extension groups, unknown order
'Xc-Ext': '''Xc-Ext DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Int-Ext ::= INTEGER (0..255, ...)
Size-Ext ::= OCTET STRING (SIZE (1..8, ...))
Enum-Ext ::= ENUMERATED { a, b, c, ..., d, e }
Seq-Ext ::= SEQUENCE {
  i  INTEGER (-5..1000),
  o  BOOLEAN OPTIONAL,
  ...,
  e1 INTEGER (0..7) OPTIONAL,
  [[ g1 INTEGER (0..65535), g2 OCTET STRING (SIZE (2)) OPTIONAL ]],
  [[ h1 BOOLEAN OPTIONAL ]],
  e2 Enum-Ext OPTIONAL
}
Cho-Ext ::= CHOICE {
  a INTEGER (0..15),
  b BOOLEAN,
  ...,
  c OCTET STRING,
  d Seq-Ext
}
Many-Ext ::= SEQUENCE {
  a INTEGER (0..1),
  ...,
  x1 BOOLEAN OPTIONAL, x2 BOOLEAN OPTIONAL, x3 BOOLEAN OPTIONAL,
  x4 BOOLEAN OPTIONAL, x5 BOOLEAN OPTIONAL, x6 BOOLEAN OPTIONAL,
  x7 BOOLEAN OPTIONAL, x8 BOOLEAN OPTIONAL, x9 INTEGER OPTIONAL
}
Big-Int ::= SEQUENCE { a INTEGER, b INTEGER (0..4294967295), c INTEGER (-1..MAX), d INTEGER (1000..1255) }
END''',

# SET and CHOICE canonical order (tags), SET OF
'Xc-Order': '''Xc-Order DEFINITIONS IMPLICIT TAGS ::= BEGIN
St ::= SET {
  z [APPLICATION 5] INTEGER,
  a [2] BOOLEAN OPTIONAL,
  m [PRIVATE 1] OCTET STRING OPTIONAL,
  c [0] INTEGER (0..3),
  u CHOICE { x [7] BOOLEAN, y [6] NULL }
}
Ch ::= CHOICE {
  q [5] INTEGER,
  p [1] BOOLEAN,
  r [APPLICATION 0] NULL,
  s [3] OCTET STRING
}
SetOf ::= SET OF OCTET STRING
SeqOfCh ::= SEQUENCE (SIZE (0..4)) OF Ch
END''',

# restricted character strings, alphabets and size constraints
'Xc-Str': '''Xc-Str DEFINITIONS AUTOMATIC TAGS ::= BEGIN
S ::= SEQUENCE {
  n  NumericString (SIZE (0..12)),
  p  PrintableString (SIZE (1..20)),
  i  IA5String,
  v  VisibleString (SIZE (3)),
  a1 IA5String (FROM ("A".."D")),
  a2 IA5String (FROM ("01234567") ^ SIZE (1..10)),
  a3 PrintableString (FROM ("A".."Z" | "a".."z") ^ SIZE (4)),
  u  UTF8String (SIZE (0..10)),
  b  BMPString (SIZE (1..4)),
  bf BMPString (FROM ("0".."9")),
  un UniversalString (SIZE (0..3)) OPTIONAL,
  ie IA5String (SIZE (1..4, ...)) OPTIONAL,
  ps PrintableString (SIZE (17..30)) OPTIONAL
}
Bits ::= SEQUENCE {
  b0 BIT STRING,
  b1 BIT STRING (SIZE (12)),
  b2 BIT STRING (SIZE (1..20)),
  b3 BIT STRING (SIZE (17..30, ...)) OPTIONAL,
  o1 OCTET STRING (SIZE (2)),
  o2 OCTET STRING (SIZE (3..5)),
  o3 OCTET STRING (SIZE (0..1000))
}
END''',

# single character alphabet, 0 bit per character in UPER (X.691 30.5.2),
# erlc -buper generates Erlang code that does not compile for it
'Xc-Str1': '''Xc-Str1 DEFINITIONS AUTOMATIC TAGS ::= BEGIN
S1 ::= SEQUENCE {
  b  BOOLEAN,
  a4 VisibleString (FROM ("x"))(SIZE (0..5)),
  a5 IA5String (FROM ("z"))
}
END''',

# REAL, DEFAULT values, NULL / OID
'Xc-Real-Def': '''Xc-Real-Def DEFINITIONS AUTOMATIC TAGS ::= BEGIN
R ::= SEQUENCE {
  r  REAL,
  r2 REAL OPTIONAL
}
D ::= SEQUENCE {
  i  INTEGER (0..7) DEFAULT 3,
  b  BOOLEAN DEFAULT TRUE,
  e  ENUMERATED { x, y, z } DEFAULT y,
  o  OCTET STRING (SIZE (1..4)) DEFAULT '0102'H,
  s  IA5String (SIZE (1..8)) DEFAULT "abc",
  u  INTEGER DEFAULT 100,
  n  NULL OPTIONAL,
  id OBJECT IDENTIFIER OPTIONAL,
  ...,
  x  INTEGER (0..3) DEFAULT 1
}
END''',

# fragmentation (>16K), recursive types, CONTAINING
'Xc-Frag-Rec': '''Xc-Frag-Rec DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Big-Oct ::= OCTET STRING
Big-Bits ::= BIT STRING
Big-Str ::= IA5String
Big-List ::= SEQUENCE OF INTEGER (0..3)
Tree ::= SEQUENCE {
  v INTEGER (0..255),
  l SEQUENCE (SIZE (0..2)) OF Tree
}
Expr ::= CHOICE {
  num INTEGER,
  neg Expr,
  add SEQUENCE { a Expr, b Expr }
}
Inner ::= SEQUENCE { a INTEGER (0..7), b BOOLEAN OPTIONAL, c IA5String (SIZE (0..3)) }
Cont ::= SEQUENCE {
  oc OCTET STRING (CONTAINING Inner),
  bc BIT STRING (CONTAINING Inner) OPTIONAL
}
END''',

}

# bundled specifications: (pycrate_asn1dir module, pycrate module class, ASN.1
# files, rules, top-level types to test)
BUNDLED = {
    'EUTRA-RRC': ('RRCLTE', 'EUTRA_RRC_Definitions',
                  ['3GPP_EUTRAN_RRC_36331/EUTRA-RRC-Definitions.asn'], ('uper', ),
                  ['BCCH-BCH-Message', 'BCCH-DL-SCH-Message', 'PCCH-Message',
                   'DL-CCCH-Message', 'UL-CCCH-Message', 'UL-DCCH-Message',
                   'DL-DCCH-Message']),
    'NR-RRC': ('RRCNR', 'NR_RRC_Definitions',
               ['3GPP_NR_RRC_38331/NR-RRC-Definitions.asn'], ('uper', ),
               ['BCCH-BCH-Message', 'BCCH-DL-SCH-Message', 'PCCH-Message',
                'DL-CCCH-Message', 'UL-CCCH-Message', 'UL-DCCH-Message',
                'DL-DCCH-Message']),
    'X2AP': ('X2AP', 'X2AP_PDU_Descriptions',
             ['3GPP_EUTRAN_X2AP_36423/%s.asn' % m for m in (
              'X2AP-CommonDataTypes', 'X2AP-Constants', 'X2AP-Containers',
              'X2AP-IEs', 'X2AP-PDU-Contents', 'X2AP-PDU-Descriptions')],
             ('per', ), ['X2AP-PDU']),
    'S1AP': ('S1AP', 'S1AP_PDU_Descriptions',
             ['3GPP_EUTRAN_S1AP_36413/%s.asn' % m for m in (
              'S1AP-CommonDataTypes', 'S1AP-Constants', 'S1AP-Containers',
              'S1AP-IEs', 'S1AP-PDU-Contents', 'S1AP-PDU-Descriptions')],
             ('per', ), ['S1AP-PDU']),
}

RULES = ('per', 'uper', 'ber', 'der', 'jer')

PY_CODEC = {
    'per' : ('to_aper', 'from_aper'),
    'uper': ('to_uper', 'from_uper'),
    'ber' : ('to_ber',  'from_ber'),
    'der' : ('to_der',  'from_der'),
    'jer' : ('to_jer',  'from_jer'),
}


# Known and allowed differences
#
# Each entry of ALLOWED_DIFFS explains a kind of mismatch:
# - 'id': identifier, printed with the difference,
# - 'group': GRP_STD (allowed by the encoding rules), GRP_LIM (Erlang/OTP
#   limitation: unsupported feature) or GRP_DEV (Erlang/OTP deviation from the
#   encoding rules),
# - 'rules': the encoding rules it applies to,
# - 'kinds': the kinds of mismatch it may explain: 'enc' (encodings differ),
#   'erl-enc' (Erlang fails to encode), 'erl-dec' (Erlang fails or gets another
#   value when decoding pycrate's encoding), 'py-dec' (the same for pycrate
#   decoding Erlang's encoding),
# - 'match': predicate (Obj, val) that must hold for the value or one of its
#   inner values, matching only the affected construct,
# - 'check' (optional): predicate (ctx) that must hold for the difference
#   observed, ctx being a dict with the object 'Obj', the value 'val', the
#   'rule', the 'kind' and 'info' of the mismatch, the encodings 'py' (by
#   pycrate) and 'erl' (by Erlang, or None), Erlang's re-encoding 'erl_re' of
#   the value it decodes from pycrate's encoding (or None), and pycrate's
#   re-encoding 'py_re' of the value it decodes from Erlang's encoding (or
#   None),
# - 'reason': the clause, quoted verbatim, and what Erlang/OTP does,
# - 'example' (deviations and limitations): a minimal module and value, with
#   the encoding by pycrate, by Erlang, and Erlang's re-encoding of the value it
#   decodes from pycrate's encoding, as observed with OTP 29; --self-test checks
#   that Erlang/OTP still behaves this way ('ERR:' matches any Erlang error).

ALL_KINDS = ('enc', 'erl-enc', 'erl-dec', 'py-dec')
GRP_STD = 'allowed by the standard'
GRP_LIM = 'Erlang/OTP limitation'
GRP_DEV = 'Erlang/OTP deviation'
OTP_VERSION = '29'


def _is_cont_val(O, v):
    return isinstance(O, (BIT_STR, OCT_STR)) and O._const_cont is not None \
           and isinstance(v, tuple) and isinstance(v[0], str)


def _def_equal(O, v):
    # a component equal to its DEFAULT value
    return isinstance(O, (SEQ, SET)) and isinstance(v, dict) and \
           any(k in O._cont and O._cont[k]._def is not None and v[k] == O._cont[k]._def \
               for k in v)


def _def_absent_or_equal(O, v, idents=None):
    # a DEFAULT component absent or equal to its DEFAULT value
    if not isinstance(O, (SEQ, SET)) or not isinstance(v, dict):
        return False
    for k in (O._cont.keys() if idents is None else idents):
        C = O._cont[k]
        if C._def is not None and (k not in v or v[k] == C._def):
            return True
    return False


def _set_order_differs(O, v):
    # a SET value whose components present are in another order in the
    # definition than in the canonical order
    return isinstance(O, SET) and isinstance(v, dict) and \
           [n for n in O._root if n in v] != [n for n in O._root_canon if n in v]


def _choice_index_differs(O, v):
    # a CHOICE value whose alternative has another index in the definition
    # order than in the canonical order
    return isinstance(O, CHOICE) and isinstance(v, tuple) and v[0] in O._root \
           and list(O._root).index(v[0]) != list(O._root_canon).index(v[0])


def _set_untagged_choice_absent_opt(O, v):
    # a SET value with an untagged CHOICE component and an absent OPTIONAL one
    if not isinstance(O, SET) or not isinstance(v, dict):
        return False
    return any(n in v and not O._cont[n]._tagc and O._cont[n].TYPE == 'CHOICE' \
               for n in O._root) and \
           any(n not in v and O._cont[n]._opt for n in O._root)


def _ext_after_group(O, v):
    # a SEQUENCE value with an extension addition present after an extension
    # addition group of several components
    if not isinstance(O, (SEQ, SET)) or not isinstance(v, dict) or not O._ext:
        return False
    after = False
    for grp in _ext_groups(O):
        if after and any(n in v for n in grp):
            return True
        if len(grp) > 1:
            after = True
    return False


def _extgroup_mand(O, v):
    # an absent extension addition group with a mandatory component
    if not isinstance(O, (SEQ, SET)) or not isinstance(v, dict) or not getattr(O, '_ext_group', None):
        return False
    for grp in _ext_groups(O):
        if grp[0] in O._ext_ident and not any(n in v for n in grp) and \
        any(not O._cont[n]._opt and O._cont[n]._def is None for n in grp):
            return True
    return False


def _ext_default(O, v):
    # an extension addition with a DEFAULT value absent or equal to it
    return isinstance(O, (SEQ, SET)) and bool(O._ext) and \
           _def_absent_or_equal(O, v, [n for n in O._ext if n in O._cont])


# Verification of the difference observed

def _strip_def(O, v, ext_only=False):
    # returns the value without its components equal to their DEFAULT value
    # (only the extension additions when ext_only is set)
    if isinstance(O, (SEQ, SET)) and isinstance(v, dict):
        ret = {}
        for k, c in v.items():
            if k not in O._cont:
                ret[k] = c
                continue
            C = O._cont[k]
            if C._def is not None and c == C._def and (not ext_only or k in (O._ext or ())):
                continue
            ret[k] = _strip_def(C, c, ext_only)
        return ret
    elif isinstance(O, CHOICE) and isinstance(v, tuple) and v[0] in O._cont:
        return (v[0], _strip_def(O._cont[v[0]], v[1], ext_only))
    elif isinstance(O, (SEQ_OF, SET_OF)) and isinstance(v, list):
        return [_strip_def(O._cont, c, ext_only) for c in v]
    elif isinstance(O, (BIT_STR, OCT_STR)) and isinstance(v, tuple) \
    and isinstance(v[0], str) and O._const_cont is not None:
        return (v[0], _strip_def(O._const_cont, v[1], ext_only))
    return v


def _py_enc(ctx, val):
    # pycrate encoding of val, or None
    Obj, rule = ctx['Obj'], ctx['rule']
    try:
        Obj.set_val(copy.deepcopy(val))
        ret = getattr(Obj, PY_CODEC[rule][0])()
    except Exception:
        return None
    return ret.encode('utf-8') if rule == 'jer' else ret


def _py_dec(ctx, buf):
    # value decoded by pycrate from buf, or None
    Obj, rule = ctx['Obj'], ctx['rule']
    try:
        getattr(Obj, PY_CODEC[rule][1])(buf.decode('utf-8') if rule == 'jer' else buf)
        return Obj.get_val()
    except Exception:
        return None


def _same_but_def(ctx, buf, ext_only=False):
    # buf is decoded by pycrate into the value of ctx, but for the components
    # equal to their DEFAULT value (which are present in one and absent from
    # the other): both are compared through their encoding by pycrate
    if buf is None:
        return False
    val = _py_dec(ctx, buf)
    if val is None:
        return False
    ref = _py_enc(ctx, _strip_def(ctx['Obj'], ctx['val'], ext_only))
    return ref is not None and \
           _same(ctx['rule'], _py_enc(ctx, _strip_def(ctx['Obj'], val, ext_only)), ref)


def _all_objs(O, seen=None):
    # all objects within O
    if seen is None:
        seen = {}
    if id(O) in seen:
        return seen
    seen[id(O)] = O
    cont = getattr(O, '_cont', None)
    if hasattr(cont, 'values'):
        for C in cont.values():
            _all_objs(C, seen)
    elif cont is not None:
        _all_objs(cont, seen)
    if getattr(O, '_const_cont', None) is not None:
        _all_objs(O._const_cont, seen)
    return seen


def _erl_choice_index(ctx):
    # Erlang's encoding is the one of pycrate when the CHOICE alternatives are
    # numbered in their definition order
    if ctx['erl'] is None:
        return False
    saved = ASN1CodecPER.CHOICE_IDX_TEXTUAL
    ASN1CodecPER.CHOICE_IDX_TEXTUAL = True
    try:
        return _py_enc(ctx, ctx['val']) == ctx['erl']
    finally:
        ASN1CodecPER.CHOICE_IDX_TEXTUAL = saved


def _erl_cont_padded(ctx):
    # Erlang's encoding is the one of pycrate when the contained encoding is
    # padded, and Erlang re-encodes the contents of pycrate's encoding as is
    if ctx['kind'] == 'erl-dec':
        return ctx['erl_re'] == ctx['py']
    saved = ASN1CodecPER.ENC_CONT_BSTR_PAD
    ASN1CodecPER.ENC_CONT_BSTR_PAD = True
    try:
        return ctx['erl'] is not None and _py_enc(ctx, ctx['val']) == ctx['erl']
    finally:
        ASN1CodecPER.ENC_CONT_BSTR_PAD = saved


def _erl_err(*patterns):
    # Erlang fails with an error containing one of the patterns
    return lambda ctx: ctx['info'].startswith('ERR:') and \
                       any(pat in ctx['info'] for pat in patterns)


ALLOWED_DIFFS = [

    #--------------------------------------------------------------------------#
    # allowed by the standard
    #--------------------------------------------------------------------------#
    {'id': 'ber-default', 'group': GRP_STD, 'rules': ('ber', ), 'kinds': ('enc', 'py-dec'),
     'match': _def_equal,
     'check': lambda ctx: _same_but_def(ctx, ctx['erl']),
     'reason': 'X.690 8.9.3 (and 8.11.3): "The encoding of a data value may, but '
               'need not, be present for a type which was referenced with the '
               'keyword OPTIONAL or the keyword DEFAULT." pycrate encodes a BER '
               'component equal to its DEFAULT value, Erlang/OTP omits it '
               '(only CER / DER require its absence, X.690 11.5)'},
    {'id': 'ber-set-order', 'group': GRP_STD, 'rules': ('ber', ), 'kinds': ('enc', ),
     'match': _set_order_differs,
     'check': lambda ctx: ctx['py_re'] == ctx['py'] and len(ctx['erl']) == len(ctx['py']),
     'reason': 'X.690 8.11.2: "The contents octets shall consist of the complete '
               'encoding of a data value from each of the types listed in the '
               'ASN.1 definition of the set type, in an order chosen by the '
               'sender". pycrate uses the canonical order, Erlang/OTP the '
               'definition order'},
    {'id': 'jer-default', 'group': GRP_STD, 'rules': ('jer', ), 'kinds': ('erl-dec', ),
     'match': _def_absent_or_equal,
     'check': lambda ctx: _same_but_def(ctx, ctx['erl_re']),
     'reason': 'X.697 27.3.1: "The encoding of a value of a sequence type ... shall '
               'be a JSON object that has one member for each component of the '
               'sequence value that is present", JER having no rule on DEFAULT '
               'values: Erlang/OTP decodes an absent DEFAULT component to its '
               'value and re-encodes it as a member'},

    #--------------------------------------------------------------------------#
    # Erlang/OTP limitations
    #--------------------------------------------------------------------------#
    {'id': 'jer-real', 'group': GRP_LIM, 'rules': ('jer', ), 'kinds': ('erl-enc', 'erl-dec'),
     'match': lambda O, v: isinstance(O, REAL),
     'check': _erl_err("'REAL'"),
     'reason': 'Erlang/OTP JER only supports REAL values as floats, neither '
               '{Mantissa, Base, Exponent} terms, nor JSON numbers decoded to '
               'non-float values, nor {"base10Value": ...} (X.697 23)',
     'example': {'module': 'Lim-Jer-Real DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n'
                           'R ::= SEQUENCE { r REAL }\nEND',
                 'type': 'R', 'rule': 'jer', 'value': {'r': (1, 2, -1)},
                 'py': '7b0a202272223a2035652d310a7d', 'erl': 'ERR:', 'erl-dec': 'ERR:'}},
    {'id': 'jer-univ', 'group': GRP_LIM, 'rules': ('jer', ), 'kinds': ('erl-enc', 'erl-dec'),
     'match': lambda O, v: isinstance(O, (STR_BMP, STR_UNIV)),
     'check': _erl_err("'BMPString'", "'UniversalString'"),
     'reason': 'Erlang/OTP JER does not support BMPString and UniversalString',
     'example': {'module': 'Lim-Jer-Bmp DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n'
                           'B ::= SEQUENCE { b BMPString }\nEND',
                 'type': 'B', 'rule': 'jer', 'value': {'b': 'ab'},
                 'py': '7b0a202262223a20226162220a7d', 'erl': 'ERR:', 'erl-dec': 'ERR:'}},
    {'id': 'jer-containing', 'group': GRP_LIM, 'rules': ('jer', ), 'kinds': ('erl-dec', 'py-dec'),
     'match': _is_cont_val,
     'check': lambda ctx: ctx['kind'] == 'py-dec' or \
                          _erl_err('octet_string', 'bit_string')(ctx),
     'reason': 'Erlang/OTP ignores contents constraints (CONTAINING): in JER it '
               'encodes the contents as hex digits of an encoding, instead of the '
               'JER encoding of the contained value (X.697 21.2, 24.2), and '
               'cannot decode the latter',
     'example': {'module': 'Lim-Jer-Cont DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n'
                           'Inner ::= SEQUENCE { a BOOLEAN, b BOOLEAN }\n'
                           'Outer ::= SEQUENCE { x OCTET STRING (CONTAINING Inner) }\nEND',
                 'type': 'Outer', 'rule': 'jer', 'value': {'x': ('Inner', {'a': True, 'b': False})},
                 'py': '7b0a202278223a207b0a202022496e6e6572223a207b0a2020202261223a20'
                       '747275652c0a2020202262223a2066616c73650a20207d0a207d0a7d',
                 'erl': '7b2278223a22374232323631323233413734373237353635324332323632'
                        '32323341363636313643373336353744227d',
                 'erl-dec': 'ERR:'}},

    #--------------------------------------------------------------------------#
    # Erlang/OTP deviations from the standard
    #--------------------------------------------------------------------------#
    {'id': 'per-choice-index', 'group': GRP_DEV, 'rules': ('per', 'uper'),
     'kinds': ('enc', 'erl-dec', 'py-dec'),
     'match': _choice_index_differs,
     'check': _erl_choice_index,
     'reason': 'X.691 23.2: "Each component of a choice has an index associated '
               'with it which has the value zero for the first alternative in the '
               'root of the choice (taking the alternatives in the canonical order '
               'specified in Rec. ITU-T X.680 | ISO/IEC 8824-1, 8.6), one for the '
               'second, and so on up to the last component in the extension root '
               'of the choice." Erlang/OTP numbers the alternatives in their '
               'definition order',
     'example': {'module': 'Dev-Choice-Index DEFINITIONS IMPLICIT TAGS ::= BEGIN\n'
                           'Ch ::= CHOICE { q [5] INTEGER, p [1] BOOLEAN }\nEND',
                 'type': 'Ch', 'rule': 'uper', 'value': ('p', True),
                 'py': '40', 'erl': 'c0', 'erl-dec': 'ERR:'}},
    {'id': 'per-ext-group', 'group': GRP_DEV, 'rules': ('per', 'uper'), 'kinds': ALL_KINDS,
     'match': _ext_after_group,
     'reason': 'X.691 19.1: "The bit shall be one if values of extension additions '
               'are present in this encoding, and zero otherwise." and 19.7: "The '
               'bits of the bit-field shall, taken in order, encode the presence or '
               'absence of an encoding of each extension addition in the type being '
               'encoded." With an extension addition group of several components '
               'followed by other extension additions, Erlang/OTP drops the '
               'following additions (clearing the extension bit) or sets their '
               'presence bits from the wrong addition',
     'example': {'module': 'Dev-Ext-Group DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n'
                           'S ::= SEQUENCE { o BOOLEAN, ..., [[ g1 BOOLEAN, g2 BOOLEAN ]], '
                           'h1 BOOLEAN OPTIONAL }\nEND',
                 'type': 'S', 'rule': 'uper', 'value': {'o': False, 'h1': False},
                 'py': '80a02000', 'erl': '00', 'erl-dec': '00'}},
    {'id': 'per-ext-default', 'group': GRP_DEV, 'rules': ('per', 'uper'), 'kinds': ('enc', 'erl-dec'),
     'match': _ext_default,
     'check': lambda ctx: _same_but_def(ctx, ctx['erl'] if ctx['kind'] == 'enc' else ctx['erl_re'],
                                        ext_only=True),
     'reason': 'X.691 19.5: "For CANONICAL-PER, encodings of components marked '
               'DEFAULT shall always be absent if the value to be encoded is the '
               'default value. For BASIC-PER, encodings of components marked '
               'DEFAULT shall always be absent if the value to be encoded is the '
               'default value of a simple type (see 3.7.25), otherwise it is a '
               'sender\'s option whether or not to encode it." Erlang/OTP encodes '
               'an extension addition of a simple type equal to its DEFAULT value '
               '(and decodes an absent one to that value, then re-encodes it), '
               'while it omits such a root component',
     'example': {'module': 'Dev-Ext-Default DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n'
                           'S ::= SEQUENCE { a BOOLEAN, ..., x INTEGER (0..3) DEFAULT 1 }\nEND',
                 'type': 'S', 'rule': 'uper', 'value': {'a': True, 'x': 1},
                 'py': '40', 'erl': 'c0405000', 'erl-dec': 'c0405000'}},
    {'id': 'uper-containing-pad', 'group': GRP_DEV, 'rules': ('uper', ), 'kinds': ('enc', 'erl-dec'),
     'match': lambda O, v: isinstance(O, BIT_STR) and _is_cont_val(O, v),
     'check': _erl_cont_padded,
     'reason': 'X.691 11.1.3.2: "(The result of the encoding is contained in an '
               'ASN.1 bitstring) If the result of encoding the outermost value is '
               'an empty bit string, the bit string shall be replaced with a single '
               'bit set to 0. No padding bits shall be appended." Erlang/OTP '
               'ignores contents constraints: the contents of a BIT STRING '
               '(CONTAINING ...) is a complete UPER encoding padded to an octet '
               'boundary as per 11.1.3.1 (pycrate issue #76)',
     'example': {'module': 'Dev-Uper-Containing DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n'
                           'Inner ::= SEQUENCE { a BOOLEAN, b BOOLEAN }\n'
                           'Outer ::= SEQUENCE { x BIT STRING (CONTAINING Inner) }\nEND',
                 'type': 'Outer', 'rule': 'uper', 'value': {'x': ('Inner', {'a': True, 'b': False})},
                 'py': '0280', 'erl': '0880', 'erl-dec': '0280'}},
    {'id': 'der-set-decode', 'group': GRP_DEV, 'rules': ('der', ), 'kinds': ('erl-dec', ),
     'match': _set_order_differs,
     'check': lambda ctx: ctx['erl_re'] is not None and ctx['erl'] == ctx['py'],
     'reason': 'X.690 10.3: "The encodings of the component values of a set value '
               'shall appear in an order determined by their tags as specified in '
               '8.6 of Rec. ITU-T X.680 | ISO/IEC 8824-1." Erlang/OTP DER decodes '
               'the components of a SET positionally in their definition order, '
               'giving their values to the wrong components when the definition '
               'order is not the tag order',
     'example': {'module': 'Dev-Der-Set DEFINITIONS IMPLICIT TAGS ::= BEGIN\n'
                           'S ::= SET { b [1] BOOLEAN, a [0] BOOLEAN }\nEND',
                 'type': 'S', 'rule': 'der', 'value': {'b': True, 'a': False},
                 'py': '31068001008101ff', 'erl': '31068001008101ff',
                 'erl-dec': '31068001ff810100'}},
    {'id': 'der-set-choice', 'group': GRP_DEV, 'rules': ('der', ), 'kinds': ('erl-enc', 'erl-dec'),
     'match': _set_untagged_choice_absent_opt,
     'check': _erl_err('list_to_binary'),
     'reason': 'X.690 10.3: "The encodings of the component values of a set value '
               'shall appear in an order determined by their tags as specified in '
               '8.6 of Rec. ITU-T X.680 | ISO/IEC 8824-1." Erlang/OTP DER fails '
               '(badarg in list_to_binary) to encode a SET with an untagged CHOICE '
               'component and an absent OPTIONAL component',
     'example': {'module': 'Dev-Der-Set-Choice DEFINITIONS IMPLICIT TAGS ::= BEGIN\n'
                           'S ::= SET { a [2] BOOLEAN OPTIONAL, '
                           'u CHOICE { x [7] BOOLEAN, y [6] NULL } }\nEND',
                 'type': 'S', 'rule': 'der', 'value': {'u': ('y', 0)},
                 'py': '31028600', 'erl': 'ERR:', 'erl-dec': 'ERR:'}},
    {'id': 'ext-group-absent', 'group': GRP_DEV, 'rules': ('ber', 'der', 'jer'),
     'kinds': ('erl-enc', 'erl-dec'),
     'match': _extgroup_mand,
     'check': _erl_err('asn1_NOVALUE', 'mandatory_component_missing'),
     'reason': 'X.680 25.13: "The value corresponding to an "ExtensionAdditionGroup" '
               '(all components together) is optional. However, if such a value is '
               'present, then the value corresponding to the components within the '
               'bracketed "ComponentTypeList" that are not marked OPTIONAL or '
               'DEFAULT shall be present." Erlang/OTP BER, DER and JER reject an '
               'absent extension addition group with a mandatory component '
               '(asn1_NOVALUE when encoding, mandatory_component_missing when '
               'decoding JER)',
     'example': {'module': 'Dev-Ext-Group-Absent DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n'
                           'S ::= SEQUENCE { a BOOLEAN, ..., [[ g1 INTEGER (0..7), '
                           'g2 BOOLEAN OPTIONAL ]] }\nEND',
                 'type': 'S', 'rule': 'ber', 'value': {'a': True},
                 'py': '30038001ff', 'erl': 'ERR:', 'erl-dec': 'ERR:'}},
]

# Erlang/OTP limitation: erlc failures, as (module, rule, error pattern, reason, example)
KNOWN_ERLC_FAILURES = [
    {'id': 'uper-single-char', 'group': GRP_LIM, 'module': 'Xc-Str1', 'rule': 'uper',
     'pattern': 'bit type {unit,0} undefined',
     'reason': 'erlc -buper generates Erlang code that does not compile for a '
               'string with a single character permitted alphabet, whose '
               'characters are encoded with 0 bit (X.691 30.5.2)',
     'example': {'module': 'Lim-Uper-Char1 DEFINITIONS AUTOMATIC TAGS ::= BEGIN\n'
                           'S ::= SEQUENCE { a IA5String (FROM ("z")) }\nEND',
                 'type': 'S', 'rule': 'uper', 'value': {'a': 'zz'},
                 'py': '02', 'erl': 'ERR:erlc', 'erl-dec': 'ERR:erlc'}},
]


#------------------------------------------------------------------------------#
# random values
#------------------------------------------------------------------------------#

MAX_ITEMS   = 3
MAX_CHARS   = 8
MAX_DEPTH   = 10
PROB_OPT    = 0.5
PROB_EXT    = 0.25
PROB_DEF    = 0.3
PROB_LARGE  = 0.05
LARGE_SIZES = (16383, 16384, 16385, 32768, 65536, 65537, 70000)

ALPHA = {
    STR_NUM  : '0123456789 ',
    STR_PRINT: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 \'()+,-./:=?',
    STR_IA5  : ''.join(map(chr, range(0, 128))),
    STR_VIS  : ''.join(map(chr, range(32, 127))),
    STR_UTF8 : 'abcXYZ019 éç中€\U0001f600',
    STR_BMP  : 'abcXYZ019 éç中€',
    STR_UNIV : 'abcXYZ019 é中\U0001f600',
}


class Skip(Exception):
    pass


def _root_bounds(const, dlb, dub):
    if const is None:
        return dlb, dub
    lb = dlb if const.lb is None else const.lb
    ub = dub if const.ub is None else const.ub
    return lb, ub


def _size(Obj, rng, cap, allow_large=False):
    lb, ub = _root_bounds(Obj._const_sz, 0, None)
    if allow_large and ub is None and rng.random() < PROB_LARGE:
        return max(lb, rng.choice(LARGE_SIZES))
    hi = lb + cap if ub is None else min(ub, lb + cap)
    return rng.randint(lb, hi)


def _int_val(Obj, rng):
    if Obj._const_val is None or not Obj._const_val.root:
        return rng.choice((0, 1, -1, 127, 128, -128, -129, 255, 256, 65535, 65536,
                           rng.randint(-(1<<40), 1<<40), rng.randint(-1000, 1000)))
    r = rng.choice(Obj._const_val.root)
    if isinstance(r, int):
        return r
    lb = -(1<<40) if r.lb is None else r.lb
    ub = lb + (1<<40) if r.ub is None else r.ub
    return rng.choice((lb, ub, rng.randint(lb, ub)))


def _alphabet(Obj):
    if Obj._const_alpha is not None and Obj._const_alpha.root:
        chars = []
        for r in Obj._const_alpha.root:
            if isinstance(r, ASN1RangeStr):
                chars.extend(map(chr, range(ord(r.lb), ord(r.ub)+1)))
            else:
                chars.extend(r)
        return ''.join(chars)
    for cls, chars in ALPHA.items():
        if isinstance(Obj, cls):
            return chars
    raise Skip('unsupported string type %s' % Obj.TYPE)


def _real_val(rng):
    if rng.random() < 0.5:
        return (rng.randint(-(1<<52), 1<<52) or 1, 2, rng.randint(-1000, 1000))
    else:
        return (rng.randint(-10**12, 10**12) or 1, 10, rng.randint(-30, 30))


def _table_row(Obj, rng):
    # pick a row of the object set constraining the SEQUENCE Obj
    for Comp in Obj._cont.values():
        if Comp._const_tab is not None and Comp._const_tab_at is None:
            deps = [C for C in Obj._cont.values() if C._const_tab_at == ('..', Comp._name)]
            rows = [r for r in Comp._const_tab._val.root
                    if all(C._const_tab_id in r for C in deps)]
            if rows:
                return Comp._name, rng.choice(rows)
    return None


def _seq_val(Obj, rng, depth):
    tab = _table_row(Obj, rng)
    val = {}
    for name in Obj._root:
        Comp = Obj._cont[name]
        if name in Obj._root_opt and rng.random() >= PROB_OPT:
            continue
        if Comp._def is not None and rng.random() < PROB_DEF:
            val[name] = Comp._def
        elif tab and Comp._const_tab is not None and Comp._const_tab_at is None:
            val[name] = tab[1][Comp._const_tab_id]
        elif tab and Comp._const_tab_at == ('..', tab[0]):
            if isinstance(Comp, OPEN):
                T = tab[1][Comp._const_tab_id]
                ident = T._typeref.called[1] if T._typeref else T.TYPE
                val[name] = (ident, gen_val(T, rng, depth+1))
            else:
                val[name] = tab[1][Comp._const_tab_id]
        else:
            val[name] = gen_val(Comp, rng, depth+1)
    if Obj._ext and rng.random() < 2*PROB_EXT:
        ext_opt = set(n for n in Obj._ext if Obj._cont[n]._opt or \
                                 Obj._cont[n]._def is not None)
        # extension groups must be present or absent as a whole for their
        # mandatory components
        for grp in _ext_groups(Obj):
            if rng.random() < PROB_EXT * 2:
                try:
                    for name in grp:
                        if name in ext_opt and rng.random() >= PROB_OPT:
                            continue
                        val[name] = gen_val(Obj._cont[name], rng, depth+1)
                except Skip:
                    for name in grp:
                        val.pop(name, None)
    return val


def _ext_groups(Obj):
    # list of extension additions, as lists of component names (one per group)
    grps, done = [], set()
    for name in Obj._ext:
        if name in done:
            continue
        grp = None
        if getattr(Obj, '_ext_group', None) and name in Obj._ext_ident:
            grp = list(Obj._ext_group_obj[Obj._ext_ident[name]]._cont.keys())
        if grp is None:
            grp = [name]
        done.update(grp)
        grps.append(grp)
    return grps


def _str_val(Obj, rng, depth):
    if Obj._const_cont is not None:
        C = Obj._const_cont
        ident = C._typeref.called[1] if C._typeref else C.TYPE
        return (ident, gen_val(C, rng, depth+1))
    return None


def gen_val(Obj, rng, depth=0):
    if depth > MAX_DEPTH:
        raise Skip('too deep')
    if isinstance(Obj, CHOICE):
        names = list(Obj._root)
        if Obj._ext and rng.random() < PROB_EXT:
            names = list(Obj._ext)
        rng.shuffle(names)
        for name in names:
            try:
                return (name, gen_val(Obj._cont[name], rng, depth+1))
            except Skip:
                if depth > MAX_DEPTH // 2:
                    continue
                raise
        raise Skip('no CHOICE alternative')
    elif isinstance(Obj, (SEQ, SET)):
        return _seq_val(Obj, rng, depth)
    elif isinstance(Obj, (SEQ_OF, SET_OF)):
        if depth > MAX_DEPTH // 2:
            n = _root_bounds(Obj._const_sz, 0, None)[0]
        else:
            n = _size(Obj, rng, MAX_ITEMS, allow_large=depth <= 1 and isinstance(
                  Obj._cont, (INT, BOOL, NULL)))
        return [gen_val(Obj._cont, rng, depth+1) for i in range(n)]
    elif isinstance(Obj, BOOL):
        return rng.random() < 0.5
    elif isinstance(Obj, NULL):
        return 0
    elif isinstance(Obj, INT):
        return _int_val(Obj, rng)
    elif isinstance(Obj, ENUM):
        return rng.choice(list(Obj._root) + list(Obj._ext or ()))
    elif isinstance(Obj, REAL):
        return _real_val(rng)
    elif isinstance(Obj, OID):
        return tuple([rng.randint(0, 2), rng.randint(0, 39)] + \
                     [rng.choice((0, 1, 127, 128, 16384, rng.randint(0, 1<<35))) \
                      for i in range(rng.randint(0, 4))])
    elif isinstance(Obj, BIT_STR):
        v = _str_val(Obj, rng, depth)
        if v is not None:
            return v
        bl = _size(Obj, rng, 8*MAX_CHARS, allow_large=depth <= 1)
        return (rng.getrandbits(bl) if bl else 0, bl)
    elif isinstance(Obj, OCT_STR):
        v = _str_val(Obj, rng, depth)
        if v is not None:
            return v
        return bytes(rng.getrandbits(8) for i in range(_size(Obj, rng, MAX_CHARS,
                     allow_large=depth <= 1)))
    elif isinstance(Obj, _String):
        alpha = _alphabet(Obj)
        n = _size(Obj, rng, MAX_CHARS, allow_large=depth <= 1)
        return ''.join(rng.choice(alpha) for i in range(n))
    else:
        raise Skip('unsupported type %s' % Obj.TYPE)


#------------------------------------------------------------------------------#
# pycrate value -> Erlang term (SEQUENCE / SET as records)
#------------------------------------------------------------------------------#

def erl_atom(s):
    return "'%s'" % s.replace('\\', '\\\\').replace("'", "\\'")


def erl_binary(b):
    return '<<%s>>' % ','.join(map(str, b))


def _prefix(Obj, prefix, ident):
    # Erlang record name prefix of a component: its type name when it
    # references a type, the enclosing prefix and its identifier otherwise
    if isinstance(Obj._typeref, ASN1RefType):
        return Obj._typeref.called[1]
    return '%s_%s' % (prefix, ident)


def top_prefix(Obj):
    if isinstance(Obj._typeref, ASN1RefType):
        return Obj._typeref.called[1]
    return Obj._name


def to_erl(Obj, val, recs, prefix):
    """converts the pycrate value val of Obj to an Erlang term text, SEQUENCE
    and SET being records whose fields are given in recs
    """
    if isinstance(Obj, CHOICE):
        C = Obj._cont[val[0]]
        return '{%s,%s}' % (erl_atom(val[0]), to_erl(C, val[1], recs,
                                                     _prefix(C, prefix, val[0])))
    elif isinstance(Obj, (SEQ, SET)):
        if prefix not in recs:
            raise Skip('no Erlang record %s' % prefix)
        fields = []
        for f in recs[prefix]:
            if f in val:
                C = Obj._cont[f]
                fields.append(to_erl(C, val[f], recs, _prefix(C, prefix, f)))
            elif f in Obj._cont and Obj._cont[f]._def is not None:
                fields.append('asn1_DEFAULT')
            else:
                fields.append('asn1_NOVALUE')
        return '{%s}' % ','.join([erl_atom(prefix)] + fields)
    elif isinstance(Obj, (SEQ_OF, SET_OF)):
        p = _prefix(Obj._cont, prefix, 'SEQOF' if isinstance(Obj, SEQ_OF) else 'SETOF')
        return '[%s]' % ','.join(to_erl(Obj._cont, v, recs, p) for v in val)
    elif isinstance(Obj, BOOL):
        return 'true' if val else 'false'
    elif isinstance(Obj, NULL):
        return "'NULL'"
    elif isinstance(Obj, INT):
        return str(val)
    elif isinstance(Obj, ENUM):
        return erl_atom(val)
    elif isinstance(Obj, REAL):
        return '{%i,%i,%i}' % val
    elif isinstance(Obj, OID):
        return '{%s}' % ','.join(map(str, val))
    elif isinstance(Obj, OPEN):
        T = Obj._get_val_obj(val[0])
        if not isinstance(T._typeref, ASN1RefType):
            raise Skip('open type value of an unnamed type')
        return to_erl(T, val[1], recs, T._typeref.called[1])
    elif isinstance(Obj, (BIT_STR, OCT_STR)):
        if isinstance(val, tuple) and isinstance(val[0], str):
            # CONTAINING: encoded by the Erlang driver with the contained type
            C = Obj._const_cont
            if not isinstance(C._typeref, ASN1RefType):
                raise Skip('CONTAINING a non-referenced type')
            return "{'$contain',%s,%s}" % (erl_atom(C._typeref.called[1]),
                    to_erl(C, val[1], recs, C._typeref.called[1]))
        if isinstance(Obj, OCT_STR):
            return erl_binary(val)
        v, bl = val
        r = bl % 8
        octs = ','.join(map(str, (v >> r).to_bytes(bl // 8, 'big')))
        if not r:
            return '<<%s>>' % octs
        return '<<%s%i:%i>>' % (octs + ',' if octs else '', v & ((1<<r)-1), r)
    elif isinstance(Obj, STR_UTF8):
        return erl_binary(val.encode('utf-8'))
    elif isinstance(Obj, (STR_BMP, STR_UNIV)):
        # characters beyond 255 as X.680 Quadruple {Group, Plane, Row, Cell}
        return '[%s]' % ','.join(str(ord(c)) if ord(c) < 256 else \
               '{%i,%i,%i,%i}' % (ord(c)>>24, (ord(c)>>16)&255, (ord(c)>>8)&255, ord(c)&255) \
               for c in val)
    elif isinstance(Obj, _String):
        return '[%s]' % ','.join(str(ord(c)) for c in val)
    raise Skip('no Erlang term for %s' % Obj.TYPE)


def parse_hrl(path):
    # returns {record name: [field names]} from an erlc generated .hrl
    recs = {}
    with open(path) as fd:
        txt = fd.read()
    for m in re.finditer(r"-record\('([^']+)',\s*\{(.*?)\}\)\.", txt, re.S):
        fields = []
        for line in m.group(2).splitlines():
            line = line.strip()
            if not line or line.startswith('%'):
                continue
            f = line.split('=')[0].strip().rstrip(',').strip()
            if f.startswith("'"):
                f = f[1:-1]
            fields.append(f)
        recs[m.group(1)] = fields
    return recs


ERL_DRIVER = r'''
-module(xc_driver).
-export([run/1]).

run([Mod0, In, Out]) ->
    Mod = list_to_atom(Mod0),
    {ok, Items} = file:consult(In),
    {ok, F} = file:open(Out, [write]),
    lists:foreach(fun({Idx, Type, Term, PyBin}) ->
        Enc = try
                  {ok, B} = Mod:encode(Type, contain(Mod, Term)),
                  hex(B)
              catch C:E -> err(C, E) end,
        Dec = try
                  {ok, T2} = Mod:decode(Type, PyBin),
                  {ok, B2} = Mod:encode(Type, T2),
                  hex(B2)
              catch C2:E2 -> err(C2, E2) end,
        io:format(F, "~p|~s|~s~n", [Idx, Enc, Dec])
    end, Items),
    file:close(F),
    halt(0).

contain(Mod, {'$contain', Type, Term}) ->
    {ok, B} = Mod:encode(Type, contain(Mod, Term)),
    B;
contain(Mod, T) when is_list(T) ->
    [contain(Mod, V) || V <- T];
contain(Mod, T) when is_tuple(T), tuple_size(T) > 0, is_atom(element(1, T)) ->
    list_to_tuple([element(1, T) | [contain(Mod, V) || V <- tl(tuple_to_list(T))]]);
contain(_Mod, T) -> T.

hex(B) when is_binary(B) -> binary_to_list(binary:encode_hex(B));
hex(_) -> "ERR:not-binary".

err(C, E) ->
    S = lists:flatten(io_lib:format("~p:~P", [C, E, 12])),
    "ERR:" ++ [case X of $| -> $/; $\n -> $\s; _ -> X end || X <- S].
'''


#------------------------------------------------------------------------------#
# compilation
#------------------------------------------------------------------------------#

def compile_py(name, text, tmp):
    from pycrate_asn1c.asnproc import GLOBAL as GLOBAL_C, compile_text, \
        generate_modules, PycrateGenerator
    GLOBAL_C.clear()
    compile_text(text)
    path = os.path.join(tmp, 'xc_%s.py' % name.replace('-', '_'))
    generate_modules(PycrateGenerator, path)
    spec = importlib.util.spec_from_file_location('xc_%s' % name.replace('-', '_'), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return getattr(mod, name.replace('-', '_'))


def compile_erl(erl_bin, name, asn_files, rule, tmp):
    out = tempfile.mkdtemp(prefix='%s-%s.' % (name, rule), dir=tmp)
    if len(asn_files) > 1:
        src = os.path.join(out, '%s.set.asn' % name)
        with open(src, 'w') as fd:
            fd.write('\n'.join(asn_files) + '\n')
    else:
        src = asn_files[0]
    r = subprocess.run([os.path.join(erl_bin, 'erlc'), '-b' + rule,
                        '+noobj', '-o', out, src],
                       capture_output=True, text=True, cwd=out)
    if r.returncode != 0:
        raise RuntimeError('erlc -b%s %s failed:\n%s%s' % (rule, name, r.stdout, r.stderr))
    erls = [f for f in os.listdir(out) if f.endswith('.erl')]
    r = subprocess.run([os.path.join(erl_bin, 'erlc'), '-o', out] + \
                       [os.path.join(out, f) for f in erls],
                       capture_output=True, text=True, cwd=out)
    if r.returncode != 0:
        raise RuntimeError('erlc %s failed:\n%s%s' % (erls, r.stdout, r.stderr))
    return out, os.path.splitext(erls[0])[0] if len(erls) == 1 else \
                os.path.splitext([f for f in erls if f.startswith(name)][0])[0]


def run_erl(erl_bin, drv_dir, mod_dir, mod_name, items, tmp):
    fin = os.path.join(mod_dir, 'xc_in.txt')
    fout = os.path.join(mod_dir, 'xc_out.txt')
    with open(fin, 'w') as fd:
        for (idx, typ, term, pybin) in items:
            fd.write('{%i,%s,%s,%s}.\n' % (idx, erl_atom(typ), term, erl_binary(pybin)))
    env = dict(os.environ, ERL_CRASH_DUMP_SECONDS='0')
    r = subprocess.run([os.path.join(erl_bin, 'erl'), '-noshell', '-pa', drv_dir,
                        '-pa', mod_dir, '-run', 'xc_driver', 'run', mod_name, fin, fout],
                       capture_output=True, text=True, env=env, cwd=mod_dir)
    if r.returncode != 0:
        raise RuntimeError('erl failed:\n%s%s' % (r.stdout, r.stderr[-4000:]))
    res = {}
    with open(fout, encoding='latin-1') as fd:
        for line in fd:
            idx, enc, dec = line.rstrip('\n').split('|', 2)
            res[int(idx)] = (enc, dec)
    return res


def setup_erl(erl_bin, tmp):
    # compiles the Erlang driver, returns its directory
    drv_dir = os.path.join(tmp, 'driver')
    os.mkdir(drv_dir)
    with open(os.path.join(drv_dir, 'xc_driver.erl'), 'w') as fd:
        fd.write(ERL_DRIVER)
    subprocess.run([os.path.join(erl_bin, 'erlc'), '-o', drv_dir,
                    os.path.join(drv_dir, 'xc_driver.erl')], check=True)
    return drv_dir


def run_one(erl_bin, drv_dir, tmp, name, text, rule, tname, val):
    """encodes the value val of type tname of the ASN.1 module text with pycrate
    and with Erlang, and decodes pycrate's encoding with Erlang;
    returns (pycrate encoding, Erlang encoding, Erlang re-encoding of the value
    decoded from pycrate's encoding), each as an hex string or an 'ERR:' string
    """
    Mod = compile_py(name, text, tmp)
    Obj = getattr(Mod, tname.replace('-', '_'))
    asn = os.path.join(tmp, '%s.asn' % name)
    with open(asn, 'w') as fd:
        fd.write(text)
    enc_m = PY_CODEC[rule][0]
    Obj.set_val(copy.deepcopy(val))
    pybin = getattr(Obj, enc_m)()
    if rule == 'jer':
        pybin = pybin.encode('utf-8')
    try:
        mod_dir, mod_name = compile_erl(erl_bin, name, [asn], rule, tmp)
    except RuntimeError as err:
        return pybin.hex(), 'ERR:erlc: ' + ' '.join(str(err).split())[:300], 'ERR:erlc'
    recs = {}
    for f in os.listdir(mod_dir):
        if f.endswith('.hrl'):
            recs.update(parse_hrl(os.path.join(mod_dir, f)))
    term = to_erl(Obj, val, recs, top_prefix(Obj))
    res = run_erl(erl_bin, drv_dir, mod_dir, mod_name, [(0, Obj._name, term, pybin)], tmp)
    enc, dec = res[0]
    return pybin.hex(), enc.lower() if not enc.startswith('ERR:') else enc, \
           dec.lower() if not dec.startswith('ERR:') else dec


#------------------------------------------------------------------------------#
# comparison
#------------------------------------------------------------------------------#

def _bytes_of(hexstr):
    if hexstr.startswith('ERR:'):
        return None
    return bytes.fromhex(hexstr)


def _same(rule, a, b):
    if a is None or b is None:
        return False
    if rule == 'jer':
        try:
            return json.loads(a) == json.loads(b)
        except Exception:
            return a == b
    return a == b


def _has(Obj, val, test):
    if test(Obj, val):
        return True
    if isinstance(Obj, (SEQ, SET)) and isinstance(val, dict):
        return any(_has(Obj._cont[k], v, test) for k, v in val.items() if k in Obj._cont)
    elif isinstance(Obj, CHOICE) and isinstance(val, tuple):
        return _has(Obj._cont[val[0]], val[1], test)
    elif isinstance(Obj, (SEQ_OF, SET_OF)) and isinstance(val, list):
        return any(_has(Obj._cont, v, test) for v in val)
    elif isinstance(Obj, (BIT_STR, OCT_STR)) and isinstance(val, tuple) \
    and isinstance(val[0], str) and Obj._const_cont is not None:
        return _has(Obj._const_cont, val[1], test)
    elif isinstance(Obj, OPEN) and isinstance(val, tuple):
        try:
            return _has(Obj._get_val_obj(val[0]), val[1], test)
        except Exception:
            return False
    return False


def classify(ctx):
    # returns the id of the allowed difference explaining the mismatch, or None
    for ent in ALLOWED_DIFFS:
        if ctx['rule'] in ent['rules'] and ctx['kind'] in ent['kinds'] \
        and _has(ctx['Obj'], ctx['val'], ent['match']) \
        and ('check' not in ent or ent['check'](ctx)):
            return ent['id']
    return None


def known_erlc_failure(name, rule, err):
    for ent in KNOWN_ERLC_FAILURES:
        if ent['module'] == name and ent['rule'] == rule and ent['pattern'] in err:
            return ent['id']
    return None


def check_module(args, erl_bin, drv_dir, name, Mod, asn_files, rules, types, tmp, report):
    rng = random.Random('%s-%s' % (args.seed, name))
    # generate values once
    vals = []
    for tname in types:
        Obj = getattr(Mod, tname.replace('-', '_'), None)
        if Obj is None or Obj._param:
            continue
        for i in range(args.num):
            try:
                v = gen_val(Obj, rng)
            except Skip:
                continue
            except Exception as err:
                report['gen_err'].append((name, tname, repr(err)))
                continue
            vals.append((tname, Obj, v))
    for rule in rules:
        if args.rule and rule not in args.rule:
            continue
        try:
            mod_dir, mod_name = compile_erl(erl_bin, name, asn_files, rule, tmp)
        except RuntimeError as err:
            err = ' '.join(str(err).split())
            known = known_erlc_failure(name, rule, err)
            report['skip' if known else 'erlc_err'].append((name, rule, known, err[:400]))
            continue
        recs = {}
        for f in os.listdir(mod_dir):
            if f.endswith('.hrl'):
                recs.update(parse_hrl(os.path.join(mod_dir, f)))
        enc_m, dec_m = PY_CODEC[rule]
        items, kept = [], {}
        for idx, (tname, Obj, v) in enumerate(vals):
            try:
                term = to_erl(Obj, v, recs, top_prefix(Obj))
            except Skip:
                continue
            try:
                # the runtime may remove DEFAULT values from the dict it is given
                Obj.set_val(copy.deepcopy(v))
                pybin = getattr(Obj, enc_m)()
                if rule == 'jer':
                    pybin = pybin.encode('utf-8')
            except Exception as err:
                report['py_enc_err'].append((name, rule, tname, repr(err)[:200], v))
                continue
            items.append((idx, Obj._name, term, pybin))
            kept[idx] = (tname, Obj, v, pybin)
        if not items:
            continue
        res = run_erl(erl_bin, drv_dir, mod_dir, mod_name, items, tmp)
        for idx, (tname, Obj, v, pybin) in kept.items():
            report['count'] += 1
            enc, dec = res[idx]
            erlbin = _bytes_of(enc)
            problems = []
            if erlbin is None:
                problems.append(('erl-enc', enc[:300]))
            elif rule != 'jer' and not _same(rule, erlbin, pybin):
                # JER encodings are not canonical (X.697 has no canonical
                # variant), they are only checked through cross decoding
                problems.append(('enc', 'py=%s erl=%s' % (pybin.hex(), erlbin.hex())))
            erl_re = _bytes_of(dec)
            if erl_re is None:
                problems.append(('erl-dec', dec[:300]))
            elif not _same(rule, erl_re, pybin if erlbin is None else erlbin):
                # Erlang decodes pycrate's encoding into another value
                problems.append(('erl-dec', 'erl re-encoding %s' % erl_re.hex()))
            py_re = None
            if erlbin is not None:
                try:
                    buf = erlbin.decode('utf-8') if rule == 'jer' else erlbin
                    getattr(Obj, dec_m)(buf)
                    py_re = getattr(Obj, enc_m)()
                    if rule == 'jer':
                        py_re = py_re.encode('utf-8')
                    # pycrate decodes Erlang's encoding into another value
                    if not _same(rule, py_re, pybin):
                        problems.append(('py-dec', 'py re-encoding %s' % py_re.hex()))
                except Exception as err:
                    py_re = None
                    problems.append(('py-dec', repr(err)[:300]))
            ctx = {'Obj': Obj, 'val': v, 'rule': rule, 'py': pybin, 'erl': erlbin,
                   'erl_re': erl_re, 'py_re': py_re}
            excused = set()
            for kind, info in problems:
                ctx['kind'], ctx['info'] = kind, info
                tag = classify(ctx)
                ent = (name, rule, tname, kind, info, v, tag)
                if tag:
                    report['allowed'].append(ent)
                    excused.add(tag)
                else:
                    report['mismatch'].append(ent)
            if excused:
                report['excused'] += 1
                for tag in excused:
                    report['excused_by'][tag] = report['excused_by'].get(tag, 0) + 1


def _match_hex(expected, got):
    if expected.startswith('ERR:'):
        return got.startswith(expected)
    return got == expected


def self_test(erl_bin, drv_dir, tmp):
    # runs the minimal example of each known deviation and limitation, and
    # checks that pycrate and Erlang/OTP still give the documented results
    fails = 0
    for ent in ALLOWED_DIFFS + KNOWN_ERLC_FAILURES:
        ex = ent.get('example')
        if ex is None:
            continue
        name = ex['module'].split()[0]
        try:
            py, erl, erl_dec = run_one(erl_bin, drv_dir, tmp, name, ex['module'],
                                       ex['rule'], ex['type'], ex['value'])
        except Exception as err:
            py, erl, erl_dec = 'ERR:%r' % err, '', ''
        ok = py == ex['py'] and _match_hex(ex['erl'], erl) and \
             _match_hex(ex['erl-dec'], erl_dec)
        # Erlang must still differ from pycrate, otherwise the entry is obsolete
        ok = ok and (erl != py or erl_dec != py)
        print('%s %s [%s] %s -b%s: pycrate %s, Erlang %s, Erlang re-encoding %s' % (
              'OK  ' if ok else 'FAIL', ent['id'], ent['group'], name, ex['rule'],
              py, erl[:80], erl_dec[:80]))
        if not ok:
            print('     expected: pycrate %s, Erlang %s, Erlang re-encoding %s' % (
                  ex['py'], ex['erl'], ex['erl-dec']))
            fails += 1
    print('work directory: %s' % tmp)
    return 1 if fails else 0


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('-n', '--num', type=int, default=20, help='random values per type')
    p.add_argument('-s', '--seed', default='0', help='random seed')
    p.add_argument('-m', '--module', action='append', help='only check this module')
    p.add_argument('-r', '--rule', action='append', choices=RULES, help='only this rule')
    p.add_argument('--no-bundled', action='store_true', help='skip bundled specs')
    p.add_argument('--erl-bin', help='directory of erl and erlc')
    p.add_argument('--tmp-dir', help='parent directory of the work directory')
    p.add_argument('-v', '--verbose', action='store_true', help='print allowed differences')
    p.add_argument('--self-test', action='store_true',
                   help='check that Erlang/OTP still behaves as documented for each '
                        'known deviation and limitation')
    args = p.parse_args()
    #
    erlc = shutil.which('erlc', path=args.erl_bin) if args.erl_bin else \
           (shutil.which('erlc') or shutil.which('erlc', path='/home/linuxbrew/.linuxbrew/bin'))
    if not erlc:
        print('SKIP: erlc (Erlang/OTP) not found')
        return 0
    erl_bin = os.path.dirname(erlc)
    tmp = tempfile.mkdtemp(prefix='pycrate-erl-xc.', dir=args.tmp_dir)
    drv_dir = setup_erl(erl_bin, tmp)
    if args.self_test:
        return self_test(erl_bin, drv_dir, tmp)
    report = {'count': 0, 'mismatch': [], 'allowed': [], 'skip': [], 'erlc_err': [],
              'gen_err': [], 'py_enc_err': [], 'excused': 0, 'excused_by': {}}
    #
    for name, text in CORPUS.items():
        if args.module and name not in args.module:
            continue
        asn = os.path.join(tmp, '%s.asn' % name)
        with open(asn, 'w') as fd:
            fd.write(text)
        Mod = compile_py(name, text, tmp)
        check_module(args, erl_bin, drv_dir, name, Mod, [asn], RULES, Mod._type_, tmp, report)
    if not args.no_bundled:
        asndir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              'pycrate_asn1dir')
        for name, (pymod, pycls, files, rules, types) in BUNDLED.items():
            if args.module and name not in args.module:
                continue
            Mod = getattr(importlib.import_module('pycrate_asn1dir.' + pymod), pycls)
            check_module(args, erl_bin, drv_dir, name, Mod,
                         [os.path.join(asndir, f) for f in files], rules, types, tmp, report)
    #
    print('%i encodings checked, %i unexpected mismatches, %i allowed differences '\
          'in %i encodings' % (report['count'], len(report['mismatch']),
                               len(report['allowed']), report['excused']))
    for ent in ALLOWED_DIFFS:
        if ent['id'] in report['excused_by']:
            print('EXCUSED[%s] %i encodings, %i differences' % (
                  ent['id'], report['excused_by'][ent['id']],
                  len([a for a in report['allowed'] if a[6] == ent['id']])))
    for (name, rule, known, err) in report['skip']:
        print('SKIP[%s] %s -b%s: %s' % (known, name, rule, err))
    for (name, rule, known, err) in report['erlc_err']:
        print('ERLC ERROR %s -b%s: %s' % (name, rule, err))
    for ent in report['gen_err']:
        print('GEN ERROR %s.%s: %s' % ent)
    for (name, rule, tname, err, v) in report['py_enc_err']:
        print('PY ENC ERROR %s.%s %s: %s\n    value: %r' % (name, tname, rule, err, v))
    for (name, rule, tname, kind, info, v, tag) in report['mismatch']:
        print('MISMATCH %s.%s %s %s: %s\n    value: %r' % (name, tname, rule, kind, info,
              v if len(repr(v)) < 600 else repr(v)[:600]))
    if args.verbose:
        for (name, rule, tname, kind, info, v, tag) in report['allowed']:
            print('ALLOWED[%s] %s.%s %s %s: %s\n    value: %r' % (tag, name, tname, rule,
                  kind, info[:300], v if len(repr(v)) < 300 else repr(v)[:300]))
    print('work directory: %s' % tmp)
    return 1 if report['mismatch'] or report['erlc_err'] or report['gen_err'] \
                or report['py_enc_err'] else 0


if __name__ == '__main__':
    sys.exit(main())
