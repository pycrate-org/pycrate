# -*- coding: UTF-8 -*-
#/**
# * Software Name : pycrate
# * Version : 0.4
# *
# * Copyright 2026. Gabriel Ferreira
# *
# * This library is free software; you can redistribute it and/or
# * modify it under the terms of the GNU Lesser General Public
# * License as published by the Free Software Foundation; either
# * version 2.1 of the License, or (at your option) any later version.
# *
# *--------------------------------------------------------
# * File Name : test/test_xchk_asn1c.py
# * Created : 2026-12-08
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""Cross-check against the test data and the sample PDUs of asn1c.

This is NOT ground truth: the data come with another implementation, which
they are meant to test. They are hand-written (data-62, data-126) or of
undocumented origin (samples).

Source  : https://github.com/vlm/asn1c
          commit 8a274c3f99761f249b6c205e1c89be1b1cb7c669 (2026-06-27)
          - tests/tests-c-compiler/data-62/*.ber with the module
            tests/tests-asn1c-compiler/62-any-OK.asn1: BER encodings, the
            ones named -B being intentionally broken
          - tests/tests-c-compiler/data-126/*.in and *.out with the module
            tests/tests-asn1c-compiler/126-per-extensions-OK.asn1: values in
            XER and their unaligned PER encoding, the ones named -P being
            encodings which must fail to decode
          - examples/sample.source.*/sample-*: encoded PDUs, for the ones
            with a module bundled in pycrate_asn1dir
Licence : BSD 2-Clause

    Copyright (c) 2003-2017  Lev Walkin <vlm@lionet.info> and contributors.
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions
    are met:
    1. Redistributions of source code must retain the above copyright
       notice, this list of conditions and the following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright
       notice, this list of conditions and the following disclaimer in the
       documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
    ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
    IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
    ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
    FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
    DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
    OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
    HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
    LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
    OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
    SUCH DAMAGE.

The differences with asn1c are listed, with their justification, in
ASN1C_DATA_62_REJECTED, ASN1C_DATA_126_ACCEPTED and ASN1C_DATA_126_UNDEFINED.
"""

import logging
import unittest
import xml.etree.ElementTree as ET

from test.test_asn1rt import _compile_inline


#------------------------------------------------------------------------------#
# data-62: BER
#------------------------------------------------------------------------------#

_ASN1C_MOD_62 = '''ModuleTestANYSyntax
    { iso org(3) dod(6) internet(1) private(4) enterprise(1)
        spelio(9363) software(1) asn1c(5) test(1) 62 }
    DEFINITIONS IMPLICIT TAGS ::=
BEGIN

    T ::= CHOICE {
        s1 T1-ext,
        s2 T2,
        s3 T3,
        s4 T4
    }

    T1-ext ::= SEQUENCE {
        i    INTEGER OPTIONAL,
        any    [1] ANY,    -- Converted into [1] EXPLICIT ANY
        ...
    }

    T2 ::= [16] SEQUENCE {
        m1  [0] NumericString,
        m2  [1] BOOLEAN,
        m3  [3] SEQUENCE OF NumericString,
        o4  [4] BOOLEAN OPTIONAL,
        o5  [5] BOOLEAN OPTIONAL,
        o6  [6] BOOLEAN OPTIONAL
    }

    T3 ::= SET {
        m1  [0] NumericString,
        m2  [1] BOOLEAN
    }

    T4 ::= [53] CHOICE {
        m1  [1] IMPLICIT OCTET STRING
    }

END'''

# file name suffix, according to the README of data-62:
# -B: "The file is intentionally broken"
# -D: "Reconstructing should yield different data"
# -L: "Extensions are present"
ASN1C_DATA_62 = (
    ('01',   '300b020105a106130474657374'),
    ('02-B', '300a020105a106130474657374'),
    ('03-B', '3009020105a106130474657374'),
    ('04-B', '3008020105a106130474657374'),
    ('05-B', '3007020105a106130474657374'),
    ('06-B', '3006020105a106130474657374'),
    ('07-B', '300c020105a106130474657374'),
    ('08-L', '300d020105a1061304746573740500'),
    ('09-L', '3022020105a10613047465737405000101ffa10ce180bf7b05b70313017a0000'
             'e1800000'),
    ('10',   '3007a1057f7b800000'),
    ('11',   '300aa108a1800000a1800000'),
    ('12-B', '3006a102a180'),
    ('13-B', '3008a106e1800000e280'),
    ('14',   '300ea10ce180e2800000e38000000000'),
    ('15-B', '300ca10ae180e2800000e3800000'),
    ('16',   '300ca10ae1801304746573740000'),
    ('17-B', '300ca10ae180130574657374320000'),
    ('18-B', '300da10be1801304746573740000'),
    ('19-B', '300ca10be1801304746573740000'),
    ('20',   '3009a107e180bf7b000000'),
    ('21-B', '3009a107e180bf7b00b70005000000'),
    ('22',   '300da10be180bf7b04b70205000000'),
    ('23-B', '300da10be180bf7b05b70205000000'),
    ('24-L', '3080a10ee180bf7b05b70313017a000000000000'),
    ('25',   '300ea10ce180bf7b05b70313017a0000'),
    ('26-B', '3080a10ee180bf7b05b70313017a00000000'),
    ('27',   '3002a100'),
    ('28-D', '3004a1800000'),
    ('29-L', '3080020105a1061304746573740500e180e180000000000101ff0000'),
    ('30-L', 'b08080023739810100a30d120b37393032333730303830388401000000'),
    ('31-D', 'b08080023739810100a380120b373930323337303038303800008401000000'),
    ('32',   'bf35058103313233'),
    )


# Encodings which asn1c accepts and pycrate rejects.
# 27 (3002 a100) and 28-D (3004 a180 0000): the explicit tag [1] of the
# component any is empty. X.690 8.14.3: "the contents octets shall be the
# complete base encoding", and there is no value of any type, hence no value
# of ANY, with an encoding of 0 octet. asn1c decodes an ANY of length 0.
ASN1C_DATA_62_REJECTED = ('27', '28-D')

# Encodings which are in DER: decoding and encoding them gives the same bytes.
# The other valid ones use indefinite lengths or hold unknown extensions.
ASN1C_DATA_62_DER = ('01', '08-L', '32')


#------------------------------------------------------------------------------#
# data-126: unaligned PER
#------------------------------------------------------------------------------#

_ASN1C_MOD_126 = '''ModulePERExtensions
    { iso org(3) dod(6) internet (1) private(4) enterprise(1)
        spelio(9363) software(1) asn1c(5) test(1) 126 }
    DEFINITIONS AUTOMATIC TAGS ::=
BEGIN

    PDU ::= SEQUENCE {
        ...,
        str-o    IA5String    OPTIONAL,
        str-m    IA5String,
        singl    Singleton,
        pdu-2    PDU-2    OPTIONAL
    }

    Singleton ::= SEQUENCE {
        opt-z    IA5String DEFAULT "z"
    }

    PDU-2 ::= CHOICE {
        main [3] INTEGER,
        ...,
        ext1 [1] INTEGER,
        ext0 [0] INTEGER
    }

END'''

# file name suffix, according to the README of data-126:
# -C: "Comparison of .out might fail, but decoding succeeds"
# -P: "PER decoding of .out file must fail."
# -X: "Final XER comparison must fail."
ASN1C_DATA_126 = (
    ('01',   '<PDU><str-m></str-m></PDU>',
     '83401000'),
    ('02-P', '<PDU><str-m></str-m></PDU>',
     '8140c00000'),
    ('03-P', '<PDU><str-m></str-m></PDU>',
     '81408000'),
    ('04-P', '<PDU><str-m></str-m></PDU>',
     '8140800000'),
    ('05-P', '<PDU><str-m></str-m></PDU>',
     '81404040'),
    ('06-P', '<PDU><str-m></str-m></PDU>',
     '814000'),
    ('07-P', '<PDU><str-m></str-m></PDU>',
     '814040'),
    ('08-P', '<PDU><str-m></str-m></PDU>',
     '814080'),
    ('09-C', '<PDU><str-m></str-m></PDU>',
     '82402000'),
    ('10-C', '<PDU><str-m></str-m></PDU>',
     '904000008000'),
    ('11-C', '<PDU><str-m></str-m></PDU>',
     '81404000'),
    ('12',   '<PDU><str-m></str-m><singl><opt-z></opt-z></singl></PDU>',
     '83601000280000'),
    ('13',   '<PDU><str-m>a</str-m><singl><opt-z></opt-z></singl></PDU>',
     '8360201c20280000'),
    ('14',   '<PDU><str-m>ab</str-m><singl><opt-z></opt-z></singl></PDU>',
     '8360302c3880280000'),
    ('15',   '<PDU><str-m></str-m><singl><opt-z>z</opt-z></singl></PDU>',
     '836010001000'),
    ('16',   '<PDU><str-m>a</str-m><singl><opt-z>z</opt-z></singl></PDU>',
     '8360201c201000'),
    ('17',   '<PDU><str-m>ab</str-m><singl><opt-z>z</opt-z></singl></PDU>',
     '8360302c38801000'),
    ('18-X', '<PDU><str-m>ab</str-m><singl></singl></PDU>',
     '8360302c38801000'),
    ('19',   '<PDU><str-m>some long string spanning multiple bytes</str-m><singl><opt-z>zzz-zzz-zzz-zzz</opt-z></singl><pdu-2><main>42</main></pdu-2></PDU>',
     '8372428e7bf6e541b37eece839f4e5a776741cf861ddbb4eece836f5d9d34f0d'
     '995062f3d32f30f87faf5e96faf5e96faf5e96faf5e80030095000'),
    ('20',   '<PDU><str-m>some long string spanning multiple bytes</str-m><singl><opt-z>zzz-zzz-zzz-zzz</opt-z></singl><pdu-2><ext0>13</ext0></pdu-2></PDU>',
     '8372428e7bf6e541b37eece839f4e5a776741cf861ddbb4eece836f5d9d34f0d'
     '995062f3d32f30f87faf5e96faf5e96faf5e96faf5e80048002010d0'),
    ('21',   '<PDU><str-m></str-m><singl><opt-z></opt-z></singl><pdu-2><ext0>0</ext0></pdu-2></PDU>',
     '837010002800004800201000'),
    )


# Encoding which asn1c rejects and pycrate accepts.
# 04-P (81 40 80 00 00): the extension addition str-m, an empty IA5String, is
# in an open type field of 2 octets, 00 00, when its complete encoding
# (X.691 11.2.1) is the single octet 00. pycrate does not check that the
# value fills the open type field: this is how the content added by a later
# version of a specification to an extension addition gets ignored, and
# pycrate does not tell apart the types for which this cannot happen.
ASN1C_DATA_126_ACCEPTED = ('04-P', )

# Values for which the encoding is not defined.
# 20 and 21: alternative ext0 of
#   PDU-2 ::= CHOICE { main [3] INTEGER, ..., ext1 [1] INTEGER, ext0 [0] INTEGER }
# X.691 23.2 gives an index "to each NamedType within the
# ExtensionAdditionAlternativesList, starting with 0", noting that "X.680,
# 29.7, requires that each successive extension addition shall have a greater
# tag value than the last added". The module does not comply: asn1c sorts the
# extension additions by tag (ext0 has index 0), pycrate keeps their order in
# the module (ext0 has index 1).
ASN1C_DATA_126_UNDEFINED = ('20', '21')


#------------------------------------------------------------------------------#
# sample PDUs
#------------------------------------------------------------------------------#

# The provenance of the samples is not documented in asn1c. 2 of the UMTS RRC
# samples hold more than a PDU (asn1c decodes them as a stream of PDU):
# only their first PDU is checked.
ASN1C_SAMPLES = {
    'sample.source.TAP3/sample-DataInterChange-1.ber':
        '6182017064795f81440557455246445f813605584c4b4a455f6d053331373037'
        '7f6c19500e32303035303430353039303534375f8167052b303230307f816319'
        '500e32303035303430353039303534375f8167052b303230307f6b19500e3230'
        '3035303430353039303534375f8167052b303230305f814901035f813d010a65'
        '215f8107034555527f50127f6a0f5f6901015f811f01055f680301c5eb5f8174'
        '010366457f816a127f81690e5f816801015f8167052b303230307f813c2b7f81'
        '370a5f813801015f813a01017f81370a5f813801165f813a01017f81370b5f81'
        '3802008e5f813a0104634e6a227f8119007f810a1a7f811c165f813801015f2d'
        '034a77945f8108020db15f3b021c0e6a227f8119007f810a1a7f811c165f8138'
        '01015f2d034aafa05f8108020db65f3b02247d6e006e006e006f397f6519500e'
        '32303035303430343136323435335f8167052b303230307f810519500e323030'
        '35303430353039303035395f8167052b30323030',
    'sample.source.ULP/sample-ULP-PDU-1.per':
        '001d010000800041840420d0181003c05104401360a41f94bc30a841fc',
    'sample.source.ULP/sample-ULP-PDU-2.per':
        '00180a00000000c0',
    'sample.source.RRC/sample-DL-CCCH-Message-2-nopad.per':
        '30f726439d3da24810dd4c3831ea94c9830349d3e284f8ea3000146167c552b1'
        'e68ac2e74f9253e5a94001528a13a7cd49f3d4e00129c709d3e8b4fa6a9000d5'
        '08000617d14afc03e01900048011dc3200010413f7eb658ea5111e001172e539'
        'fc8050a10c108282181438',
    'sample.source.RRC/sample-DL-DCCH-Message-1.per':
        '1580000000c080c0005f40000000',
    'sample.source.RRC/sample-BCCH-BCH-Message-2.per':
        '002e007f56555555555959966aa55522ab5aaa950020',
    'sample.source.LTE-RRC/sample-BCCH-BCH-Message-1.per':
        'a87c00',
    'sample.source.1609.2/sample-Certificate-1.coer':
        '80030080af232618be5e6f5558811876656869636c652d746573742e6578616d'
        '706c652e636f6d5e6f5b0002010a8f1c86000a83010280000c80002201018001'
        '2380038300010102a0810102c06080010280012381800201008101ffc0808082'
        '08c3c070b040c040108033070d0501ce0c0a0806017b00f030d203ea04be0903'
        '808008b2030104020a0d010c0105c0f80bb1460239348d17405c1a845151d406'
        '12002617cf4e6b25097f03f502ad0c6f2f125974700d31a60fd1ef12040e4d82'
        '31ab',
    'sample.source.1609.2/sample-Certificate-2.coer':
        '0003018090e3082da80e64015082089077721d06cb01605e6f5b00030138b473'
        '84004583010380000c80002280003801018001878000818203108dfbbb7a7777'
        '7076747f353e5699050f02020304030b0e68646e656b61e1',
    'sample.source.1609.2/sample-Ieee1609Dot2Data-1.coer':
        '0381004003801000040f0e75fac00008fd27700b921c044001200000076e2d94'
        '867481010100030180da766b0e278fd23d50808000850bb9b20b050b0c0a7400'
        '00000febb9820b050b0c0a045e6f5b000101ac21908400a98301028000718001'
        'bb010200012000012681830c986b1336010f0d060d080709d018b702020b0608'
        '0d0006030e654344c6ba5f80830e0406080c0008000a0a040e0c07080cee0204'
        '0e070103000402090a0206a03c010e0a09020c0d040005008b0aee3803158af2'
        '7733040500030b0e000902060f',
    'sample.source.LDAP3/sample-LDAPMessage-1.ber':
        '3020020101601b020103040c7569643d612c64633d636f6d800870617373776f'
        '7264',
    }


# sample: (module of pycrate_asn1dir, ASN.1 module, type, codec, whole file)
ASN1C_SAMPLES_TYPE = {
    'sample.source.TAP3/sample-DataInterChange-1.ber':
        ('TAP3', 'TAP_0312', 'DataInterChange', 'ber', True),
    'sample.source.ULP/sample-ULP-PDU-1.per':
        ('ULP', 'ULP', 'ULP_PDU', 'uper', True),
    'sample.source.ULP/sample-ULP-PDU-2.per':
        ('ULP', 'ULP', 'ULP_PDU', 'uper', True),
    'sample.source.RRC/sample-DL-CCCH-Message-2-nopad.per':
        ('RRC3G', 'Class_definitions', 'DL_CCCH_Message', 'uper', True),
    'sample.source.RRC/sample-DL-DCCH-Message-1.per':
        ('RRC3G', 'Class_definitions', 'DL_DCCH_Message', 'uper', False),
    'sample.source.RRC/sample-BCCH-BCH-Message-2.per':
        ('RRC3G', 'Class_definitions', 'BCCH_BCH_Message', 'uper', False),
    'sample.source.LTE-RRC/sample-BCCH-BCH-Message-1.per':
        ('RRCLTE', 'EUTRA_RRC_Definitions', 'BCCH_BCH_Message', 'uper', True),
    'sample.source.1609.2/sample-Certificate-1.coer':
        ('ITS_IEEE1609_2', 'Ieee1609Dot2', 'Certificate', 'coer', True),
    'sample.source.1609.2/sample-Certificate-2.coer':
        ('ITS_IEEE1609_2', 'Ieee1609Dot2', 'Certificate', 'coer', True),
    'sample.source.1609.2/sample-Ieee1609Dot2Data-1.coer':
        ('ITS_IEEE1609_2', 'Ieee1609Dot2', 'Ieee1609Dot2Data', 'coer', True),
    'sample.source.LDAP3/sample-LDAPMessage-1.ber':
        ('LDAP', 'Lightweight_Directory_Access_Protocol_V3', 'LDAPMessage', 'ber', True),
    }


def _xer_to_val(elt):
    # XER of ModulePERExtensions.PDU
    val = {}
    for comp in elt:
        if comp.tag in ('str-o', 'str-m'):
            val[comp.tag] = comp.text or ''
        elif comp.tag == 'singl':
            val[comp.tag] = {sub.tag: sub.text or '' for sub in comp}
        else:
            val[comp.tag] = (comp[0].tag, int(comp[0].text))
    return val


class TestAsn1cCrossCheck(unittest.TestCase):

    def setUp(self):
        self._log_level = logging.root.manager.disable
        logging.disable(logging.CRITICAL)

    def tearDown(self):
        logging.disable(self._log_level)

    def test_data_62(self):
        T = _compile_inline(_ASN1C_MOD_62, 'ModuleTestANYSyntax').T
        num = {'valid': 0, 'broken': 0}
        for name, hexbuf in ASN1C_DATA_62:
            buf = bytes.fromhex(hexbuf)
            with self.subTest(name=name):
                if name[-2:] == '-B' or name in ASN1C_DATA_62_REJECTED:
                    num['broken'] += 1
                    with self.assertRaises(Exception):
                        T.from_ber(buf)
                    continue
                num['valid'] += 1
                T.from_ber(buf)
                val, enc = T.get_val(), T.to_der()
                if name in ASN1C_DATA_62_DER:
                    self.assertEqual(enc, buf)
                else:
                    self.assertNotEqual(enc, buf)
                T.from_der(enc)
                self.assertEqual(T.get_val(), val)
                self.assertEqual(T.to_der(), enc)
        self.assertEqual(num, {'valid': 15, 'broken': 17})

    def test_data_126(self):
        PDU = _compile_inline(_ASN1C_MOD_126, 'ModulePERExtensions').PDU
        for name, xer, hexbuf in ASN1C_DATA_126:
            buf, val = bytes.fromhex(hexbuf), _xer_to_val(ET.fromstring(xer))
            with self.subTest(name=name):
                enc = PDU.to_uper(val)
                if name in ASN1C_DATA_126_UNDEFINED:
                    self.assertNotEqual(enc, buf)
                    PDU.from_uper(buf)
                    self.assertEqual(PDU.get_val()['pdu-2'][0], 'ext1')
                    PDU.from_uper(enc)
                    self.assertEqual(PDU.get_val(), val)
                elif name[-2:] == '-P' and name not in ASN1C_DATA_126_ACCEPTED:
                    with self.assertRaises(Exception):
                        PDU.from_uper(buf)
                elif name[-2:] in ('-P', '-C'):
                    # another encoding of the value
                    self.assertNotEqual(enc, buf)
                    PDU.from_uper(buf)
                    self.assertEqual(PDU.get_val(), val)
                else:
                    self.assertEqual(enc, buf)
                    PDU.from_uper(buf)
                    self.assertEqual(PDU.to_uper(), buf)
                    if name[-2:] == '-X':
                        # singl.opt-z is absent from the value and decoded
                        # to its DEFAULT value
                        self.assertNotEqual(PDU.get_val(), val)
                    else:
                        self.assertEqual(PDU.get_val(), val)

    def test_samples(self):
        import importlib
        self.assertEqual(sorted(ASN1C_SAMPLES), sorted(ASN1C_SAMPLES_TYPE))
        for name, hexbuf in ASN1C_SAMPLES.items():
            modname, asnmod, typename, codec, whole = ASN1C_SAMPLES_TYPE[name]
            buf = bytes.fromhex(hexbuf)
            with self.subTest(name=name):
                Mod = importlib.import_module('pycrate_asn1dir.' + modname)
                Obj = getattr(getattr(Mod, asnmod), typename)
                getattr(Obj, 'from_' + codec)(buf)
                # the BER samples are in DER
                enc = getattr(Obj, 'to_' + codec.replace('ber', 'der'))()
                if whole:
                    self.assertEqual(enc, buf)
                else:
                    self.assertLess(len(enc), len(buf))
                    self.assertEqual(enc, buf[:len(enc)])


if __name__ == '__main__':
    unittest.main()
