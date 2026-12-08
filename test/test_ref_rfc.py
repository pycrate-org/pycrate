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
# * File Name : test/test_ref_rfc.py
# * Created : 2026-12-07
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""Ground-truth BER / DER vectors: encoded examples of IETF RFCs.

RFC 4134, "Examples of S/MIME Messages" (July 2005), Appendix B
  https://www.rfc-editor.org/rfc/rfc4134.txt
  test/res/rfc/rfc4134_appendix_b.txt is the unmodified text of the appendix,
  from which the 40 binary objects are extracted as described in Appendix A.1.
  Copyright (C) The Internet Society (2005), BCP 78.

RFC 9500, "Standard Public Key Cryptography (PKC) Test Keys" (December 2023),
Section 2
  https://www.rfc-editor.org/rfc/rfc9500.txt
  test/res/rfc/rfc9500_section_2.txt is the unmodified text of the section,
  which gives each key both as a list of numbers and in encoded form.
  Copyright (c) 2023 IETF Trust and the persons identified as the document
  authors, BCP 78 and IETF Trust Legal Provisions (Revised BSD License for
  the code components).

See test/res/rfc/README.txt for the retrieval date and checksum of both RFC.
"""

import os
import re
import email
import base64
import unittest

from test.test_asn1rt import _compile_inline


_RES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'res', 'rfc')


def _read(name):
    with open(os.path.join(_RES, name), 'r', encoding='ascii') as fd:
        return fd.read()


#------------------------------------------------------------------------------#
# RFC 4134
#------------------------------------------------------------------------------#

def rfc4134_extract(text):
    """extracts the binary objects as specified in RFC 4134, Appendix A.1:
    only the lines starting with '|' count, '|*' is a comment, '|>' starts a
    file, '|<' ends it and anything else is a Base64 line
    """
    objs, name, lines = {}, None, []
    for line in text.splitlines():
        line = line.lstrip()
        if not line.startswith('|') or line.startswith('|*'):
            continue
        elif line.startswith('|>'):
            name, lines = line[2:].strip(), []
        elif line.startswith('|<'):
            assert( line[2:].strip() == name )
            objs[name] = base64.b64decode(''.join(lines), validate=True)
            name = None
        else:
            lines.append(line[1:].strip())
    return objs


# name of the object: RFC 4134 section
RFC4134_PRIVATE_KEYS = {
    'AlicePrivDSSSign.pri'              : '2.2',
    'AlicePrivRSASign.pri'              : '2.2',
    'BobPrivRSAEncrypt.pri'             : '2.2',
    'CarlPrivDSSSign.pri'               : '2.2',
    'CarlPrivRSASign.pri'               : '2.2',
    'DianePrivDSSSign.pri'              : '2.2',
    'DianePrivRSASignEncrypt.pri'       : '2.2',
    }
RFC4134_CERTIFICATES = {
    'AliceDSSSignByCarlNoInherit.cer'   : '2.3',
    'AliceRSASignByCarl.cer'            : '2.3',
    'BobRSASignByCarl.cer'              : '2.3',
    'CarlDSSSelf.cer'                   : '2.3',
    'CarlRSASelf.cer'                   : '2.3',
    'DianeDSSSignByCarlInherit.cer'     : '2.3',
    'DianeRSASignByCarl.cer'            : '2.3',
    }
RFC4134_CRLS = {
    'CarlDSSCRLForAll.crl'              : '2.4',
    'CarlDSSCRLForCarl.crl'             : '2.4',
    'CarlDSSCRLEmpty.crl'               : '2.4',
    'CarlRSACRLForAll.crl'              : '2.4',
    'CarlRSACRLForCarl.crl'             : '2.4',
    'CarlRSACRLEmpty.crl'               : '2.4',
    }
# CMS ContentInfo: (section, content type OID, is it DER)
# Examples 3.1 and 4.5 are deliberately BER-encoded (indefinite length form
# and constructed OCTET STRING): their value is compared instead of the bytes.
_ID_DATA    = (1, 2, 840, 113549, 1, 7, 1)
_ID_SIGNED  = (1, 2, 840, 113549, 1, 7, 2)
_ID_ENVEL   = (1, 2, 840, 113549, 1, 7, 3)
_ID_DIGEST  = (1, 2, 840, 113549, 1, 7, 5)
_ID_ENCR    = (1, 2, 840, 113549, 1, 7, 6)
_ID_AUTH    = (1, 2, 840, 113549, 1, 9, 16, 1, 2)
RFC4134_CMS = {
    '3.1.bin'   : ('3.1',  _ID_DATA,   False),  # "Basic data, BER"
    '3.2.bin'   : ('3.2',  _ID_DATA,   True),
    '4.1.bin'   : ('4.1',  _ID_SIGNED, True),
    '4.2.bin'   : ('4.2',  _ID_SIGNED, True),
    '4.3.bin'   : ('4.3',  _ID_SIGNED, True),
    '4.4.bin'   : ('4.4',  _ID_SIGNED, True),
    '4.5.bin'   : ('4.5',  _ID_SIGNED, False),  # "All RSA signed message", BER
    '4.6.bin'   : ('4.6',  _ID_SIGNED, True),
    '4.7.bin'   : ('4.7',  _ID_SIGNED, True),
    '4.10.bin'  : ('4.10', _ID_SIGNED, True),
    '4.11.bin'  : ('4.11', _ID_SIGNED, True),
    '5.1.bin'   : ('5.1',  _ID_ENVEL,  True),
    '5.2.bin'   : ('5.2',  _ID_ENVEL,  True),
    '6.0.bin'   : ('6',    _ID_DIGEST, True),
    '7.1.bin'   : ('7.1',  _ID_ENCR,   True),
    '7.2.bin'   : ('7.2',  _ID_ENCR,   True),
    }
# S/MIME messages: (section, content type OID of the CMS object they carry)
RFC4134_SMIME = {
    '4.8.eml'   : ('4.8',  _ID_SIGNED),
    '4.9.eml'   : ('4.9',  _ID_SIGNED),
    '5.3.eml'   : ('5.3',  _ID_ENVEL),
    }
RFC4134_CONTENT = b'This is some sample content.'   # ExContent.bin, section 2.1


class TestRFC4134Examples(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.objs = rfc4134_extract(_read('rfc4134_appendix_b.txt'))

    def _check_der(self, Obj, buf):
        Obj.from_der(buf)
        val = Obj.get_val()
        self.assertEqual(Obj.to_der(), buf)
        Obj.from_ber(buf)
        self.assertEqual(Obj.get_val(), val)
        return val

    def test_extract(self):
        names = ['ExContent.bin']
        for vect in (RFC4134_PRIVATE_KEYS, RFC4134_CERTIFICATES, RFC4134_CRLS,
                     RFC4134_CMS, RFC4134_SMIME):
            names.extend(vect)
        self.assertEqual(sorted(names), sorted(self.objs))
        self.assertEqual(len(names), 40)
        self.assertEqual(self.objs['ExContent.bin'], RFC4134_CONTENT)

    def test_private_keys(self):
        from pycrate_asn1dir.AsymKeyPkg import AsymmetricKeyPackageModuleV1
        from pycrate_asn1dir.PKCS1 import PKCS_1
        for name in RFC4134_PRIVATE_KEYS:
            with self.subTest(name=name):
                val = self._check_der(AsymmetricKeyPackageModuleV1.PrivateKeyInfo,
                                      self.objs[name])
                if val['privateKeyAlgorithm']['algorithm'] == (1, 2, 840, 113549, 1, 1, 1):
                    # rsaEncryption, the key is an RSAPrivateKey
                    key = self._check_der(PKCS_1.RSAPrivateKey, val['privateKey'])
                    self.assertEqual(key['modulus'], key['prime1'] * key['prime2'])

    def test_certificates(self):
        from pycrate_asn1dir.RFC5912 import PKIX1Explicit_2009
        for name in RFC4134_CERTIFICATES:
            with self.subTest(name=name):
                self._check_der(PKIX1Explicit_2009.Certificate, self.objs[name])

    def test_crls(self):
        from pycrate_asn1dir.RFC5912 import PKIX1Explicit_2009
        for name in RFC4134_CRLS:
            with self.subTest(name=name):
                self._check_der(PKIX1Explicit_2009.CertificateList, self.objs[name])

    def test_cms(self):
        from pycrate_asn1dir.RFC5911 import CryptographicMessageSyntax_2009
        ContentInfo = CryptographicMessageSyntax_2009.ContentInfo
        for name, (sect, ctype, der) in RFC4134_CMS.items():
            with self.subTest(name=name, section=sect):
                buf = self.objs[name]
                if der:
                    val = self._check_der(ContentInfo, buf)
                else:
                    # BER with indefinite length and constructed strings:
                    # the DER encoding is different but carries the same value
                    ContentInfo.from_ber(buf)
                    val = ContentInfo.get_val()
                    enc = ContentInfo.to_der()
                    self.assertNotEqual(enc, buf)
                    ContentInfo.from_der(enc)
                    self.assertEqual(ContentInfo.get_val(), val)
                self.assertEqual(val['contentType'], ctype)

    def test_cms_ber_to_der(self):
        # section 3.2 is "the same message" as section 3.1, "in DER"
        from pycrate_asn1dir.RFC5911 import CryptographicMessageSyntax_2009
        ContentInfo = CryptographicMessageSyntax_2009.ContentInfo
        ContentInfo.from_ber(self.objs['3.1.bin'])
        self.assertEqual(ContentInfo.get_val()['content'][1], RFC4134_CONTENT)
        self.assertEqual(ContentInfo.to_der(), self.objs['3.2.bin'])

    def test_smime(self):
        from pycrate_asn1dir.RFC5911 import CryptographicMessageSyntax_2009
        ContentInfo = CryptographicMessageSyntax_2009.ContentInfo
        for name, (sect, ctype) in RFC4134_SMIME.items():
            with self.subTest(name=name, section=sect):
                parts = [part.get_payload(decode=True) for part in \
                         email.message_from_bytes(self.objs[name]).walk() \
                         if part.get_content_type().startswith('application/pkcs7-')]
                self.assertEqual(len(parts), 1)
                val = self._check_der(ContentInfo, parts[0])
                self.assertEqual(val['contentType'], ctype)


#------------------------------------------------------------------------------#
# RFC 9500
#------------------------------------------------------------------------------#

# The RFC provides the keys "in encoded form, specifically the OpenSSL private
# key format":
# - RSA PRIVATE KEY: RSAPrivateKey of RFC 8017, A.1.2
# - EC PRIVATE KEY: ECPrivateKey of RFC 5915, section 3
# - DSA PRIVATE KEY: OpenSSL specific sequence of version, p, q, g, y and x
_RFC9500_MOD = '''Test-RFC9500 DEFINITIONS EXPLICIT TAGS ::= BEGIN

ECPrivateKey ::= SEQUENCE {
    version        INTEGER { ecPrivkeyVer1(1) } (ecPrivkeyVer1),
    privateKey     OCTET STRING,
    parameters [0] ECParameters OPTIONAL,
    publicKey  [1] BIT STRING OPTIONAL }

ECParameters ::= CHOICE { namedCurve OBJECT IDENTIFIER }

DSAPrivateKey ::= SEQUENCE {
    version        INTEGER,
    p              INTEGER,
    q              INTEGER,
    g              INTEGER,
    y              INTEGER,
    x              INTEGER }

END'''

# key name: PEM label
RFC9500_KEYS = {
    'testRSA1024'   : 'RSA PRIVATE KEY',
    'testRSA2048'   : 'RSA PRIVATE KEY',
    'testRSA4096'   : 'RSA PRIVATE KEY',
    'testDLP1024'   : 'DSA PRIVATE KEY',
    'testDLP2048'   : 'DSA PRIVATE KEY',
    'testDLP4096'   : 'DSA PRIVATE KEY',
    'testECCP256'   : 'EC PRIVATE KEY',
    'testECCP384'   : 'EC PRIVATE KEY',
    'testECCP521'   : 'EC PRIVATE KEY',
    }
RFC9500_CURVES = {
    'testECCP256'   : (1, 2, 840, 10045, 3, 1, 7),
    'testECCP384'   : (1, 3, 132, 0, 34),
    'testECCP521'   : (1, 3, 132, 0, 35),
    }


def rfc9500_extract(text):
    """returns a dict {key name: (elements, PEM label, DER buffer)} with
    elements a dict {element name: (number of bits, value or None)}
    """
    # drop the page breaks
    text = re.sub(r'\n+[^\n]*\[Page \d+\]\n\f?\n*RFC 9500[^\n]*\n+', '\n', text)
    keys = {}
    for m in re.finditer(r'key "(test\w+)":(.*?)-----BEGIN ([A-Z ]+)-----(.*?)-----END', text, re.S):
        name, elts, label, b64 = m.groups()
        elements = {}
        for e in re.finditer(r'/\* (\w+) \*/\s*(\d+),?\s*(\{[^}]*\})?', elts):
            ename, bits, octets = e.groups()
            if octets:
                val = int(''.join(re.findall(r'0x([0-9A-F]{2})', octets)), 16)
            else:
                val = None
            elements[ename] = (int(bits), val)
        keys[name] = (elements, label, base64.b64decode(''.join(b64.split()), validate=True))
    return keys


class TestRFC9500Keys(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.keys = rfc9500_extract(_read('rfc9500_section_2.txt'))
        cls.Mod  = _compile_inline(_RFC9500_MOD, 'Test-RFC9500')

    def _check_der(self, Obj, buf):
        Obj.from_der(buf)
        val = Obj.get_val()
        self.assertEqual(Obj.to_der(), buf)
        return val

    def _check_elements(self, name, mapping, val):
        elements = self.keys[name][0]
        self.assertEqual(sorted(elements), sorted(mapping))
        for ename, (bits, num) in elements.items():
            if num is None:
                # only the number of bits is given
                self.assertEqual(val[mapping[ename]].bit_length(), bits)
            else:
                self.assertEqual(val[mapping[ename]], num)
                self.assertEqual(num.bit_length(), bits)

    def test_extract(self):
        self.assertEqual(sorted(self.keys), sorted(RFC9500_KEYS))
        for name, label in RFC9500_KEYS.items():
            self.assertEqual(self.keys[name][1], label)

    def test_rsa(self):
        from pycrate_asn1dir.PKCS1 import PKCS_1
        for name in ('testRSA1024', 'testRSA2048', 'testRSA4096'):
            with self.subTest(name=name):
                val = self._check_der(PKCS_1.RSAPrivateKey, self.keys[name][2])
                self._check_elements(name, {
                    'n': 'modulus', 'e': 'publicExponent', 'd': 'privateExponent',
                    'p': 'prime1', 'q': 'prime2', 'u': 'coefficient',
                    'exponent1': 'exponent1', 'exponent2': 'exponent2'}, val)

    def test_dlp(self):
        for name in ('testDLP1024', 'testDLP2048', 'testDLP4096'):
            with self.subTest(name=name):
                val = self._check_der(self.Mod.DSAPrivateKey, self.keys[name][2])
                self._check_elements(name, {
                    'p': 'p', 'q': 'q', 'g': 'g', 'x': 'x', 'y': 'y'}, val)

    def test_ecdlp(self):
        for name in ('testECCP256', 'testECCP384', 'testECCP521'):
            with self.subTest(name=name):
                val = self._check_der(self.Mod.ECPrivateKey, self.keys[name][2])
                elements = self.keys[name][0]
                self.assertEqual(sorted(elements), ['d', 'qx', 'qy'])
                # sizes are given as the size of the field
                size = (elements['d'][0] + 7) // 8
                self.assertEqual(val['privateKey'],
                                 elements['d'][1].to_bytes(size, 'big'))
                self.assertEqual(val['parameters'], ('namedCurve', RFC9500_CURVES[name]))
                # uncompressed point: 0x04 || qx || qy
                pub = (4 << (16 * size)) | (elements['qx'][1] << (8 * size)) | elements['qy'][1]
                self.assertEqual(val['publicKey'], (pub, 8 + 16 * size))


if __name__ == '__main__':
    unittest.main()
