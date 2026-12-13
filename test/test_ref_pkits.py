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
# * File Name : test/test_ref_pkits.py
# * Created : 2026-12-07
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""Ground-truth DER vectors: NIST PKITS certificates and CRLs.

Source  : NIST Public Key Interoperability Test Suite (PKITS)
          https://csrc.nist.gov/projects/pki-testing
          https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS_data.zip
          retrieved 2026-12-07 (data set generated 2011-04-14)
Licence : United States Government work, public domain
Files   : test/res/pkits/pkits_certs_crls.tar.xz (see test/res/pkits/README.txt)

Each of the 405 certificates and 173 CRLs is decoded with the RFC 5912
module (Certificate / CertificateList) and encoded again: DER being
canonical, the result has to be identical to the file.

The suite is about certification path validation: the encoding of the
objects is always well-formed DER, even for the "Invalid..." test cases.
The only syntactically odd object is InvalidDSASignatureTest6EE.crt, whose
signature BIT STRING holds a DSA-Sig-Value followed by 111 more bits.
"""

import io
import os
import tarfile
import unittest

try:
    import lzma
except ImportError:
    lzma = None


_ARCHIVE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        'res', 'pkits', 'pkits_certs_crls.tar.xz')

PKITS_NUM_CERTS = 405
PKITS_NUM_CRLS  = 173


def _load_pkits():
    with open(_ARCHIVE, 'rb') as fd:
        raw = lzma.decompress(fd.read())
    certs, crls = [], []
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tar:
        for member in tar:
            buf = tar.extractfile(member).read()
            if member.name.endswith('.crt'):
                certs.append((member.name, buf))
            else:
                crls.append((member.name, buf))
    return certs, crls


@unittest.skipIf(lzma is None, 'lzma module not available')
class TestNISTPKITSVectors(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.certs, cls.crls = _load_pkits()

    def _check(self, Obj, vectors):
        for name, buf in vectors:
            with self.subTest(name=name):
                Obj.from_der(buf)
                val = Obj.get_val()
                self.assertEqual(Obj.to_der(), buf)
                # the BER decoder gets to the same value
                Obj.from_ber(buf)
                self.assertEqual(Obj.get_val(), val)

    def test_certificates(self):
        from pycrate_asn1dir.RFC5912 import PKIX1Explicit_2009
        self.assertEqual(len(self.certs), PKITS_NUM_CERTS)
        self._check(PKIX1Explicit_2009.Certificate, self.certs)

    def test_crls(self):
        from pycrate_asn1dir.RFC5912 import PKIX1Explicit_2009
        self.assertEqual(len(self.crls), PKITS_NUM_CRLS)
        self._check(PKIX1Explicit_2009.CertificateList, self.crls)

    def test_signature_trailing_bits(self):
        # the signature BIT STRING is 487 bits long (1 unused bit): a 47-octet
        # DSA-Sig-Value followed by 111 more bits. This is not the encoding of
        # a DSA-Sig-Value, the value has to be kept as a plain bit string
        from pycrate_asn1dir.RFC5912 import PKIX1Explicit_2009
        Cert = PKIX1Explicit_2009.Certificate
        buf = dict(self.certs)['certs/InvalidDSASignatureTest6EE.crt']
        with self.assertLogs('pycrate.asn1rt', level='WARNING'):
            Cert.from_der(buf)
        val, bl = Cert.get_val()['signature']
        self.assertEqual(bl, 487)
        self.assertEqual(val >> (487 - 16), 0x302d)
        self.assertEqual(val & ((1 << 111) - 1), 1)


if __name__ == '__main__':
    unittest.main()
