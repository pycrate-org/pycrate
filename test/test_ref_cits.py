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
# * File Name : test/test_ref_cits.py
# * Created : 2026-12-07
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""Ground-truth COER vectors: EU C-ITS trust lists and TLM certificates.

Source  : C-ITS Point of Contact (CPOC), European Commission, Joint Research
          Centre
          https://cpoc.jrc.ec.europa.eu/ECTL.html
          https://cpoc.jrc.ec.europa.eu/TLMCertificates.html
          files https://cpoc.jrc.ec.europa.eu/data/certificates/<path>,
          retrieved 2026-12-07
Licence : (c) European Union, CC BY 4.0
Files   : test/res/cits/cpoc_ectl_tlm.tar.xz (see test/res/cits/README.txt),
          the 60 files published on that day, current and historic

These are signed objects of the operational EU C-ITS PKI, in the canonical
OER encoding: decoding them and encoding the result again has to give back
the same bytes.

- ECTL: EtsiTs103097Data-Signed (ETSI TS 103 097), a profile of the
  IEEE 1609.2 Ieee1609Dot2Data, which carries an EtsiTs102941Data
  (ETSI TS 102 941) with a certificateTrustListTlm
- TLM certificate: EtsiTs103097Certificate, a profile of the IEEE 1609.2
  Certificate
- TLM link certificate: EtsiTs103097Data-Signed, which carries an
  EtsiTs102941Data with a linkCertificateTlm

The IEEE 1609.2 types are the ones bundled in pycrate_asn1dir. The ETSI
TS 103 097 and TS 102 941 modules are not: the TS 103 097 profiles only
constrain the IEEE 1609.2 types, without any effect on the encoding, and the
few TS 102 941 types needed here are compiled from the excerpt below.
"""

import io
import os
import hashlib
import tarfile
import unittest

try:
    import lzma
except ImportError:
    lzma = None

from test.test_asn1rt import _compile_inline


_HERE    = os.path.dirname(os.path.abspath(__file__))
_ARCHIVE = os.path.join(_HERE, 'res', 'cits', 'cpoc_ectl_tlm.tar.xz')
_ASNDIR  = os.path.join(os.path.dirname(_HERE), 'pycrate_asn1dir',
                        'ETSI_ITS_IEEE1609_2')

CPOC_NUM_ECTL     = 47
CPOC_NUM_TLM_CERT = 9
CPOC_NUM_TLM_LINK = 4

# Excerpt of the ASN.1 modules of ETSI TS 102 941 V2.2.1 (2022-11), Annex A
# https://forge.etsi.org/rep/ITS/asn1/pki_ts102941 (v2.2.1)
# Copyright 2020 ETSI, BSD 3-Clause license (see test/res/cits/README.txt)
#
# The types are gathered from EtsiTs102941MessagesCa, EtsiTs102941TrustLists,
# EtsiTs102941TypesLinkCertificate and EtsiTs102941BaseTypes, unchanged but
# for:
# - EtsiTs103097Certificate, defined as the unconstrained IEEE 1609.2
#   Certificate;
# - the alternatives of EtsiTs102941DataContent which are neither trust lists
#   nor link certificates: they are typed NULL, in order to keep the tag of
#   the other ones, and the last extension group is left out.
_TS102941_MOD = '''Test-EtsiTs102941 DEFINITIONS AUTOMATIC TAGS ::= BEGIN

IMPORTS
HashedId8, Time32 FROM Ieee1609Dot2BaseTypes
Certificate, HashedData FROM Ieee1609Dot2;

EtsiTs103097Certificate ::= Certificate

Version ::= INTEGER {v1(1)}

EtsiTs102941Data::= SEQUENCE {
  version Version (v1),
  content EtsiTs102941DataContent
  }

EtsiTs102941DataContent ::= CHOICE {
  enrolmentRequest                        NULL,
  enrolmentResponse                       NULL,
  authorizationRequest                    NULL,
  authorizationResponse                   NULL,
  certificateRevocationList               ToBeSignedCrl,
  certificateTrustListTlm                 ToBeSignedTlmCtl,
  certificateTrustListRca                 ToBeSignedRcaCtl,
  authorizationValidationRequest          NULL,
  authorizationValidationResponse         NULL,
  caCertificateRequest                    NULL,
  ...,
  linkCertificateTlm                      ToBeSignedLinkCertificateTlm,
  singleSignedLinkCertificateRca          ToBeSignedLinkCertificateRca
  }

ToBeSignedLinkCertificate ::= SEQUENCE {
  expiryTime          Time32,
  certificateHash     HashedData,
  ...
}

ToBeSignedLinkCertificateTlm ::= ToBeSignedLinkCertificate
ToBeSignedLinkCertificateRca ::= ToBeSignedLinkCertificate

ToBeSignedCrl ::= SEQUENCE {
  version    Version,
  thisUpdate Time32,
  nextUpdate Time32,
  entries SEQUENCE OF CrlEntry,
  ...
}

CrlEntry ::= HashedId8

ToBeSignedTlmCtl ::= CtlFormat (FullCtl | DeltaCtl) (WITH COMPONENTS {...,
  ctlCommands ( WITH COMPONENT(
    ( WITH COMPONENTS {...,
      add ( WITH COMPONENTS {...,
        ea ABSENT,
        aa ABSENT
      })
    })
  ))
})

ToBeSignedRcaCtl ::= CtlFormat (FullCtl | DeltaCtl) ( WITH COMPONENTS {...,
  ctlCommands ( WITH COMPONENT(
    ( WITH COMPONENTS {...,
      add ( WITH COMPONENTS {...,
        rca ABSENT,
        tlm ABSENT
      })
    })
  ))
})

FullCtl::= CtlFormat ( WITH COMPONENTS {...,
  isFullCtl ( TRUE ),
  ctlCommands ( WITH COMPONENT(
    ( WITH COMPONENTS {...,
      delete ABSENT
    })
  ))
})

DeltaCtl::= CtlFormat (WITH COMPONENTS {...,
  isFullCtl(FALSE)
})

CtlFormat ::= SEQUENCE {
  version     Version,
  nextUpdate  Time32,
  isFullCtl   BOOLEAN,
  ctlSequence INTEGER (0..255),
  ctlCommands SEQUENCE OF CtlCommand,
  ...
}

CtlCommand ::= CHOICE {
  add     CtlEntry,
  delete  CtlDelete,
  ...
}

CtlEntry ::= CHOICE {
  rca   RootCaEntry,
  ea    EaEntry,
  aa    AaEntry,
  dc    DcEntry,
  tlm   TlmEntry,
  ...
}

CtlDelete ::= CHOICE {
  cert  HashedId8,
  dc    DcDelete,
  ...
}

TlmEntry::= SEQUENCE {
  selfSignedTLMCertificate EtsiTs103097Certificate,
  successorTo              EtsiTs103097Certificate OPTIONAL,
  accessPoint              Url
}

RootCaEntry ::= SEQUENCE {
  selfsignedRootCa EtsiTs103097Certificate,
  successorTo      EtsiTs103097Certificate OPTIONAL
}

EaEntry ::= SEQUENCE {
  eaCertificate     EtsiTs103097Certificate,
  aaAccessPoint     Url,
  itsAccessPoint    Url OPTIONAL
}

AaEntry ::= SEQUENCE {
  aaCertificate EtsiTs103097Certificate,
  accessPoint Url
}

DcEntry ::= SEQUENCE {
  url   Url,
  cert  SEQUENCE OF HashedId8
}

DcDelete ::= Url

Url::= IA5String

END'''

# ETSI TS 102 941 V2.2.1, EtsiTs102941TypesAuthorizationValidation, with the
# types it refers to reduced to what the constraint needs: a full
# specification which does not list the mandatory component requestHash
_TS102941_AVR_MOD = '''Test-EtsiTs102941-Avr DEFINITIONS AUTOMATIC TAGS ::= BEGIN

AuthorizationValidationResponseCode ::= ENUMERATED { ok(0), cantparse(1), ... }

CertificateSubjectAttributes ::= SEQUENCE {
  appPermissions        INTEGER OPTIONAL,
  certIssuePermissions  INTEGER OPTIONAL,
  ...
  }

AuthorizationValidationResponse ::= SEQUENCE {
  requestHash                   OCTET STRING (SIZE(16)),
  responseCode                  AuthorizationValidationResponseCode,
  confirmedSubjectAttributes    CertificateSubjectAttributes (WITH COMPONENTS{..., certIssuePermissions ABSENT}) OPTIONAL,
  ...
  }
  (WITH COMPONENTS { responseCode (ok), confirmedSubjectAttributes PRESENT }
  | WITH COMPONENTS { responseCode (ALL EXCEPT ok), confirmedSubjectAttributes ABSENT }
  )

END'''

_PSID_CTL       = 624   # ETSI TS 102 965, CTL service
_ACCESS_POINT   = 'cpoc.jrc.ec.europa.eu'


def _load_cpoc():
    with open(_ARCHIVE, 'rb') as fd:
        raw = lzma.decompress(fd.read())
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tar:
        for member in tar:
            files[member.name] = tar.extractfile(member).read()
    return files


def _compile_ts102941():
    # the IEEE 1609.2 modules are compiled again, from the bundled ASN.1 files,
    # together with the excerpt
    texts = []
    with open(os.path.join(_ASNDIR, 'load_mod.txt'), 'r') as fd:
        names = fd.read().split()
    for name in names:
        with open(os.path.join(_ASNDIR, name), 'r', encoding='utf-8') as fd:
            texts.append(fd.read())
    texts.append(_TS102941_MOD)
    return _compile_inline('\n'.join(texts), 'Test-EtsiTs102941')


@unittest.skipIf(lzma is None, 'lzma module not available')
class TestEUCITSTrustLists(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from pycrate_asn1dir.ITS_IEEE1609_2 import Ieee1609Dot2
        files = _load_cpoc()
        cls.ectl, cls.tlm_cert, cls.tlm_link = {}, {}, {}
        for name, buf in files.items():
            if name.startswith('ectl/'):
                cls.ectl[name] = buf
            elif buf[0:1] == b'\x80':
                # Certificate, no extension
                cls.tlm_cert[name] = buf
            else:
                # Ieee1609Dot2Data, protocolVersion 3
                cls.tlm_link[name] = buf
        cls.Data = Ieee1609Dot2.Ieee1609Dot2Data
        cls.Cert = Ieee1609Dot2.Certificate
        cls.Inner = _compile_ts102941().EtsiTs102941Data

    def _check_coer(self, Obj, buf):
        Obj.from_coer(buf)
        val = Obj.get_val()
        self.assertEqual(Obj.to_coer(), buf)
        return val

    def _check_signed(self, buf):
        # returns the signer and the decoded EtsiTs102941Data
        val = self._check_coer(self.Data, buf)
        self.assertEqual(val['protocolVersion'], 3)
        self.assertEqual(val['content'][0], 'signedData')
        signed = val['content'][1]
        self.assertEqual(signed['hashId'], 'sha384')
        self.assertEqual(signed['tbsData']['headerInfo']['psid'], _PSID_CTL)
        payload = signed['tbsData']['payload']['data']
        self.assertEqual(payload['protocolVersion'], 3)
        self.assertEqual(payload['content'][0], 'unsecuredData')
        inner = self._check_coer(self.Inner, payload['content'][1])
        self.assertEqual(inner['version'], 1)
        return signed['signer'], inner['content']

    def test_archive(self):
        self.assertEqual(len(self.ectl), CPOC_NUM_ECTL)
        self.assertEqual(len(self.tlm_cert), CPOC_NUM_TLM_CERT)
        self.assertEqual(len(self.tlm_link), CPOC_NUM_TLM_LINK)
        for vect in (self.ectl, self.tlm_cert, self.tlm_link):
            for name, buf in vect.items():
                # files are named after their HashedId8
                hid = os.path.basename(name).split('.')[0]
                self.assertEqual(hashlib.sha384(buf).hexdigest()[-16:].upper(), hid)

    def test_tlm_certificates(self):
        for name, buf in self.tlm_cert.items():
            with self.subTest(name=name):
                val = self._check_coer(self.Cert, buf)
                self.assertEqual(val['version'], 3)
                self.assertEqual(val['type'], 'explicit')
                self.assertEqual(val['issuer'], ('self', 'sha384'))
                self.assertIn(val['toBeSigned']['id'],
                              [('name', 'EU-TLM_L%i' % i) for i in range(3)])

    def test_tlm_link_certificates(self):
        certs = {hashlib.sha384(buf).digest(): buf for buf in self.tlm_cert.values()}
        for name, buf in self.tlm_link.items():
            with self.subTest(name=name):
                signer, content = self._check_signed(buf)
                self.assertEqual(content[0], 'linkCertificateTlm')
                # signed by a TLM certificate, and linking to another one
                self.assertEqual(signer[0], 'digest')
                self.assertIn(signer[1], [h[-8:] for h in certs])
                alg, digest = content[1]['certificateHash']
                self.assertEqual(alg, 'sha384HashedData')
                self.assertIn(digest, certs)
                self.assertNotEqual(digest[-8:], signer[1])

    def test_ectl(self):
        certs = set(self.tlm_cert.values())
        entries = set()
        for name, buf in self.ectl.items():
            with self.subTest(name=name):
                signer, content = self._check_signed(buf)
                self.assertEqual(content[0], 'certificateTrustListTlm')
                # signed by a TLM certificate, attached to the list
                self.assertEqual(signer[0], 'certificate')
                self.assertEqual(len(signer[1]), 1)
                self.Cert.set_val(signer[1][0])
                self.assertIn(self.Cert.to_coer(), certs)
                ctl = content[1]
                self.assertIs(ctl['isFullCtl'], True)
                tlm = 0
                for cmd, (kind, entry) in ctl['ctlCommands']:
                    self.assertEqual(cmd, 'add')
                    entries.add(kind)
                    if kind == 'tlm':
                        tlm += 1
                        self.assertIn(_ACCESS_POINT, entry['accessPoint'])
                        self.Cert.set_val(entry['selfSignedTLMCertificate'])
                        self.assertIn(self.Cert.to_coer(), certs)
                    elif kind == 'rca':
                        cert = entry['selfsignedRootCa']
                        self.assertEqual(cert['issuer'][0], 'self')
                # 2 of them while the TLM certificate is being renewed
                self.assertIn(tlm, (1, 2))
        self.assertEqual(entries, set(('rca', 'dc', 'tlm')))


class TestEtsiTs102941Compile(unittest.TestCase):

    def test_withcomps_full_spec(self):
        # X.680 51.8.7: in a full specification, the components which are
        # not listed are constrained to be absent when they can be, mandatory
        # components do not need to be listed
        Mod = _compile_inline(_TS102941_AVR_MOD, 'Test-EtsiTs102941-Avr')
        Resp = Mod.AuthorizationValidationResponse
        for val, enc in (
            ({'requestHash': 16*b'\xa5', 'responseCode': 'ok',
              'confirmedSubjectAttributes': {'appPermissions': 1}},
             b'\x40' + 16*b'\xa5' + b'\x00\x40\x01\x01'),
            ({'requestHash': 16*b'\x5a', 'responseCode': 'cantparse'},
             b'\x00' + 16*b'\x5a' + b'\x01'),
            ):
            self.assertEqual(Resp.to_coer(val), enc)
            Resp.from_coer(enc)
            self.assertEqual(Resp.get_val(), val)


if __name__ == '__main__':
    unittest.main()
