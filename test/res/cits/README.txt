EU C-ITS trust lists and TLM certificates

Source   : C-ITS Point of Contact (CPOC) of the EU C-ITS Security Credential
           Management System, European Commission, Joint Research Centre
           https://cpoc.jrc.ec.europa.eu/ECTL.html
           https://cpoc.jrc.ec.europa.eu/TLMCertificates.html
           retrieved 2026-12-07
Licence  : (c) European Union, reuse authorised under the Creative Commons
           Attribution 4.0 International (CC BY 4.0) licence
           https://creativecommons.org/licenses/by/4.0/
           (European Commission reuse policy, Decision 2011/833/EU, see
           https://commission.europa.eu/legal-notice_en).
           The files are reproduced unmodified.

cpoc_ectl_tlm.tar.xz holds every file listed on 2026-12-07 by the index files
xml/EctlCurLink.xml, xml/EctlOldList.xml, xml/TlmCurLink.xml and
xml/TlmOldList.xml of the site, i.e. the current and the historic ones:

  ectl/<n>/<id>.oer   47 European Certificate Trust Lists (ETSI TS 102 941
                      TlmCertificateTrustListMessage)
  tlm/<n>/<id>.oer    9 Trust List Manager certificates (ETSI TS 103 097
                      EtsiTs103097Certificate) and 4 TLM link certificates
                      (ETSI TS 102 941 TlmLinkCertificateMessage)

A member <path> of the archive was downloaded from
https://cpoc.jrc.ec.europa.eu/data/certificates/<path>
<id> is the HashedId8 of the file (last 8 octets of its SHA-384 digest), and
<n> the directory used by the site for the successive L0, L1 and L2 trust
domains.

The tar file is built with sorted member names, mode 0644, mtime 0 and the
ustar format, then compressed with xz (preset 9 extreme).

The ASN.1 definitions used by test/test_ref_cits.py for the content of the
lists are taken from the ETSI TS 102 941 modules
(https://forge.etsi.org/rep/ITS/asn1/pki_ts102941), distributed under the
following licence:

Copyright 2020 ETSI

Redistribution and use in source and binary forms, with or without 
modification, are permitted provided that the following conditions are met:
1. Redistributions of source code must retain the above copyright notice, 
   this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, 
   this list of conditions and the following disclaimer in the documentation 
   and/or other materials provided with the distribution.
3. Neither the name of the copyright holder nor the names of its contributors 
   may be used to endorse or promote products derived from this software without 
   specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND 
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED 
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. 
IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, 
INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, 
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, 
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF 
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE 
OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED 
OF THE POSSIBILITY OF SUCH DAMAGE.
