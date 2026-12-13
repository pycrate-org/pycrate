#!/usr/bin/python

# -*- coding: UTF-8 -*-
#/**
# * Sigtran test utility
# * Test of pycrate decoding / re-encoding for BER / Sigtran
# * The test is using tshark json pipe input which was generated from real pcap
# *
# * Usage:
# * Use any sigtran or ss7 pcap (trace.pcap)
# * ./tshark -T ek -x -j tcap -r trace.pcap > trace.json
# * python test_tcapmap.py [trace.json]
# *
# * Copyright 2017 Martin Kacer, H21 lab
# *
# *
# *
# * Software Name : pycrate
# * Version : 0.4
# *
# * Copyright 2017 Benoit Michau. ANSSI.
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
# * File Name : test_tcapmap.py
# * Created : 2017-11-30
# * Authors : Martin Kacer 
# *--------------------------------------------------------
#*/

import sys
import os
import re
from binascii import hexlify, unhexlify

from pycrate_asn1dir import TCAP_MAP


TCAPMAP_CAPTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'res', 'tcapmap_pcapr.json')

# The captures of test/res/tcapmap_pcapr.json are numbered in their order of
# appearance, identical captures being counted once.
#
# Captures which the TCAP_MAP module is not expected to decode.
TCAPMAP_NOT_DECODED = {
    # not a BER encoding: tag 0xb3 then a length prefix 0xdd announcing 93
    # length octets, within 38 octets
    4  : 'not BER',
    6  : 'not BER',
    8  : 'not BER',
    }

# Captures which are decoded but not expected to be re-encoded to the same
# bytes: they must be decoded, and their re-encoding must be decoded to the
# same value.
TCAPMAP_NOT_REENCODED = {
    # indefinite length form (X.690, 8.1.3.6) for the component portion or for
    # some of the parameters, re-encoded in the definite form
    0  : 'indefinite length',
    2  : 'indefinite length',
    10 : 'indefinite length',
    12 : 'indefinite length',
    14 : 'indefinite length',
    36 : 'indefinite length',
    38 : 'indefinite length',
    # updateGprsLocation argument and insertSubscriberData result with an
    # offeredCamel4CSIs BIT STRING of 0 bit, whereas OfferedCamel4CSIs is
    # BIT STRING { ... } (SIZE (7..16)): the trailing 0 bits, which the sender
    # removed, are restored up to 7 bits when decoding, and are re-encoded
    13 : 'named bits BIT STRING shorter than its size constraint',
    15 : 'named bits BIT STRING shorter than its size constraint',
    }


def read_captures(path, key):
    """returns the list of distinct hex strings for `key' in the tshark json
    output at `path', in their order of appearance
    """
    with open(path) as fd:
        caps = re.findall('"%s": "([0-9a-fA-F]*)"' % key, fd.read())
    return [cap for i, cap in enumerate(caps) if cap and cap not in caps[:i]]


def test_tcapmap(path=TCAPMAP_CAPTURES, verbose=False):
    # every capture must be decoded and re-encoded to the same bytes, except
    # the ones listed in TCAPMAP_NOT_DECODED and TCAPMAP_NOT_REENCODED
    pdu  = TCAP_MAP.TCAP_MAP_Messages.TCAP_MAP_Message
    caps = read_captures(path, 'tcap_raw')
    if path == TCAPMAP_CAPTURES:
        assert( len(caps) == 43 )
        not_dec, not_reenc = TCAPMAP_NOT_DECODED, TCAPMAP_NOT_REENCODED
    else:
        not_dec, not_reenc = {}, {}
    fail = []
    for i, cap in enumerate(caps):
        buf = unhexlify(cap)
        if i in not_dec:
            # a capture which gets decoded has to be removed from the list
            try:
                pdu.from_ber(buf)
            except Exception:
                pass
            else:
                fail.append('capture %i, %s: decoded, whereas listed in '
                            'TCAPMAP_NOT_DECODED' % (i, cap))
            continue
        try:
            pdu.from_ber(buf)
            val = pdu.get_val()
            if verbose:
                print(pdu.to_asn1())
            pdu.set_val(val)
            ret = pdu.to_ber()
            if i in not_reenc:
                pdu.from_ber(ret)
                if pdu.get_val() != val:
                    fail.append('capture %i, %s: re-encoded to another value'  % (i, cap))
                elif ret == buf:
                    # to be removed from the list
                    fail.append('capture %i, %s: re-encoded to the same bytes, whereas '
                                'listed in TCAPMAP_NOT_REENCODED' % (i, cap))
                continue
        except Exception as err:
            fail.append('capture %i, %s: %r' % (i, cap, err))
        else:
            if ret != buf:
                fail.append('capture %i, %s: re-encoded to %s'
                            % (i, cap, hexlify(ret).decode()))
    assert( not fail ), '\n'.join(fail)


if __name__ == '__main__':
    if len(sys.argv) > 1:
        test_tcapmap(sys.argv[1], verbose=True)
    else:
        test_tcapmap(verbose=True)
