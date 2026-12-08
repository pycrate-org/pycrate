# -*- coding: UTF-8 -*-
#/**
# * Software Name : pycrate
# * Version : 0.4
# *
# * Copyright 2016. Benoit Michau. ANSSI.
# * Copyright 2019-2023. Benoit Michau. P1Sec.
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
# * File Name : test/test_pycrate.py
# * Created : 2016-02-23
# * Authors : Benoit Michau 
# *--------------------------------------------------------
#*/

import sys
import os
import importlib
import unittest
import time

from test.test_core   import *
from test.test_media  import *
from test.test_ether  import *
from test.test_csn1   import *
from test.test_asn1rt import *
from test.test_asn1_spec_examples import TestX690Examples, TestX691Examples, \
    TestX696Examples, TestX697Examples
from test.test_mobile import *
from test.test_pfcp   import TestPFCPFieldLayouts, TestPFCPRegressions
from test.test_asn1c  import TestASN1C
from test.test_asn1_conformance_vectors import TestETSIITSATSVectors
from test.test_ref_pkits import TestNISTPKITSVectors
from test.test_ref_rfc import TestRFC4134Examples, TestRFC9500Keys
from test.test_ref_cits import TestEUCITSTrustLists, TestEtsiTs102941Compile
from test.test_ref_ts48 import TestGSMATS48Profiles
from test.test_xchk_asn1tools import TestAsn1toolsCrossCheck
from test.test_xchk_asn1c import TestAsn1cCrossCheck
from test.test_xchk_wycheproof import TestWycheproofECDSASig
from test.test_3gpp_vectors import TestTS33501SUCIVectors, \
    TestTS23003SUCINAIVectors, TestTS29503SUCISBAVectors
from test.test_gsmrr  import *
from test.test_sms    import *
from test.test_crypto import *
from test.test_gmr1   import *
from test.test_sedebugmux  import *
from test.test_efc    import *
from test.test_s1ap   import test_s1ap
from test.test_tcapmap import test_tcapmap
from pycrate_asn1c.specdir import ASN_SPECS
from pycrate_asn1c.asnproc import (
    compile_text,
    compile_spec,
    compile_all,
    generate_modules,
    ASN1ProcTextErr,
    PycrateGenerator,
    JSONDepGraphGenerator,
    GLOBAL
    )
from pycrate_asn1rt.asnobj import ASN1Obj

Element._SAFE_STAT = True
Element._SAFE_DYN  = True
ASN1Obj._SAFE_INIT = True

# enabling the compilation of all ASN.1 modules from pycrate_asn1dir, taking few minutes
TEST_ASN1C_ALL_COMP = False
# enabling the loading of all ASN.1 modules from pycrate_asn1dir
TEST_ASN1C_ALL_LOAD = False

_RES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'res')
# generated modules are imported as the test_asn_todelete package, so the output
# directory sits in the repository root, which is on sys.path for the test imports
_ASN_OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'test_asn_todelete')


class TestPycrate(unittest.TestCase):
    
    def runTest(self):
        pass
    
    # core objects
    def test_core(self):
        print('[<>] testing pycrate_core')
        test_bitlist()
        test_bytes()
        test_bytelist()
        test_int()
        test_blb()
        test_pack()
        test_charpy()
        test_elt_1()
        test_elt_2()
        test_elt_3()
        test_elt_4()
    
    # fmt_media objects
    def test_media(self):
        print('[<>] testing pycrate_media')
        test_bmp()
        test_png()
        test_jpeg()
        test_tiff()
        test_gif()
        test_mp4()
        test_mp3()
    
    # fmt_ip objects
    def test_ether(self):
        print('[<>] testing pycrate_ether')
        test_ether(eth_frames)
    
    # asn1c
    def test_asn1c(self, test_all_comp=TEST_ASN1C_ALL_COMP, test_all_load=TEST_ASN1C_ALL_LOAD):
        print('[<>] testing pycrate_asn1c')
        # create an "asn" dir for storing compiled specifications
        os.makedirs(_ASN_OUT, exist_ok=True)
        # compile and generate the Hardcore ASN.1 module
        with open(os.path.join(_RES, 'Hardcore.asn'), 'r') as fd:
            asntext = fd.read()
        with open(os.path.join(_ASN_OUT, '__init__.py'), 'w') as fd_init:
            fd_init.write('__all__ = [')
            compile_text(asntext)
            generate_modules(PycrateGenerator, os.path.join(_ASN_OUT, 'Hardcore.py'))
            generate_modules(JSONDepGraphGenerator, os.path.join(_ASN_OUT, 'Hardcore.json'))
            GLOBAL.clear()
            fd_init.write('\'Hardcore\', ')
            if test_all_comp:
                print(ASN_SPECS)
                # compile and generate all specifications from the asndir
                for sn in ASN_SPECS:
                    compile_spec(shortname=sn)
                    generate_modules(PycrateGenerator, os.path.join(_ASN_OUT, '%s.py' % sn))
                    GLOBAL.clear()
                    fd_init.write('\'%s\',' % sn)
            fd_init.write(']\n')
        print('[<>] all ASN.1 modules generated to %s' % _ASN_OUT)
        # load all specification
        print('[<>] loading all compiled module')
        importlib.import_module('test_asn_todelete.Hardcore')
        del sys.modules['test_asn_todelete.Hardcore']
        if test_all_load:
            if test_all_comp:
                # test loading modules freshly compiled
                for sn in ASN_SPECS:
                    importlib.import_module('test_asn_todelete.%s' % sn)
                    del sys.modules['test_asn_todelete.%s' % sn]
                    print('  - loaded %s' % sn)
            else:
                for sn in ASN_SPECS:
                    importlib.import_module('pycrate_asn1dir.%s' % sn)
                    del sys.modules['pycrate_asn1dir.%s' % sn]
                    print('  - loaded %s' % sn)
        # validate JSON
        print('[<>] checking JSON dependency graph')
        with open(os.path.join(_RES, 'Hardcore.json')) as inj, \
            open(os.path.join(_ASN_OUT, 'Hardcore.json')) as outj:
            self.assertListEqual(list(inj), list(outj))
        print('[<>] all ASN.1 modules loaded successfully')
        GLOBAL.clear()

    # asn1c IMPORTS
    def test_asn1c_imports(self):
        print('[<>] testing pycrate_asn1c complex IMPORTS')
        # create an "asn" dir for storing compiled specifications
        os.makedirs(_ASN_OUT, exist_ok=True)
        # compile and generate the Imports ASN.1 module
        with open(os.path.join(_RES, 'Imports.asn'), 'r') as fd:
            asntext = fd.read()
        compile_text(asntext)
        # check various module variables
        assert(GLOBAL.MOD['BaseModule']['_name_'] == 'BaseModule')
        self.assertListEqual(
            GLOBAL.MOD['BaseModule']['_imp_']['ConflictSeq'],
            ['ImportModule1', 'ImportModule2'])
        self.assertDictEqual(
            GLOBAL.MOD['BaseModule']['_imports_'][0],
            {'name': 'ImportModule1',
             'obj': ['ConflictSeq', 'Imp1Int', 'Imp1Str'],
             'oid': [],
             'oidstr': '',
             'with': None})
        self.assertListEqual(GLOBAL.MOD['ImportModule2']['_imports_'], [])
        # generate JSON dependency graph
        generate_modules(JSONDepGraphGenerator, os.path.join(_ASN_OUT, 'Imports.json'))
        GLOBAL.clear()
        # validate JSON dependency graph
        print('[<>] checking JSON dependency graph')
        with open(os.path.join(_RES, 'Imports.json')) as inj, \
            open(os.path.join(_ASN_OUT, 'Imports.json')) as outj:
            self.assertListEqual(list(inj), list(outj))
        GLOBAL.clear()

    # asn1c _to_asn1()
    def test_asn1c_to_asn1(self):
        print('[<>] testing pycrate_asn1c _to_asn1() methods')
        # compile and generate the Hardcore ASN.1 module
        with open(os.path.join(_RES, 'Hardcore.asn'), 'r') as fd:
            asntext = fd.read()
        compile_text(asntext)

        # check various types
        hc = GLOBAL.MOD['HardcoreSyntax']
        hc['bs01'].REPR_VAL = b'H'  # force BIT STRING hex repr
        hc['os01'].REPR_VAL = b'H'  # force OCTET STRING hex repr
        hc['real00'].REPR_VAL = b'N'  # force REAL numeric repr
        hc['real01'].REPR_VAL = b'N'  # force REAL numeric repr
        hc['real02'].REPR_VAL = b'N'  # force REAL numeric repr
        for var, expect in {
            'null00': 'NULL',
            'bool00': 'TRUE',
            'int00': '-1',
            'int01': '0',
            'int02': '1024',
            'real00': '25386E9',   # 25.386e12
            'real01': '1024E-56',
            'real02': '-10000E1',  # -100.00e3
            'real03': '{mantissa 25386, base 10, exponent 9}',
            'real04': '{mantissa 3, base 2, exponent -128}',
            'enum01': 'eX',
            'bs00': '\'00111110000110011101101110001101\'B',
            'bs01': '\'0123456789ABCDEF\'H',
            'os00': '\'00111110000110011101101110001101\'B',
            'os01': '\'0123456789ABCDEF\'H',
            'oid01': '{0 0 13 28 59}',
            'roid01': '{28 59 2569 6533125}',
            'utim00': '1606251200Z',
            'utim01': '160625123055-0230',
            'gtim00': '2016062512+0200',
            'gtim01': '20160625124539.5290',
            'gtim02': '20160625124539.5290Z',  # fractional always '.'
            # X.680 12.14.1: doubled quotes, no spacing around the end of line
            'str00': '"abcd ""ABCD"" efgh ""EFGH"" \'test\' OK;go-there !"',
        }.items():
            print(f'[<>]  check {var}={expect}')
            self.assertEqual(hc[var]._to_asn1(hc[var]._val), expect)

        GLOBAL.clear()

    # asn1rt
    def test_asn1rt(self):
        print('[<>] testing pycrate_asn1rt')
        test_setobj_intersect()
        test_rt_base()
        test_real()
        test_rt_recursive()
        test_rt_ext_align()
        test_tag_auto()
        test_tag_explicit()
        test_ber_scan_tlv()
        test_ber_seq_ext()
        test_ber_set_ext()
        test_ber_str_frag()
        test_ber_codec_restore()
        test_ber_encode_tlv()
        test_der_set_of()
        test_der_set_of_default()
        test_der_set_ext()
        test_der_set_untagged_choice()
        test_der_named_bits()
        test_ber_named_bits_size()
        test_ber_explicit_single()
        test_ber_choice_parent()
        test_ber_bool_len()
        test_ber_int_minimal()
        test_ber_real_constructed()
        test_ber_str_alpha()
        test_ia5_del()
        test_oer_null()
        test_oer_empty()
        test_oer_empty_seq()
        test_oer_unk_ext()
        test_oer_default()
        test_oer_fixed_str()
        test_oer_oid_struct()
        test_oer_real()
        test_ieee754()
        test_real_order()
        test_real_range()
        test_real_range_minmax()
        test_ber_real_invalid()
        test_set_val_invalid()
        test_per_completion_bits()
        test_per_single_char_alpha()
        test_jer_bit_string_ext_size()
        test_jer_empty_bit_str()
        test_per_bit_str_frag()
        test_codec_options()
        test_rrc3g()
        test_lteran()
        test_nrran()
        test_tcap_map()
        test_tcap_cap()
        test_X509()
        GLOBAL.clear()
    
    # csn1
    def test_csn1(self):
        print('[<>] testing pycrate_csn1')
        test_msnetcap()
        test_mscm3()
        test_msracap()
        test_rcvnpdunumlist()
        test_msracap()
        test_si2qr()
        test_si13r()
    
    # mobile
    def test_mobile(self):
        print('[<>] testing pycrate_mobile')
        test_nas_mo()
        test_nas_mt()
        test_nas_5g()
        test_5gsid()
        test_sigtran()
        test_sccp()
        test_isup()
        test_gtpv0()
        test_gtp()
        test_gtpu()
        test_gtpc()
        test_diameter()
        test_pfcp()
        test_bssap()
    
    # real captures of S1AP and TCAP-MAP
    def test_captures(self):
        print('[<>] testing S1AP and TCAP-MAP captures')
        test_s1ap()
        test_tcapmap()
    
    # regression tests for CSN.1, csn1dir, PFCP, NAS and bundled ASN.1 specs
    def test_regressions_csn1_proto(self):
        print('[<>] testing regressions in csn1, csn1dir, mobile and asn1dir')
        test_asn1dir_ocsp_crlreason()
        test_asn1dir_efc_ac_import()
        test_asn1dir_ansi_tcap_rejectproblem()
        test_asn1dir_its_ieee1609_21()
        test_no_invalid_escape()
        test_csn1_zero_repetition()
        test_csn1_trunc_restore_cursor()
        test_csn1dir_generator_psi3_quater()
        test_csn1dir_ipa_rest_octets()
        test_csn1dir_si4_rest_octets_trunc()
        test_csn1dir_dtm_ho_ps_rr2_trunc()
        test_csn1dir_si18_container_count()
        test_csn1dir_epdan_ext_length()
        test_csn1dir_pulse_format_non_hopping()
        test_csn1dir_rcvnpdunumlist_padding()
        test_csn1dir_psi6_terminator()
        test_csn1dir_container_repetition_pd()
        test_csn1dir_mua2_n_pairs()
        test_csn1_unprocessed_ref()
        test_csn1dir_tbf_timeslot_allocation()
        test_gmr1_csn1_cell_information_field()
        test_csn1dir_nas_type4_lv_min_length()
        test_csn1_zero_width_json()
        test_csn1dir_emr_bitmap_end()
        test_csn1dir_psi16_drx_coeff()
        test_csn1_lref_restore_on_error()
        test_nas_ie_from_json_optional()
        test_nas_cag_info()
        test_5gsid_suci_sba()
    
    # mobile / GSM RR
    def test_gsmrr(self):
        print('[<>] testing GSM RR in pycrate_mobile')
        test_gsmrr_mo()
        test_gsmrr_l2_mt()
        test_gsmrr_mt()
    
    # mobile / TS 23040 SMS and TS 23038 DU encoding
    def test_sms(self):
        print('[<>] testing SMS TP-UDH in pycrate_mobile')
        test_tpudh()
    
    # GMR-1 RR protocol
    def test_gmr(self):
        print('[<>] testing GMR-1 RR in pycrate_gmr1 and pycrate_gmr1_csn1')
        test_gmr()
    
    # osmo related protocols
    def test_osmo(self):
        print('[<>] testing pycrate_osmo')
        test_sedebugmux()
    
    # crypto protocols
    def test_crypto(self):
        print('[<>] testing pycrate_crypto')
        test_ikev2()

    # efc protocols (DSRC, AutonomousCharging, InfoExchange...)
    def test_efc(self):
        print('[<>] testing pycrate_efc')
        test_efc_beacon_id()
        test_efc_bst()
        test_efc_efc_cm()
        test_efc_efc_container()
        test_efc_t_apdus()
        test_ie_usage_statement()


def test_perf_all():
    T0 = time.time()
    test_perf_core()
    test_perf_media()
    test_perf_ether()
    test_perf_asn1rt()
    test_perf_csn1()
    test_perf_mobile()
    test_perf_gsmrr()
    test_perf_sms()
    test_perf_gmr()
    test_perf_sedebugmux()
    test_perf_crypto()
    print('[<<<>>>] test_perf_all total time: %.4f' % (time.time() - T0))


if __name__ == '__main__':
    #unittest.main()
    test_perf_all()

