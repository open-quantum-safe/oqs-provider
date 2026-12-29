#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 AND MIT

"""Tests check_algorithms.py on a small table; needs no build."""

import contextlib
import io
import os
import tempfile
import unittest

import check_algorithms as ca

TABLE = '''Text
<!--- OQS_TEMPLATE_FRAGMENT_IDS_START -->
|Algorithm name | default ID | enabled | environment variable |
|---------------|:----------:|:-------:|----------------------|
| kem1 | 65024 | Yes | OQS_CODEPOINT_KEM1 |
| stdkem | 0x0200 | Yes | OQS_CODEPOINT_STDKEM |
| sig1 | 0xfe01 |Yes| OQS_CODEPOINT_SIG1
<!--- OQS_TEMPLATE_FRAGMENT_IDS_END -->
<!--- OQS_TEMPLATE_FRAGMENT_OIDS_START -->
|Algorithm name |    default OID    | enabled | environment variable |
|---------------|:-----------------:|:-------:|----------------------|
| sig1 | 1.2.3 |Yes| OQS_OID_SIG1
| sig2 | 1.2.4 |No| OQS_OID_SIG2

|Algorithm name |    default OID    | environment variable |
|---------------|:-----------------:|----------------------|
| kem1 | NULL | OQS_OID_KEM1
| stdkem | 1.2.5 | OQS_OID_STDKEM
<!--- OQS_TEMPLATE_FRAGMENT_OIDS_END -->
'''

# The signature algorithm 0x0200 must not be mistaken for the group 0x0200.
LISTING = '''openssl\t4.1.0
oqsprovider\tkem\tkem1
oqsprovider\tsignature\tsig1
oqsprovider\tgroup\tkem1\t0xfe00
oqsprovider\tsigalg\tsig1\t0xfe01
default\tkem\tSTD-KEM:STDKEM
default\tsignature\tRSA:1.2.9
default\tgroup\tSTDKEM\t0x0200
default\tsigalg\trsa\t0x0200
'''


def update(text, listing):
    return ca.update(text, ca.Registered(listing))


def check(text, listing):
    registered = ca.Registered(listing)
    versions, rows = ca.parse(text)
    return ca.compare_identifiers(rows, registered) + ca.compare_support(
        rows, registered, registered.version in versions)[0]


class CheckAlgorithms(unittest.TestCase):
    def setUp(self):
        self.table = update(TABLE, LISTING)

    def values(self, text):
        return {(row.section, row.name): row.support for row in
                ca.parse(text)[1]}

    def test_columns(self):
        self.assertEqual(self.values(self.table), {
            ('IDS', 'kem1'): {'4.1': 'oqsprovider'},
            ('IDS', 'stdkem'): {'4.1': 'default'},
            ('IDS', 'sig1'): {'4.1': 'oqsprovider'},
            ('OIDS', 'sig1'): {'4.1': 'oqsprovider'},
            ('OIDS', 'sig2'): {'4.1': '-'}})
        self.assertEqual(check(self.table, LISTING), [])

    def test_versions_are_sorted_and_kept(self):
        text = update(self.table, LISTING.replace('4.1.0', '4.10.0'))
        text = update(text, LISTING.replace('4.1.0', '3.5.7'))
        self.assertEqual(ca.parse(text)[0], ['3.5', '4.1', '4.10'])
        self.assertEqual(self.values(text)['IDS', 'stdkem'],
                         {'3.5': 'default', '4.1': 'default',
                          '4.10': 'default'})
        self.assertEqual(update(text, LISTING), text)

    def test_carry_over(self):
        self.assertEqual(ca.carry_over(TABLE, TABLE), TABLE)
        self.assertEqual(ca.carry_over(self.table, TABLE), self.table)
        new = TABLE.replace('| kem1 | 65024', '| kem0 | 65030 | Yes | X |\n'
                            '| kem1 | 65024')
        self.assertEqual(
            self.values(ca.carry_over(self.table, new))['IDS', 'kem0'],
            {'4.1': '-'})

    def test_variables(self):
        def variables(text):
            return [line.strip('|').split('|')[-1].strip()
                    for line in text.split('\n') if line.startswith('| ')]

        self.assertEqual(variables(self.table), [
            'OQS_CODEPOINT_KEM1', '-', 'OQS_CODEPOINT_SIG1',
            'OQS_OID_SIG1', 'OQS_OID_SIG2', 'OQS_OID_KEM1', '-'])
        # One release in which oqsprovider serves the algorithm is enough.
        served = LISTING.replace('4.1.0', '3.5.0').replace(
            'default\tgroup\tSTDKEM', 'oqsprovider\tgroup\tstdkem')
        self.assertEqual(variables(update(self.table, served)),
                         variables(TABLE))

    def test_both_and_none(self):
        both = LISTING + 'default\tgroup\tOther\t0xfe00\n'
        self.assertIn('kem1 (code points): listed as "oqsprovider", now "both"',
                      check(self.table, both))
        none = LISTING.replace('default\tgroup\tSTDKEM\t0x0200\n', '')
        self.assertEqual(check(self.table, none), [
            'stdkem (code points): listed as "default", now "none"'])
        self.assertEqual(check(TABLE, none), [
            'stdkem (code points): served by neither provider'])

    def test_changed_code_point(self):
        self.assertIn('kem1: TLS group listed as 0xfe00, now 0xfe09',
                      check(self.table, LISTING.replace('0xfe00', '0xfe09')))

    def test_unlisted(self):
        listing = LISTING + ('oqsprovider\tkem\tkem2\n'
                             'oqsprovider\tgroup\tkem2\t0xfe02\n')
        self.assertEqual(check(self.table, listing), [
            'kem2: TLS group 0xfe02 is not listed', 'kem2: kem is not listed'])

    def test_disabled(self):
        listing = LISTING + ('oqsprovider\tsignature\tsig2\n'
                             'oqsprovider\tsigalg\tsig2\t0xfe03\n')
        self.assertEqual(check(self.table, listing), [
            'sig2: signature is listed as disabled, but registered'])
        self.assertEqual(self.run_main(self.table, listing)[0], 1)
        self.assertEqual(
            self.run_main(self.table, listing, '--update')[::2],
            (1, self.table))
        # The release test also builds the variants disabled by default.
        self.assertEqual(
            self.run_main(self.table, listing, '--all-enabled')[0], 0)
        disabled = self.table.replace('| 1.2.3 |Yes|', '| 1.2.3 |No|')
        self.assertIn('sig1 (OIDs): listed as "oqsprovider", now "-"',
                      check(disabled, LISTING))

    def run_main(self, text, listing, *args):
        """Returns the exit code, the output and the resulting file."""
        with tempfile.TemporaryDirectory() as tmp:
            table = os.path.join(tmp, 'table')
            registered = os.path.join(tmp, 'listing')
            for path, content in ((table, text), (registered, listing)):
                with open(path, 'w', encoding='utf-8', newline='\n') as f:
                    f.write(content)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                code = ca.main(['--algorithms-md', table,
                                '--listing', registered, *args])
            with open(table, encoding='utf-8') as f:
                return code, output.getvalue(), f.read()

    def test_main_exit_codes(self):
        changed = LISTING.replace('0xfe00', '0xfe09')
        self.assertEqual(self.run_main(self.table, LISTING)[0], 0)
        self.assertEqual(self.run_main(self.table, changed)[0], 1)
        self.assertEqual(
            self.run_main(self.table, changed, '--warn-only')[0], 0)

    def test_main_update(self):
        code, _, text = self.run_main(TABLE, LISTING, '--update')
        self.assertEqual((code, text), (0, self.table))
        # Changed values are shown before they are written.
        reduced = LISTING.replace('default\tgroup\tSTDKEM\t0x0200\n', '')
        code, output, _ = self.run_main(self.table, reduced, '--update')
        self.assertEqual(code, 0)
        self.assertIn('stdkem (code points): listed as "default", now "none"',
                      output)
        _, output, _ = self.run_main(TABLE, reduced, '--update')
        self.assertIn('stdkem (code points): served by neither provider',
                      output)
        self.assertNotIn('kem1', output)
        # Nothing is written for wrong code points or unreleased versions.
        for listing in (LISTING.replace('0xfe00', '0xfe09'),
                        LISTING.replace('4.1.0', '4.2.0-dev')):
            code, _, text = self.run_main(TABLE, listing, '--update')
            self.assertEqual((code, text), (1, TABLE))

    def test_main_notes_overlap(self):
        both = LISTING.replace('4.1.0', '4.2.0-dev') + \
            'default\tgroup\tOther\t0xfe00\n'
        code, output, _ = self.run_main(self.table, both)
        self.assertEqual(code, 0)
        self.assertIn('kem1 (code points): served by both providers', output)

    def test_main_release_without_column(self):
        release = LISTING.replace('4.1.0', '4.2.0')
        code, output, _ = self.run_main(self.table, release)
        self.assertEqual(code, 1)
        self.assertIn('has no column for this release', output)
        self.assertEqual(
            self.run_main(self.table, release, '--warn-only')[0], 0)
        development = LISTING.replace('4.1.0', '4.2.0-dev')
        self.assertEqual(self.run_main(self.table, development)[0], 0)

    def test_published_list(self):
        # Both tables have the same columns. New algorithms may still be "-".
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            os.pardir, 'ALGORITHMS.md')
        with open(path, encoding='utf-8') as f:
            text = f.read()
        versions, rows = ca.parse(text)
        self.assertTrue(versions)
        for row in rows:
            self.assertEqual(list(row.support), versions, row.name)
            self.assertLessEqual(
                set(row.support.values()),
                {'oqsprovider', 'default', 'both', 'none', '-'}, row.name)
        self.assertEqual(ca.write_variables(text), text)


if __name__ == '__main__':
    unittest.main()
