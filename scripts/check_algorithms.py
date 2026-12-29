#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 AND MIT

"""Checks ALGORITHMS.md against the algorithms registered at runtime.

The "OpenSSL x.y" columns of ALGORITHMS.md say which provider serves an
algorithm when oqsprovider is loaded in that OpenSSL release:

  oqsprovider  oqsprovider registers it
  default      only OpenSSL's default provider does
  both         both do
  none         neither does
  -            not recorded, e.g. because the algorithm is disabled by default

oqsprovider's algorithms are matched by name, for TLS also by code point; those
of the default provider by code point for TLS and by OID otherwise, as names
differ. The OIDs of oqsprovider's algorithms are not checked. Without a column
for the OpenSSL version in use, enabled algorithms that neither provider serves
are reported, and those that both serve are noted. A release without a column is
itself a difference; a development version is not.

Run from the main folder after building oqsprovider with its default settings.
oqs-template/generate.py keeps the columns when it regenerates the tables. The
environment variable is shown as "-" if oqsprovider serves the algorithm in none
of the releases listed, as setting it would have no effect.
"""

import argparse
import collections
import os
import re
import subprocess
import sys

UNKNOWN = '-'
VERSION_COLUMN = re.compile(r'OpenSSL (\d+\.\d+)$')
SECTION = re.compile(r'<!--- OQS_TEMPLATE_FRAGMENT_(IDS|OIDS)_(START|END) -->')
VARIABLE = re.compile(r'(OQS_(?:CODEPOINT|OID)_\w+|-)(?= *\|?$)')


class Row:
    def __init__(self, section, line, cells, columns):
        self.section = section
        self.line = line
        self.name = cells[0].strip()
        self.id = cells[1].strip()
        self.enabled = cells[2].strip() == 'Yes'
        self.support = {version: cells[i].strip()
                        for i, version in columns.items() if i < len(cells)}


def split_row(line):
    return line.strip().strip('|').split('|')


def parse(text):
    """Returns the OpenSSL versions listed and the rows of all tables that have
    an "enabled" column."""
    versions, rows = [], []
    section, columns = None, None
    for number, line in enumerate(text.split('\n')):
        marker = SECTION.match(line)
        if marker:
            section = marker[1] if marker[2] == 'START' else None
            columns = None
        elif section is None or not line.startswith('|'):
            continue
        elif line.startswith('|Algorithm name'):
            header = [cell.strip() for cell in split_row(line)]
            columns = None
            if 'enabled' in header:
                columns = {i: m[1] for i, m in
                           enumerate(map(VERSION_COLUMN.match, header)) if m}
                versions += [v for v in columns.values() if v not in versions]
        elif columns is not None and not line.startswith('|--'):
            rows.append(Row(section, number, split_row(line), columns))
    return versions, rows


def write_columns(text, versions, support):
    """Returns text with one column per version after the "enabled" column.
    support maps (section, name) to a dict of version to cell value."""
    versions = sorted(versions, key=lambda v: [int(n) for n in v.split('.')])
    lines = text.split('\n')
    old_versions, rows = parse(text)

    def rewrite(number, values):
        cells = lines[number].strip().strip('|').split('|')
        cells[3:3 + len(old_versions)] = values
        lines[number] = '|' + '|'.join(cells) + '|'

    by_line = {row.line: row for row in rows}
    section = None
    for number, line in enumerate(lines):
        marker = SECTION.match(line)
        if marker:
            section = marker[1] if marker[2] == 'START' else None
        elif section and line.startswith('|Algorithm name') and \
                '| enabled |' in line:
            rewrite(number, [f' OpenSSL {v} ' for v in versions])
            rewrite(number + 1, [':-----------:'] * len(versions))
        elif number in by_line:
            cells = support.get((section, by_line[number].name), {})
            rewrite(number, [f' {cells.get(v, UNKNOWN)} ' for v in versions])
    return write_variables('\n'.join(lines))


def write_variables(text):
    """Returns text with the environment variable of each algorithm, or "-" if
    oqsprovider serves it in none of the releases listed."""
    lines = text.split('\n')
    rows = parse(text)[1]
    by_line = {row.line: row for row in rows}
    # The OID table of the KEMs has no columns: use those of the code points.
    signatures = signature_names(rows)
    kems = {row.name: row for row in rows
            if row.section == 'IDS' and row.name not in signatures}
    section = None
    for number, line in enumerate(lines):
        marker = SECTION.match(line)
        if marker:
            section = marker[1] if marker[2] == 'START' else None
        elif section and line.startswith('| '):
            name = split_row(line)[0].strip()
            row = by_line.get(number) or kems.get(name)
            served = set(row.support.values()) - {UNKNOWN} if row else set()
            if served and not served & {'oqsprovider', 'both'}:
                variable = UNKNOWN
            else:
                prefix = 'CODEPOINT' if section == 'IDS' else 'OID'
                variable = f'OQS_{prefix}_{name.upper()}'
            lines[number] = VARIABLE.sub(variable, line)
    return '\n'.join(lines)


def carry_over(old, new):
    """Returns the regenerated text new with the columns recorded in old."""
    versions, rows = parse(old)
    if not versions:
        return new
    return write_columns(new, versions,
                         {(row.section, row.name): row.support for row in rows})


class Registered:
    """What oqs_list_algorithms reports."""

    def __init__(self, listing):
        # Both are keyed by (provider, kind)
        self.names = collections.defaultdict(set)  # lower-case names
        self.code_points = collections.defaultdict(dict)  # code point: name
        for line in listing.splitlines():
            fields = line.split('\t')
            if fields[0] == 'openssl':
                self.openssl = fields[1]
                continue
            key = tuple(fields[:2])
            self.names[key].update(fields[2].lower().split(':'))
            if len(fields) == 4:
                self.code_points[key][int(fields[3], 0)] = fields[2]
        self.version = '.'.join(self.openssl.split('.')[:2])

    def support(self, row, is_signature):
        """Returns the column value for a row of ALGORITHMS.md."""
        if not row.enabled:
            return UNKNOWN
        if row.section == 'IDS':
            kind = 'sigalg' if is_signature else 'group'
            code_point = int(row.id, 0)
            oqs = self.code_points[('oqsprovider', kind)].get(
                code_point, '').lower() == row.name.lower()
            default = code_point in self.code_points[('default', kind)]
        else:
            oqs = row.name.lower() in self.names[('oqsprovider', 'signature')]
            default = row.id in self.names[('default', 'signature')]
        return {(True, True): 'both', (True, False): 'oqsprovider',
                (False, True): 'default', (False, False): 'none'}[oqs, default]


def list_registered(build_dir):
    # Environment variables can change code points and withdraw algorithms.
    env = {k: v for k, v in os.environ.items() if not k.startswith('OQS_')}
    env['OPENSSL_MODULES'] = os.path.join(build_dir, 'lib')
    return subprocess.run(
        [os.path.join(build_dir, 'test', 'oqs_list_algorithms'), 'oqsprovider',
         os.path.join('test', 'oqs.cnf')],
        env=env, check=True, stdout=subprocess.PIPE,
        universal_newlines=True).stdout


def signature_names(rows):
    return {row.name for row in rows if row.section == 'OIDS'}


def compare_support(rows, registered, check_support):
    """Returns the differences in which provider serves an algorithm, and notes
    that are not differences."""
    differences, notes = [], []
    signatures = signature_names(rows)
    for row in rows:
        table = 'code points' if row.section == 'IDS' else 'OIDs'
        old = row.support.get(registered.version, UNKNOWN)
        new = registered.support(row, row.name in signatures)
        if check_support:
            if old != new:
                differences.append(f'{row.name} ({table}): '
                                   f'listed as "{old}", now "{new}"')
        elif new == 'none':
            differences.append(f'{row.name} ({table}): '
                               'served by neither provider')
        elif new == 'both':
            notes.append(f'{row.name} ({table}): served by both providers')
    return differences, notes


def compare_identifiers(rows, registered, all_enabled=False):
    """Returns the differences in names and TLS code points. Algorithms listed
    as disabled may be registered only if all_enabled is set."""
    differences = []
    listed = {row.name.lower(): int(row.id, 0) for row in rows
              if row.section == 'IDS'}
    disabled = {row.name.lower() for row in rows if not row.enabled}
    for kind in ('group', 'sigalg'):
        for code_point, name in sorted(
                registered.code_points[('oqsprovider', kind)].items()):
            if name.lower() in listed:
                expected = listed[name.lower()]
                if expected != code_point:
                    differences.append(f'{name}: TLS {kind} listed as '
                                       f'0x{expected:04x}, now '
                                       f'0x{code_point:04x}')
            elif name.lower() not in disabled:
                differences.append(f'{name}: TLS {kind} 0x{code_point:04x} '
                                   'is not listed')
    known = {row.name.lower() for row in rows}
    for kind in ('kem', 'signature'):
        differences += [f'{name}: {kind} is not listed' for name in
                        sorted(registered.names[('oqsprovider', kind)] - known)]
        if not all_enabled:
            differences += [
                f'{name}: {kind} is listed as disabled, but registered'
                for name in
                sorted(registered.names[('oqsprovider', kind)] & disabled)]
    return differences


def update(text, registered):
    """Returns text with the column of the OpenSSL release in use."""
    versions, rows = parse(text)
    signatures = signature_names(rows)
    for row in rows:
        row.support[registered.version] = \
            registered.support(row, row.name in signatures)
    return write_columns(text, set(versions) | {registered.version},
                         {(row.section, row.name): row.support for row in rows})


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument('--build-dir', default='_build')
    parser.add_argument('--algorithms-md', default='ALGORITHMS.md')
    parser.add_argument('--listing', help='read the output of '
                        'oqs_list_algorithms from this file')
    parser.add_argument('--all-enabled', action='store_true',
                        help='accept algorithms listed as disabled: for builds'
                        '\nwith all algorithms enabled, as in the release test')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--update', action='store_true', help='write the '
                       'column of the OpenSSL release in use, adding it if new')
    group.add_argument('--warn-only', action='store_true',
                       help='exit successfully even if there are differences;\n'
                       'failing to list the algorithms remains an error')
    args = parser.parse_args(argv)

    if args.listing:
        with open(args.listing, encoding='utf-8') as f:
            listing = f.read()
    else:
        listing = list_registered(args.build_dir)
    registered = Registered(listing)
    with open(args.algorithms_md, encoding='utf-8') as f:
        text = f.read()
    versions, rows = parse(text)
    prefix, note_prefix = '', ''
    if args.warn_only and os.environ.get('GITHUB_ACTIONS'):
        prefix, note_prefix = '::warning::', '::notice::'

    differences = compare_identifiers(rows, registered, args.all_enabled)
    if args.update:
        if '-' in registered.openssl:
            print(f'OpenSSL {registered.openssl} is not a release: '
                  f'{args.algorithms_md} not updated.')
            return 1
        if not differences:
            # A reduced build shows up here as many algorithms not served.
            for change in compare_support(rows, registered,
                                          registered.version in versions)[0]:
                print(change)
            with open(args.algorithms_md, 'w', encoding='utf-8',
                      newline='\n') as f:
                f.write(update(text, registered))
            print(f'{args.algorithms_md} updated for OpenSSL '
                  f'{registered.openssl}.')
            return 0
        hint = f'{args.algorithms_md} not updated: run ' \
            'oqs-template/generate.py first.'
    else:
        check_support = registered.version in versions
        if not check_support:
            print(f'{args.algorithms_md} has no column for OpenSSL '
                  f'{registered.version}: not checking which provider serves '
                  'an algorithm, only that one does.')
            if '-' not in registered.openssl:
                differences.append(
                    f'{args.algorithms_md} has no column for this release')
        support, notes = compare_support(rows, registered, check_support)
        differences += support
        for note in notes:
            print(f'{note_prefix}OpenSSL {registered.openssl}: note: {note}')
        hint = 'If intended, describe the change in RELEASE.md and run ' \
            'scripts/check_algorithms.py --update.'

    for difference in differences:
        print(f'{prefix}OpenSSL {registered.openssl}: {difference}')
    if differences:
        print(hint)
        return 0 if args.warn_only else 1
    print(f'{args.algorithms_md} matches the algorithms registered with '
          f'OpenSSL {registered.openssl}.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
