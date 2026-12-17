#!/usr/bin/env python3

# Enables all signature algorithms in oqs-template/generate.yml, for the
# release test. Variants disabled by default but usable in TLS have no code
# points: they and their hybrids get 'auto' ones, which generate.py assigns.
# The file is rewritten without its comments; release-test.sh restores it.

import yaml

GENERATE_YML = 'oqs-template/generate.yml'

class Auto(str):
    pass

# generate.py only recognizes quoted 'auto' code points
yaml.SafeDumper.add_representer(
    Auto, lambda dumper, value: dumper.represent_scalar('tag:yaml.org,2002:str', value, style="'"))

with open(GENERATE_YML, encoding='utf-8') as f:
    config = yaml.safe_load(f)

for family in config['sigs']:
    for i, variant in enumerate(family['variants']):
        if variant.get('enable') is False and variant.get('enable_tls') is True:
            for hybrid in variant.get('mix_with', []) or []:
                hybrid['code_point'] = Auto('auto')
            # generate.py expects a variant's code point before its hybrids'
            variant = family['variants'][i] = {'code_point': Auto('auto'), **variant}
        variant['enable'] = True

with open(GENERATE_YML, 'w', encoding='utf-8') as f:
    yaml.safe_dump(config, f, sort_keys=False)