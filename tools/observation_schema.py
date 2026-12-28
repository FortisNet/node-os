"""Offline only. Run in a workspace with all three sibling checkouts."""
import argparse
import json
from pathlib import Path
import re

root = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument('--write', action='store_true')
args = parser.parse_args()
schema = json.loads((root/'node-os/docs/metrics.json').read_text())
local, signed, limits = (schema[k] for k in ('local','signed','limits'))
assert len(signed) == len(limits) and len(set(local)) == len(local)
assert set(signed) <= set(local)
assert local[0] == signed[0] == 'utc'

def output(name, text):
    path = root/name
    if args.write:
        path.write_text(text)
    elif not path.exists() or text != path.read_text():
        raise SystemExit(f'out of date: {name}')

def rows(values):
    return ',\n'.join('    '+', '.join(map(str,values[i:i+5])) for i in range(0,len(values),5))

notice = '// Generated from node-os/docs/metrics.json by tools/observation_schema.py.\n'
output('node-os/orchestrator/observation_fields.h',notice+'#pragma once\n#include <cstddef>\nnamespace fortis::observations {\nenum Field : std::size_t {\n'+
       ''.join('  '+k+',\n' for k in local[1:])+'  Count\n};\ninline constexpr Field signed_fields[]{'+(',\n'+' '*len('inline constexpr Field signed_fields[]{')).join(signed[1:])+'};\n}  // namespace fortis::observations\n')
output('node/service-registration/observation_limits.h',notice+'#pragma once\n#include <cstdint>\nnamespace registration {\ninline constexpr int64_t observation_limits[]{\n'+rows(limits)+'};\n}\n')
output('vpn-page/directory/observation_limits.go',notice+'package main\n\nvar observationLimits = [...]int64{\n'+
       ''.join('\t'+', '.join(map(str,limits[i:i+5]))+',\n' for i in range(0,len(limits),5))+'}\n')
page=root/'node/src/operations/observations_page.inc'
text=page.read_text()
def cards(keys):
    return ','.join(json.dumps([local.index(k),schema['titles'][k]],separators=(',',':')) for k in keys)
vpn=set(schema['vpn'])
for group,keys in [('Worker and monitor', [k for k in local[59:] if k in vpn]),
                   ('Host and collector',[k for k in local[59:] if k not in vpn])]:
    line=" ['"+group+"',["+cards(keys)+"]],"
    text=re.sub(r"^ \['"+group+r"',.*$",lambda _:line,text,flags=re.M)
text=re.sub(r'r.length===59\|\|r.length===\d+',f'r.length===59||r.length==={len(local)}',text)
output(page,text)
output('vpn-page/statistics/metric_positions.sql','-- Generated signed summary indexes. Offline inspection of private host_samples.\nSELECT id,bucket,\n'+',\n'.join(f' nullif(metrics->>{i},-1) AS "{k}"' for i,k in enumerate(signed))+'\nFROM (SELECT id,bucket,coalesce(data,metrics) AS metrics FROM host_samples LEFT JOIN host_diagnostics USING(id,bucket));\n')
