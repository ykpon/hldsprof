#!/usr/bin/env python
"""Resolve the raw HLDS JSON on a machine with the matching ELF files and binutils."""
from __future__ import print_function

import argparse
import bisect
import collections
import json
import os
import re
import subprocess
import sys


SYMBOL = re.compile(r'^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+[tTwW]\s+(.+)$')


def command(args):
    with open(os.devnull, 'wb') as discard:
        try:
            return subprocess.check_output(args, stderr=discard).decode('utf-8', 'replace')
        except (subprocess.CalledProcessError, OSError):
            return ''


class Elf(object):
    def __init__(self, path):
        self.loads = []
        for line in command(['readelf', '-Wl', '--', path]).splitlines():
            fields = line.split()
            if len(fields) >= 8 and fields[0] == 'LOAD' and 'E' in fields[6:-1]:
                offset, vaddr, _, filesz = [int(value, 16) for value in fields[1:5]]
                self.loads.append((offset, vaddr, filesz))
        spans = {}
        for options in ([], ['--dynamic']):
            for line in command(['nm', '-nS', '--defined-only', '--demangle'] +
                                options + ['--', path]).splitlines():
                match = SYMBOL.match(line)
                if match:
                    start, size, name = match.groups()
                    start, size = int(start, 16), int(size, 16)
                    if size and (start not in spans or spans[start][0] < size):
                        spans[start] = size, name
        self.starts = sorted(spans)
        self.spans = spans

    def function(self, pc, mapping):
        file_pc = mapping['offset'] + pc - mapping['begin']
        for offset, vaddr, filesz in self.loads:
            # A mapping can start at the page containing p_offset.
            if offset <= file_pc < offset + filesz:
                address = vaddr + file_pc - offset
                index = bisect.bisect_right(self.starts, address) - 1
                if index >= 0:
                    start = self.starts[index]
                    size, name = self.spans[start]
                    if address < start + size:
                        return name
        return None


def make_index(rows):
    ordered = sorted(rows, key=lambda row: row['begin'])
    return [row['begin'] for row in ordered], ordered


def find_range(pc, index):
    starts, rows = index
    i = bisect.bisect_right(starts, pc) - 1
    if i >= 0 and pc < rows[i]['end']:
        return rows[i]
    return None


def make_resolver(source, files):
    jit = make_index(source['jit'])
    code = make_index(source['maps'])
    cache = {}

    def lookup(pc):
        if pc not in cache:
            pawn = find_range(pc, jit)
            mapping = find_range(pc, code)
            if pawn:
                cache[pc] = (pawn['plugin'], None)
            elif mapping:
                path = mapping['path']
                elf = files.get(path)
                label = path if path else '[anonymous]'
                cache[pc] = (label, elf.function(pc, mapping) if elf else None)
            else:
                cache[pc] = ('[unmapped]', None)
        return cache[pc]

    return lookup


def resolve(pc, source, files):
    return make_resolver(source, files)(pc)


def aggregate(source, files, start=None, end=None, lookup=None, limit=40):
    lookup = lookup or make_resolver(source, files)
    functions = collections.Counter()
    components = collections.Counter()
    samples = source['samples']
    if start is not None:
        left = bisect.bisect_left(samples, [start])
        right = bisect.bisect_left(samples, [end])
        samples = samples[left:right]
    for _, pc in samples:
        component, function = lookup(pc)
        functions[(component, function)] += 1
        components[component] += 1
    count = len(samples)
    return {
        'sample_count': count,
        'components': [{'component': name, 'samples': n, 'percent': round(100.0 * n / count, 2)}
                       for name, n in sorted(components.items(), key=lambda x: (-x[1], x[0]))],
        'functions': [{'component': key[0], 'function': key[1], 'samples': n,
                       'percent': round(100.0 * n / count, 2)}
                      for key, n in sorted(functions.items(),
                                          key=lambda x: (-x[1], x[0][0], x[0][1] or ''))[:limit]],
    }


def label(path):
    filename = os.path.basename(path)
    if '_amxx_i386.so' in filename:
        return 'amxx_module'
    if '/addons/' in path:
        return 'metamod_extension'
    if filename in ('hlds_linux', 'engine_i486.so', 'engine_i686.so', 'engine_amd.so'):
        return 'hlds'
    if filename in ('cs.so', 'cs_i386.so'):
        return 'game_dll'
    return 'native_library'


def summarize(source, root):
    paths = sorted(set(row['path'] for row in source['maps'] if row['path'].startswith('/')))
    files = {}
    inventory = []
    for path in paths:
        local = os.path.join(root, path.lstrip('/')) if root else path
        elf = Elf(os.path.abspath(local)) if os.path.isfile(local) else None
        files[path] = elf
        inventory.append({'path': path, 'kind': label(path),
                          'has_function_symbols': bool(elf and elf.starts)})
    lookup = make_resolver(source, files)
    cpu = aggregate(source, files, lookup=lookup)
    if source['duration_ms'] > 0 and not source['sampling']['overwritten']:
        bins = [0] * 60
        for timestamp, _ in source['samples']:
            index = int(timestamp * len(bins) / source['duration_ms'])
            bins[max(0, min(len(bins)-1, index))] += 1
        cpu['samples_by_time'] = bins
    sampling = source['sampling']
    for row in cpu['components'] + cpu['functions']:
        if not sampling['overwritten']:
            row['estimated_cpu_ms'] = round(
                source['main_thread_cpu_ms'] * row['samples'] / cpu['sample_count'], 3)
    frames = source['frames']
    for gap in frames['slowest']:
        gap['wall_minus_thread_cpu_ms'] = round(max(0, gap['wall_ms'] - gap['thread_cpu_ms']), 3)
        gap['cpu'] = aggregate(source, files, gap['start_ms'], gap['end_ms'],
                               lookup=lookup, limit=8)
    for row in source['scopes']:
        if row['calls']:
            row['avg_wall_ms'] = round(row['total_wall_ms'] / row['calls'], 3)
    summary = dict(source)
    for key in ('maps', 'jit', 'samples'):
        summary.pop(key)
    summary['scope_timing'] = sorted(source['scopes'], key=lambda row: row['max_wall_ms'], reverse=True)
    summary.pop('scopes')
    summary['native_inventory'] = inventory
    summary['cpu'] = cpu
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', help='raw hp-*.json')
    parser.add_argument('--root', help='directory holding a copy of the captured absolute paths')
    args = parser.parse_args(argv)
    try:
        with open(args.capture, 'rb') as f:
            source = json.load(f)
        if source.get('schema') != 1 or 'samples' not in source:
            raise ValueError('expected a raw HLDS profile (schema 1)')
        print(json.dumps(summarize(source, args.root), sort_keys=True, indent=2, ensure_ascii=True))
    except (IOError, OSError, ValueError, KeyError) as error:
        parser.exit(1, 'hldsprof: {}\n'.format(error))
    return 0


if __name__ == '__main__':
    sys.exit(main())
