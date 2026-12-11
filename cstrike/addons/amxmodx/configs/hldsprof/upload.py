#!/usr/bin/env python
"""Symbolize one trusted local HLDS capture and publish a path-free summary."""
from __future__ import print_function
import json
import os
import re
import subprocess
import sys
import tempfile
import time

from symbolize import summarize

SITE = 'https://amxprof.hmm.su'
HERE = os.path.dirname(os.path.abspath(__file__))


def publish(data, token):
    # curl 7.29 on CentOS 7 supports TLS verification via the host CA store.
    args = ['/usr/bin/curl', '-q', '--silent', '--show-error', '--connect-timeout', '5',
            '--max-time', '20', '--config', '-', '--header', 'Content-Type: application/json',
            '--data-binary', '@-', '--write-out', '\n%{http_code}', SITE + '/api/reports']
    # Keep the bearer token out of argv and out of server logs.
    with tempfile.NamedTemporaryFile() as body:
        body.write(data)
        body.flush()
        args[args.index('@-')] = '@' + body.name
        config = ('header = "Authorization: Bearer %s"\n' % token).encode('ascii')
        for attempt in range(3):
            proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    close_fds=True)
            output = proc.communicate(config)[0].decode('ascii', 'replace')
            response, _, status = output.rpartition('\n')
            if proc.returncode == 0 and status in ('200', '201') and re.match(r'^[a-f0-9]{32}\Z', response):
                return response
            if status in ('401', '403'):
                raise SystemExit(13)
            if status.startswith('4') and status != '429':
                raise SystemExit(14)
            if attempt < 2:
                time.sleep(2 ** attempt)
    raise SystemExit(15)


def export(source):
    report = summarize(source, None)
    report.pop('pid', None)
    for row in report['native_inventory']:
        row['path'] = os.path.basename(row['path'])
    for cpu in [report['cpu']] + [gap['cpu'] for gap in report['frames']['slowest']]:
        for row in cpu['components'] + cpu['functions']:
            row['component'] = os.path.basename(row['component'])
    return json.dumps(report, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')


def main(path):
    os.umask(0o077)
    os.closerange(3, 65536)
    try:
        os.nice(10)
    except OSError:
        pass
    with open(os.path.join(HERE, 'upload.key'), 'rb') as f:
        token = f.read(128).decode('ascii').strip()
    if not re.match(r'^[0-9a-f]{64}\Z', token):
        return 12
    with open(path, 'rb') as f:
        source = json.load(f)
    if source.get('schema') != 1 or 'samples' not in source:
        return 11
    report_id = publish(export(source), token)
    with tempfile.NamedTemporaryFile(dir=os.path.dirname(os.path.abspath(path)), delete=False) as receipt:
        receipt.write(report_id.encode('ascii'))
    os.rename(receipt.name, path + '.link')
    if sys.stdout.isatty():
        print(SITE + '/r/' + report_id)
    return 0


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('Usage: python upload.py hp-UNIXTIME-PID-N.json')
    sys.exit(main(sys.argv[1]))
