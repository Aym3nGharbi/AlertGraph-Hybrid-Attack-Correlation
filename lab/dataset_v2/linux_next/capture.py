"""Read-only snapshot of an existing Linux audit or Wazuh stream, with exact cursors."""
import argparse
import hashlib
import os
from pathlib import Path
import socket
import stat

from ..io_utils import load_json, sha256_file, utc_now, write_new_bytes, write_new_json

SOURCES = {
    'native-audit': Path('/var/log/audit/audit.log'),
    'archive': Path('/var/ossec/logs/archives/archives.json'),
    'alerts': Path('/var/ossec/logs/alerts/alerts.json'),
}
MAX_PREFIX = 512 * 1024**2
MAX_DELTA = 25 * 1024**2


def open_regular(path):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    handle = os.fdopen(os.open(path, flags), 'rb')
    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
        handle.close()
        raise ValueError('not a regular evidence stream')
    return handle


def digest_prefix(file, size):
    if not 0 <= size <= MAX_PREFIX:
        raise ValueError('prefix exceeds bounded read')
    sha = hashlib.sha256()
    pending = size
    last = b''
    while pending:
        block = file.read(min(pending, 1024**2))
        if not block:
            raise ValueError('prefix shortened during read')
        pending -= len(block)
        sha.update(block)
        last = block[-1:]
    if size and last != b'\n':
        raise ValueError('cursor is inside an unfinished line')
    return sha.hexdigest()


def current_identity(file):
    props = os.fstat(file.fileno())
    return props.st_dev, props.st_ino, props.st_size


def before(path, role, host, boot):
    with open_regular(path) as file:
        dev, ino, offset = current_identity(file)
        sha = digest_prefix(file, offset)
    final = path.stat(follow_symlinks=False)
    if (final.st_dev, final.st_ino) != (dev, ino) or final.st_size < offset:
        raise ValueError('stream rotated or truncated during cursor read')
    return dict(role=role, host=host, boot=boot, device=dev, inode=ino,
                offset=offset, prefix_sha256=sha, observed_utc=utc_now())


def after(path, cursor, role, host, boot):
    if (cursor['role'], cursor['host'], cursor['boot']) != (role, host, boot):
        raise ValueError('mismatched stream, host, or boot')
    with open_regular(path) as file:
        dev, ino, offset = current_identity(file)
        lower = cursor['offset']
        if type(lower) is not int or (dev, ino) != (cursor['device'], cursor['inode']):
            raise ValueError('stream rotated or does not match cursor')
        span = offset - lower
        if not 0 <= span <= MAX_DELTA:
            raise ValueError('stream truncated or capture outside byte limit')
        if digest_prefix(file, lower) != cursor['prefix_sha256']:
            raise ValueError('prefix changed since cursor')
        raw = file.read(span)
        if len(raw) != span or (span and not raw.endswith(b'\n')):
            raise ValueError('capture shortened or still contains a partial line')
        final = path.stat(follow_symlinks=False)
        if (final.st_dev, final.st_ino) != (dev, ino) or final.st_size < offset:
            raise ValueError('stream rotated or truncated during capture')
    return raw, dict(role=role, host=host, boot=boot, device=dev, inode=ino, lower=lower,
                     upper=offset, sha256=hashlib.sha256(raw).hexdigest(), observed_utc=utc_now(),
                     byte_count=span, lower_prefix_sha256=cursor['prefix_sha256'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('cursor', 'capture'))
    p.add_argument('role', choices=sorted(SOURCES))
    p.add_argument('output', type=Path)
    p.add_argument('--cursor', type=Path)
    a = p.parse_args()
    if (a.mode == 'capture') != (a.cursor is not None):
        p.error('--cursor is required only for capture')
    host = socket.gethostname()
    boot = Path('/proc/sys/kernel/random/boot_id').read_text(encoding='ascii').strip()
    source = SOURCES[a.role]
    if a.mode == 'cursor':
        write_new_json(a.output, before(source, a.role, host, boot))
        return
    payload, proof = after(source, load_json(a.cursor), a.role, host, boot)
    provenance = dict(proof, cursor_sha256=sha256_file(a.cursor), remote_execution=False)
    a.output.mkdir(parents=True, exist_ok=False)
    write_new_bytes(a.output / 'events.jsonl', payload)
    write_new_json(a.output / 'capture.json', provenance)


if __name__ == '__main__':
    main()
