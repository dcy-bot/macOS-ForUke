#!/usr/bin/env python3
"""Regenerate the [userdata] .vroot block tables from the decrypted IPSW disk images.

The signed 544-byte headers and anchors are committed under
scripts/policies/<build>/<NAME>/, but the block hash tables (hashes.bin, 32 bytes
per 4096-byte block) are a local input of the userdata image and are not in git.
They are a pure function of the image bytes, so this script rebuilds them and
checks them against both the board's image digest and the signed header's
hash_table_sha256 before writing them next to the headers.

    make-vroot-tables.py --device DEVICE --build 26C5035r --window OS=IMAGE [--window ...]
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    import tomli as tomllib  # type: ignore

BLOCK = 4096


def image_digest_and_table(path: Path, table_path: Path):
    image_hash = hashlib.sha256()
    table_hash = hashlib.sha256()
    count = 0
    with path.open('rb') as f, table_path.open('wb') as table:
        while True:
            data = f.read(BLOCK)
            if not data:
                break
            image_hash.update(data)
            digest = hashlib.sha256(data).digest()
            table_hash.update(digest)
            table.write(digest)
            count += 1
    return image_hash.hexdigest(), table_hash.digest(), count


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--device', type=Path, required=True, help='device repository checkout')
    ap.add_argument('--build', default='26C5035r')
    ap.add_argument('--window', action='append', required=True, metavar='NAME=IMAGE')
    args = ap.parse_args()

    board = tomllib.loads((args.device / 'board.toml').read_text())
    root = board.get('root', {})
    expected = {
        'OS': ('os_image_sha256', root.get('os_image_sha256')),
        'SystemOS': ('systemos_image_sha256', root.get('systemos_image_sha256')),
        'App': ('app_image_sha256', root.get('app_image_sha256')),
    }
    key_names = {'OS': 'os', 'SystemOS': 'systemos', 'App': 'app'}
    policies = args.device / 'scripts' / 'policies' / args.build
    failures = 0
    for spec in args.window:
        name, _, image_text = spec.partition('=')
        image = Path(image_text)
        if not name or not image.is_file():
            sys.exit(f'--window {spec}: expected NAME=IMAGE and an existing file')
        digest_name, pinned = expected.get(name, (None, None))
        if not pinned:
            sys.exit(f'board.toml [root] has no {digest_name} for window {name}')
        policy_dir = policies / name
        header = (policy_dir / 'manifest.header.bin').read_bytes()
        if len(header) != 544:
            sys.exit(f'{header}: {policy_dir / "manifest.header.bin"} is not a 544-byte signed header')
        table = policy_dir / 'hashes.bin'
        digest, table_digest, count = image_digest_and_table(image, table)
        header_image = header[56:88].hex()
        header_table = header[88:120].hex()
        ok = True
        if digest != pinned:
            print(f'{name}: image sha256 {digest} != board pin {pinned}')
            ok = False
        if header_image != digest:
            print(f'{name}: image sha256 {digest} != signed header {header_image}')
            ok = False
        if header_table != table_digest.hex():
            print(f'{name}: table sha256 {table_digest.hex()} != signed header {header_table}')
            ok = False
        print(f'{name}: {count} blocks, image {digest}, table {table} ({table.stat().st_size} B), ok={ok}')
        if not ok:
            failures += 1
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
