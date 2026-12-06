#!/usr/bin/env python3
"""Build the VROOTB01 root-policy handoff bundle without compiling the storage archive.

The kernel build normally writes tree/build/sheng-source-storage/root-policies.bin as a
side effect of build-sheng-source-storage.py, which needs the kernel's own compile records.
The bundle itself is pure data: the 544-byte signed headers and the owner anchor that the
device repository already ships under scripts/policies/<build>/. This script rebuilds it
from those files, with the same validations the archive does (board [root] digests, owner
anchor, verification records), so a payload-only CI run can produce the handoff input.

    make-root-policy-bundle.py --device DEVICE --build 26C5035r --output root-policies.bin
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    import tomli as tomllib  # type: ignore


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--device', type=Path, required=True)
    ap.add_argument('--build', default='26C5035r')
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()

    board = tomllib.loads((args.device / 'board.toml').read_text())
    root = board.get('root', {})
    expected = {
        'OS': (root.get('os_image_sha256'), root.get('os_volume_uuid')),
        'SystemOS': (root.get('systemos_image_sha256'), root.get('systemos_volume_uuid')),
        'App': (root.get('app_image_sha256'), root.get('app_volume_uuid')),
    }
    for name, (digest, uuid) in expected.items():
        if not digest or not uuid:
            sys.exit(f'board.toml [root] has no {name.lower()}_image_sha256 / _volume_uuid')
        expected[name] = (digest, uuid.upper())

    policies = args.device / 'scripts' / 'policies' / args.build
    selected = [name for name in ('OS', 'SystemOS', 'App') if (policies / name).is_dir()]
    if 'OS' not in selected or 'SystemOS' not in selected:
        sys.exit(f'{policies}: OS and SystemOS policy directories are required')

    key = (policies / selected[0] / 'trusted-key.bin').read_bytes()
    if len(key) != 395:
        sys.exit('trusted-key.bin is not a 395-byte owner anchor')
    key_sha = hashlib.sha256(key).hexdigest()

    manifests = []
    for name in selected:
        policy = policies / name
        verify = json.loads((policy / 'verification.json').read_text())
        digest, identity = expected[name]
        if not verify.get('real_c_signature_and_block_verification'):
            sys.exit(f'{name}: the verification record is not a real signing run')
        if verify.get('image_sha256') != digest or verify.get('volume_uuid') != identity:
            sys.exit(f'{name}: the verification record does not describe the board image')
        if verify.get('trusted_key_sha256') != key_sha:
            sys.exit(f'{name}: the verification record was made by a different owner key')
        if (policy / 'trusted-key.bin').read_bytes() != key:
            sys.exit(f'{name}: policies do not share one owner anchor')
        header = (policy / 'manifest.header.bin').read_bytes()
        if len(header) != 544 or header[56:88].hex() != digest:
            sys.exit(f'{name}: manifest.header.bin does not describe the board image')
        manifests.append(header)
        print(f'{name}: header 544 B, image {digest}, volume {identity}')

    cursor = 32 + 16 * len(manifests)
    table = b''
    for data in manifests:
        table += struct.pack('<QQ', cursor, len(data))
        cursor += len(data)
    bundle = struct.pack('<8sQQQ', b'VROOTB01', 1, len(manifests), cursor) + table + b''.join(manifests)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(bundle)
    print(f'bundle: {args.output} ({len(bundle)} B)')


if __name__ == '__main__':
    main()
