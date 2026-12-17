#!/usr/bin/env python3
"""Reproduce the pinned scratch OCI image using only verified local inputs."""

import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

VERSION = '1.14.3'
REVISION = '17fceec6d93fd1dde5ba6888c363f131ff6d647f'
ASSET = f'coredns_{VERSION}_linux_arm64.tgz'
ARCHIVE = '930414c65664749b051535304c0e32da295d991c57863b223e0072299ca446b9'
SIDECAR = '9e753d3328c0add8ef0e35e33b12d515df0bbd1867e3a7c89a820e65474e82a6'
ELF = 'a0be319019205f7e62ce3f25911dda4dc8fd1c13cdab9d6eb81729fce91e3de1'
LICENSE = 'f0530760b1e2ffcf23df322db638ee06d06fc07fead0ed3ddd710f2e224698a9'
EXPECTED = 'sha256:bb73ad00c5fcd87ae73fd699c102d7de07ffa761d6d1a1f4ac78ee945c1c3ce7'
MEDIA = 'application/vnd.oci.image.'
NAME = 'worca-coredns-1.14.3-arm64'
LAYOUT = b'{"imageLayoutVersion":"1.0.0"}'


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('ascii')


def checked(path, expected):
    data = path.read_bytes()
    if digest(data) != expected:
        raise ValueError(f'digest mismatch: {path.name}')
    return data


def descriptor(data, kind):
    return {'digest': digest(data), 'mediaType': MEDIA + kind, 'size': len(data)}


def index(manifest):
    return canonical({'schemaVersion': 2, 'mediaType': MEDIA + 'index.v1+json', 'manifests': [
        {**manifest, 'platform': {'architecture': 'arm64', 'os': 'linux'},
         'annotations': {'org.opencontainers.image.ref.name': NAME}}]})


def verify(dest):
    blobs = dest / 'blobs' / 'sha256'
    manifest = checked(blobs / EXPECTED.removeprefix('sha256:'), EXPECTED)
    if ((dest / 'oci-layout').read_bytes() != LAYOUT or
            (dest / 'index.json').read_bytes() != index(descriptor(manifest, 'manifest.v1+json'))):
        raise ValueError('OCI layout or index mismatch')
    image = json.loads(manifest)
    for desc in [image['config'], *image['layers']]:
        data = checked(blobs / desc['digest'].removeprefix('sha256:'), desc['digest'])
        if len(data) != desc['size']:
            raise ValueError('OCI blob size mismatch')
    return EXPECTED


def build(src, dest):
    asset = checked(src / ASSET, 'sha256:' + ARCHIVE)
    sidecar = checked(src / (ASSET + '.sha256'), 'sha256:' + SIDECAR)
    if sidecar.decode('ascii').split() != [ARCHIVE, ASSET]:
        raise ValueError('upstream checksum mismatch')
    with tarfile.open(fileobj=io.BytesIO(asset), mode='r:gz') as tar:
        member, = tar.getmembers()
        if member.name != 'coredns' or not member.isreg() or member.pax_headers:
            raise ValueError('unexpected upstream archive member')
        elf = tar.extractfile(member).read()
    if digest(elf) != 'sha256:' + ELF or elf[:6] != b'\x7fELF\x02\x01' or elf[18:20] != b'\xb7\x00':
        raise ValueError('unexpected executable hash or non-AArch64 ELF')
    license_bytes = checked(src / 'LICENSE', 'sha256:' + LICENSE)

    scratch = io.BytesIO()
    with tarfile.open(fileobj=scratch, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        for name, contents, mode in [('LICENSE', license_bytes, 0o444), ('coredns', elf, 0o555)]:
            entry = tarfile.TarInfo(name)  # root ownership, zero mtime, no extended attributes
            entry.size, entry.mode = len(contents), mode
            tar.addfile(entry, io.BytesIO(contents))
    raw_layer = scratch.getvalue()
    compressed = io.BytesIO()
    with gzip.GzipFile(filename='', fileobj=compressed, mode='wb', mtime=0, compresslevel=9) as stream:
        stream.write(raw_layer)

    layer = compressed.getvalue()
    config = canonical({
        'architecture': 'arm64', 'os': 'linux',
        'config': {
            'User': '65532:65532', 'Entrypoint': ['/coredns'], 'WorkingDir': '/',
            'ExposedPorts': {'1053/tcp': {}, '1053/udp': {}},
            'Labels': {
                'org.opencontainers.image.licenses': 'Apache-2.0',
                'org.opencontainers.image.revision': REVISION,
                'org.opencontainers.image.source': 'https://github.com/coredns/coredns',
                'org.opencontainers.image.version': VERSION,
            },
        },
        'rootfs': {'type': 'layers', 'diff_ids': [digest(raw_layer)]},
    })
    manifest = canonical({'schemaVersion': 2, 'mediaType': MEDIA + 'manifest.v1+json',
                          'config': descriptor(config, 'config.v1+json'),
                          'layers': [descriptor(layer, 'layer.v1.tar+gzip')]})
    if digest(manifest) != EXPECTED:
        raise ValueError(f'generated OCI manifest digest mismatch: {digest(manifest)}')

    blobs = dest / 'blobs' / 'sha256'
    dest.mkdir(mode=0o700)  # refuse to overwrite an existing layout
    blobs.mkdir(parents=True)
    for data in [layer, config, manifest]:
        (blobs / digest(data).removeprefix('sha256:')).write_bytes(data)
    (dest / 'index.json').write_bytes(index(descriptor(manifest, 'manifest.v1+json')))
    (dest / 'oci-layout').write_bytes(LAYOUT)
    return verify(dest)


if __name__ == '__main__':
    try:
        match sys.argv[1:]:
            case ['build', src, dest]:
                print(build(Path(src), Path(dest)))
            case ['verify', dest]:
                print(verify(Path(dest)))
            case _:
                sys.exit('Usage: build.py build INPUT_DIR NEW_OCI_DIR | build.py verify OCI_DIR')
    except (OSError, ValueError, tarfile.TarError) as error:
        sys.exit(str(error))
