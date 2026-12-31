#!/usr/bin/env python3
"""Generate deterministic update manifests; signing uses the system OpenSSL Ed25519 API.

No arguments or --self-test runs a local fixture test, including tampered checksums.
ZNET_UPDATER_PRIVATE_KEY accepts a PEM key or a 32-byte Ed25519 seed in hex.
"""
import argparse
import base64
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile
import urllib.parse
import zipfile

DEFAULT_REPOSITORY = 'zhzh-zodiac/z-net'

SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$")
SUFFIXES = {
    'macos-arm64': '-macos-arm64.tar.gz',
    'windows-x64-installer': '-windows-x64-setup.exe',
    'windows-x64-portable': '-windows-x64.zip',
    'linux-x86_64': '-linux-x86_64.tar.gz',
}


MAC_PROGRAMS = ('znetd', 'znet-cli', 'easytier-core', 'easytier-cli')
WINDOWS_PROGRAMS = tuple(name + '.exe' for name in MAC_PROGRAMS) + ('wintun.dll', 'Packet.dll')
MAC_PREFIX = 'z-net.app/Contents/MacOS/'
WINDOWS_PREFIX = 'z-net-windows-x64/'
MAX_SERVICE_FILE = 256 * 1024**2


def service_files(path, *, windows):
    """Read only the final packaged copies. Do not extract or execute them."""
    prefix, names, maintainer = ((WINDOWS_PREFIX, WINDOWS_PROGRAMS, 'znet-maintainer.exe')
                                 if windows else (MAC_PREFIX, MAC_PROGRAMS, 'znet-maintainer'))
    expected = {prefix + name for name in (*names, maintainer)}
    expected_folded = {name.casefold() for name in expected}
    seen = set()
    files = []
    package = zipfile.ZipFile(path) if windows else tarfile.open(path, 'r:gz')
    with package:
        for entry in package.infolist() if windows else package:
            name = entry.filename.replace(chr(92), '/') if windows else entry.name
            if name.casefold() not in expected_folded:
                continue
            if name in seen or name not in expected:
                raise ValueError(f'duplicate or non-canonical service file: {name}')
            seen.add(name)
            if windows:
                regular = stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG)
                size = entry.file_size
            else:
                regular = entry.isfile() and bool(entry.mode & 0o111)
                size = entry.size
            if not regular or not 0 < size <= MAX_SERVICE_FILE:
                raise ValueError(f'invalid service file: {name}')
            if name == prefix + maintainer:
                # Required for the one-time admin install, never self-updated.
                continue
            digest = hashlib.sha256()
            length = 0
            with (package.open(entry) if windows else package.extractfile(entry)) as source:
                for chunk in iter(lambda: source.read(65536), b''):
                    digest.update(chunk)
                    length += len(chunk)
            if length != size:
                raise ValueError(f'truncated service file: {name}')
            files.append({'name': name[len(prefix):], 'size': size, 'sha256': digest.hexdigest()})
    if seen != expected:
        raise ValueError(f'missing service files: {sorted(expected - seen)}')
    return sorted(files, key=lambda item: item['name'])


def normalize(version):
    version = version.removeprefix('v')
    match = SEMVER.fullmatch(version)
    if not match or (match[4] and any(p.isdigit() and len(p) > 1 and p[0] == '0' for p in match[4].split('.'))):
        raise ValueError('version must be SemVer 2.0')
    return version


def sign(data, key):
    with tempfile.TemporaryDirectory(prefix='znet-sign-') as tmp:
        root = Path(tmp)
        private = root / 'key'
        if key.strip().startswith('-----BEGIN PRIVATE KEY-----'):
            private.write_text(key)
            form = 'PEM'
        else:
            seed = bytes.fromhex(key.strip())
            if len(seed) != 32:
                raise ValueError('Ed25519 hex key must be a 32-byte seed')
            private.write_bytes(bytes.fromhex('302e020100300506032b657004220420') + seed)
            form = 'DER'
        private.chmod(0o600)
        message = root / 'message'
        message.write_bytes(data)
        result = subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(private), '-keyform', form, '-in', str(message)], check=True, capture_output=True)
        if len(result.stdout) != 64:
            raise ValueError('invalid Ed25519 signature length')
        public = subprocess.run(['openssl', 'pkey', '-in', str(private), '-inform', form, '-pubout', '-outform', 'DER'], check=True, capture_output=True).stdout
        configured = os.environ.get('ZNET_UPDATER_PUBLIC_KEY', '').strip()
        if configured:
            try:
                expected = bytes.fromhex(configured)
            except ValueError:
                expected = base64.b64decode(configured, validate=True)
            if len(expected) != 32 or public[-32:] != expected:
                raise ValueError('signing private key does not match ZNET_UPDATER_PUBLIC_KEY')
        signature_file = root / 'signature'
        signature_file.write_bytes(result.stdout)
        public_file = root / 'public.der'
        public_file.write_bytes(public)
        subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', str(public_file), '-keyform', 'DER', '-in', str(message), '-sigfile', str(signature_file)], check=True, capture_output=True)
        return base64.b64encode(result.stdout) + b'\n' 


def generate(assets, version, channel=None, repository=DEFAULT_REPOSITORY, notes='', key=''):
    normalized = normalize(version)
    channel = channel or ('beta' if '-' in normalized.split('+')[0] else 'stable')
    if channel not in ('stable', 'beta') or (channel == 'stable' and '-' in normalized.split('+')[0]):
        raise ValueError('invalid release channel')
    if not re.fullmatch(r'[\w.-]+/[\w.-]+', repository):
        raise ValueError('invalid repository')
    assets = Path(assets)
    sums = {}
    for line in (assets / 'SHA256SUMS.txt').read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        name = name.lstrip('*')
        if Path(name).name != name or not re.fullmatch('[0-9a-f]{64}', digest) or name in sums:
            raise ValueError('invalid SHA256SUMS entry')
        sums[name] = digest
    platforms = {}
    tag = 'v' + normalized
    for platform, suffix in SUFFIXES.items():
        name = f'z-net-{tag}{suffix}'
        path = assets / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f'missing update asset: {name}')
        with path.open('rb') as source:
            digest = hashlib.sha256()
            for chunk in iter(lambda: source.read(65536), b''):
                digest.update(chunk)
            digest = digest.hexdigest()
        if sums.get(name) != digest:
            raise ValueError(f'SHA256SUMS mismatch: {name}')
        size = path.stat().st_size
        if not 0 < size <= 2 * 1024**3:
            raise ValueError(f'invalid asset size: {name}')
        platforms[platform] = {'url': f'https://github.com/{repository}/releases/download/{urllib.parse.quote(tag, safe="")}/{urllib.parse.quote(name, safe="")}', 'sha256': digest, 'size': size}
    if channel == 'stable':
        mac = assets / f'z-net-{tag}{SUFFIXES["macos-arm64"]}'
        archive = assets / f'z-net-{tag}{SUFFIXES["windows-x64-portable"]}'
        platforms['macos-arm64']['service_files'] = service_files(mac, windows=False)
        # release.yml verifies the installed files against this final ZIP.
        windows = service_files(archive, windows=True)
        for platform in ('windows-x64-installer', 'windows-x64-portable'):
            platforms[platform]['service_files'] = windows
    manifest = {'schema_version': 1, 'version': normalized, 'tag': tag, 'channel': channel,
                'pub_date': datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z'),
                'notes': notes, 'platforms': platforms}
    data = (json.dumps(manifest, ensure_ascii=False, indent=2) + '\n').encode()
    target = assets / ('latest.json' if channel == 'stable' else 'beta.json')
    target.write_bytes(data)
    signature = target.with_suffix('.json.sig')
    if key:
        signature.write_bytes(sign(data, key))
    else:
        signature.unlink(missing_ok=True)
    return target


def self_test():
    with tempfile.TemporaryDirectory(prefix='znet-manifest-test-') as tmp:
        root = Path(tmp)
        for version in ('v1.2.3', 'v1.2.4-beta.1'):
            lines = []
            for platform, suffix in SUFFIXES.items():
                name = f'z-net-{version}{suffix}'
                asset = root / name
                if platform == 'macos-arm64':
                    with tarfile.open(asset, 'w:gz') as mac:
                        for file in (*MAC_PROGRAMS, 'znet-maintainer'):
                            info = tarfile.TarInfo(MAC_PREFIX + file)
                            info.size, info.mode = len(file), 0o755
                            mac.addfile(info, io.BytesIO(file.encode()))
                elif platform == 'windows-x64-portable':
                    with zipfile.ZipFile(asset, 'w') as package:
                        for file in (*WINDOWS_PROGRAMS, 'znet-maintainer.exe'):
                            package.writestr(WINDOWS_PREFIX + file, file)
                else:
                    asset.write_bytes(b'fixture')
                lines.append(f'{hashlib.sha256(asset.read_bytes()).hexdigest()}  {name}')
            (root / 'SHA256SUMS.txt').write_text('\n'.join(lines))
            target = generate(root, version)
            value = json.loads(target.read_bytes())
            assert len(value['platforms']) == 4 and value['version'] == version[1:]
            assert target.name == ('beta.json' if '-beta' in version else 'latest.json')
            for platform, suffix in SUFFIXES.items():
                expected = f'https://github.com/zhzh-zodiac/z-net/releases/download/{version}/z-net-{version}{suffix}'
                assert value['platforms'][platform]['url'] == expected
                entry = value['platforms'][platform]
                if platform == 'linux-x86_64' or '-beta' in version:
                    assert 'service_files' not in entry
                else:
                    required = WINDOWS_PROGRAMS if platform.startswith('windows-') else MAC_PROGRAMS
                    assert entry['service_files'] == [
                        {'name': name, 'size': len(name), 'sha256': hashlib.sha256(name.encode()).hexdigest()}
                        for name in sorted(required)
                    ]
            (root / f'z-net-{version}-macos-arm64.tar.gz').write_bytes(b'tampered')
            try:
                generate(root, version)
            except ValueError:
                pass
            else:
                raise AssertionError('tampered checksum accepted')
        for fault in ('missing', 'empty', 'duplicate', 'link'):
            asset = root / 'invalid.zip'
            with zipfile.ZipFile(asset, 'w') as package:
                for file in (*WINDOWS_PROGRAMS, 'znet-maintainer.exe'):
                    if file == 'znetd.exe':
                        if fault == 'missing':
                            continue
                        if fault == 'duplicate':
                            package.writestr(WINDOWS_PREFIX + 'ZNETD.EXE', file)
                        if fault == 'link':
                            link = zipfile.ZipInfo(WINDOWS_PREFIX + file)
                            link.external_attr = (stat.S_IFLNK | 0o777) << 16
                            package.writestr(link, 'other')
                            continue
                        if fault == 'empty':
                            package.writestr(WINDOWS_PREFIX + file, b'')
                            continue
                    package.writestr(WINDOWS_PREFIX + file, file)
            try:
                service_files(asset, windows=True)
            except ValueError:
                pass
            else:
                raise AssertionError(f'accepted {fault} service file')
        configured_key = os.environ.pop('ZNET_UPDATER_PUBLIC_KEY', None)
        try:
            signature = sign(b'fixture', '07' * 32)
        finally:
            if configured_key is not None:
                os.environ['ZNET_UPDATER_PUBLIC_KEY'] = configured_key
        assert len(base64.b64decode(signature)) == 64
    print('manifest self-test: passed (stable, beta, packaged service files, checksums, Ed25519 signing)')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('--assets', default='release-assets')
    parser.add_argument('--version')
    parser.add_argument('--channel', choices=['stable', 'beta'])
    parser.add_argument('--repository', default=DEFAULT_REPOSITORY)
    parser.add_argument('--notes-file', type=Path)
    args = parser.parse_args()
    if args.self_test or args.version is None:
        self_test()
        return
    if os.environ.get('ZNET_UPDATER_PUBLIC_KEY') and not os.environ.get('ZNET_UPDATER_PRIVATE_KEY'):
        raise ValueError('a configured updater public key requires a signing private key')
    print(generate(args.assets, args.version, args.channel, args.repository,
                   args.notes_file.read_text() if args.notes_file else '',
                   os.environ.get('ZNET_UPDATER_PRIVATE_KEY', '')))


if __name__ == '__main__':
    main()
