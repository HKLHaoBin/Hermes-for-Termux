"""Check the job handoff and bind installed extensions to actual native wheels."""
import json
import os
import zipfile
from pathlib import PurePosixPath
from recipe import HERE, P, SITE, WORK, canonical, require, sha

root = WORK / 'runtime'
web = json.loads((root / 'webapp.json').read_bytes())
require(web['upstream'] == P['upstream'] and web['head'] == os.environ['GITHUB_SHA']
        and web['lock'] == P['inputs']['pnpm-lock.yaml'], 'Webapp source mismatch')
dist = root / 'dist-webapp'
require(web['files'] == {str(p.relative_to(dist)):sha(p.read_bytes()) for p in dist.rglob('*') if p.is_file()}
        and 'index.html' in web['files'], 'Webapp file mismatch')
receipt = {'head':os.environ['GITHUB_SHA'], 'upstream':P['upstream'], 'psutil':P['psutil'], 'wheels':{}}
for wheel in sorted((WORK/'native').glob('*-android_24_arm64_v8a.whl')):
    name, version = wheel.name.split('-')[:2]
    key = canonical(name)
    require(key not in receipt['wheels'] and version == P['dependencies'][key][1], wheel.name)
    images = {}
    with zipfile.ZipFile(wheel) as z:
        for member in z.namelist():
            if not member.endswith('.so'):
                continue
            rel = PurePosixPath(member)
            require(not rel.is_absolute() and '..' not in rel.parts, member)
            raw = z.read(member)
            require(raw[:6] == b'\x7fELF\x02\x01' and int.from_bytes(raw[18:20], 'little') == 183
                    and b'libc.so.6\x00' not in raw and (root/SITE/rel).read_bytes() == raw, member)
            images[member] = sha(raw)
    require(images, wheel.name)
    receipt['wheels'][key] = {'wheel':wheel.name, 'sha256':sha(wheel.read_bytes()), 'images':images}
require(set(receipt['wheels']) == {'pydantic-core','firecrawl-anydoc','pillow-heif','psutil'}, 'native set')
for p in root.rglob('*'):
    if p.is_symlink():
        require(not os.path.isabs(os.readlink(p)) and p.resolve().is_relative_to(root), str(p))
(HERE/'out/build.json').write_text(json.dumps(receipt, indent=2)+'\n')
