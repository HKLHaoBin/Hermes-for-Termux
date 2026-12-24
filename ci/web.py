"""Limit the runner-local handoff to the verified official Webapp, including markers."""
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from recipe import require
from verify_inputs import check_web


def check(root, head):
    require(not root.is_symlink() and {p.name for p in root.iterdir()} == {'dist-webapp', 'webapp.json'},
            'unexpected Webapp handoff')
    for path in root.rglob('*'):
        require(not path.is_symlink() and (path.is_dir() or (path.is_file() and path.stat().st_nlink == 1)),
                'non-regular Webapp member')
        name = path.name.lower()
        require(name not in {'.git', '.npmrc', 'node_modules', '.ssh', 'materials', 'runtime'}
                and not name.startswith('.env') and not name.endswith((
                    '.deb', '.whl', '.pem', '.key', '.so', '.tar', '.tar.gz', '.tgz', '.zip', '.apk')),
                'non-frontend content')
    check_web(root, head)


if __name__ == '__main__':
    check(Path(sys.argv[1]), sys.argv[2])
