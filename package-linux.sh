#!/usr/bin/env bash
# Package the production executable and public assets, never secrets or test binaries.
set -euo pipefail
cd -- "$(dirname -- "$0")"
binary=${1:-build/zifeng-proxy}
[[ $(basename "$binary") == zifeng-proxy && -x $binary ]] || { echo '需要生产版本 zifeng-proxy' >&2; exit 1; }
archive="zifeng-proxy-linux-$(uname -m).tar.gz"
if [[ -e $archive ]]; then echo "请先移走已有的 $archive" >&2; exit 1; fi
python3 - "$binary" "$archive" <<'PY'
import sys, tarfile
from pathlib import Path
binary, archive = sys.argv[1:]
files = ['.env.example', 'README.md', 'zifeng-proxy.service', 'install-service.sh',
         'public/index.html', 'public/app.js', 'public/style.css']
with tarfile.open(archive, 'x:gz', dereference=True) as out:
    def sanitize(info):
        info.uid = info.gid = 0
        info.uname = info.gname = 'root'
        info.mode = 0o755 if info.name.endswith(('install-service.sh','build/zifeng-proxy')) else 0o644
        return info
    for file in files+[binary]:
        if not Path(file).is_file(): raise ValueError('Expected a file')
        relative = 'build/zifeng-proxy' if file == binary else file
        out.add(file, 'zifeng-proxy/'+relative, recursive=False, filter=sanitize)
PY
sha256sum "$archive"
