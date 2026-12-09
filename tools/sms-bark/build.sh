#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out="$src/../../build"
mkdir -p "$out"
stage=$(mktemp -d "$out/.sms-bark.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
export CGO_ENABLED=0 GOOS=linux GOARCH=arm64
for program in worker web-manager; do
    (cd "$src/$program" && go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o "$stage/$program" .)
done
cp "$src/watch.sh" "$src/control.sh" "$src/service.init" "$stage/"
python3 - "$stage" <<'PY'
import gzip
from pathlib import Path
import sys
import tarfile

stage = Path(sys.argv[1])
with (stage / "bundle.tar.gz").open("wb") as target:
    with gzip.GzipFile(filename="", fileobj=target, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in ("worker", "web-manager", "watch.sh", "control.sh", "service.init"):
                path = stage / name
                entry = tarfile.TarInfo(name)
                entry.size = path.stat().st_size
                entry.mode = 0o755
                with path.open("rb") as source:
                    archive.addfile(entry, source)
PY
mv "$stage/bundle.tar.gz" "$out/sms-bark-linux-arm64.tar.gz"
