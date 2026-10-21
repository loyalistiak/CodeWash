#!/usr/bin/env bash
# Explicit CI fixture acquisition. Runtime tokenization performs no downloads.
set -euo pipefail
if [[ $# != 1 ]]; then printf 'Usage: tokenizer-fixture.sh OUTPUT_FILE\n' >&2; exit 2; fi
fixture_output=$1
fixture_tmp="${fixture_output}.part"
trap 'rm -f -- "$fixture_tmp"' EXIT
curl --fail --location --proto '=https' --tlsv1.2 --max-filesize 8000000 \
  'https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct/resolve/098145f275b49d4517571a8c5d1e7896f68797d8/tokenizer.json' -o "$fixture_tmp"
python3 - "$fixture_tmp" <<'PY'
import hashlib,pathlib,sys
p=pathlib.Path(sys.argv[1]);assert p.stat().st_size==7031645
assert hashlib.file_digest(p.open('rb'),'sha256').hexdigest()=='c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539'
PY
mv -- "$fixture_tmp" "$fixture_output"
