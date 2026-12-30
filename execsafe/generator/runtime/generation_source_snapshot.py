"""Byte-preserving source snapshots for generation plans; no hash manifests."""
from pathlib import Path
import shutil
import json
import sys


def loaded_sources(root):
    return sorted({str(Path(m.__file__).resolve().relative_to(root))
                   for m in tuple(sys.modules.values()) if getattr(m, '__file__', None)
                   and Path(m.__file__).suffix == '.py'
                   and Path(m.__file__).resolve().is_relative_to(root)})


def freeze_sources(root, output, names):
    for name in names:
        target = output / 'source_snapshot' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, target)


def check_sources(root, output, names, *, error=None):
    for name in names:
        same = (root / name).read_bytes() == (output / 'source_snapshot' / name).read_bytes()
        if error is None:
            assert same, name
        elif not same:
            raise ValueError(error + name)


def freeze_plan(root, output, inputs, plan):
    """Write the paired input/plan originals and their exact source snapshot."""
    output.mkdir(parents=True)
    for name, value in [('INPUTS', inputs), ('PLAN', plan)]:
        path = output / (name + '.json')
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
        shutil.copyfile(path, output / ('FROZEN_' + name + '.json'))
    freeze_sources(root, output, plan['source_files'])
