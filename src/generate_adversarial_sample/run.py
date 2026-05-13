#!/usr/bin/env python3
"""
NPM 包对抗变换：将输入目录整包复制到输出（跳过 node_modules 等），
对 .js/.mjs/.cjs/.ts/.tsx/.jsx 调用 Node+Babel 变换，其它文件原样复制。

示例:
  # 单包
  python run.py -i /path/pkg -o /path/pkg_adv
  # 批量：input 下每个「含 package.json 的一级子目录」各输出到 output/同名 子目录
  python run.py --batch -i /data/unzip_malicious -o /data/adv_malicious -t all
  python run.py -i ./in -o ./out -t encoding api_obfuscation
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Set

ROOT = Path(__file__).resolve().parent
JS_DIR = ROOT / "js"
APPLY = JS_DIR / "apply.mjs"

DEFAULT_SKIP_DIRS = {
    "node_modules",
    ".git",
    ".hg",
    ".svn",
    "dist",
    "build",
    ".next",
    "coverage",
}
EXT_SOURCE = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"}
MAX_BYTES = 2 * 1024 * 1024


def should_skip_dir(name: str) -> bool:
    if name in DEFAULT_SKIP_DIRS:
        return True
    if name.startswith(".") and name not in {".", ".."}:
        return True
    return False


def copy_tree(
    src: Path,
    dst: Path,
    extra_skip: Set[str] | None = None,
) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    skip = set(DEFAULT_SKIP_DIRS) | (extra_skip or set())

    def ignore(_dir: str, names: List[str]) -> List[str]:
        return [n for n in names if n in skip or n == "__pycache__"]

    shutil.copytree(src, dst, ignore=ignore, symlinks=True)


def apply_js_transform(code: str, file_path: str, transforms: List[str]) -> str:
    body = json.dumps(
        {"code": code, "filePath": file_path, "transforms": transforms},
        ensure_ascii=False,
    )
    env = {**os.environ, "ADV_NPM_SUBPROCESS": "1"}
    p = subprocess.run(
        [os.environ.get("NODE_BINARY", "node"), str(APPLY)],
        input=body,
        text=True,
        capture_output=True,
        cwd=str(JS_DIR),
        env=env,
        check=False,
    )
    if p.returncode != 0:
        err = p.stdout or p.stderr
        try:
            j = json.loads(p.stdout) if p.stdout else {}
        except Exception:
            j = {}
        msg = j.get("error", err or f"exit {p.returncode}")
        raise RuntimeError(f"Babel: {msg}")
    j = json.loads(p.stdout)
    if not j.get("ok"):
        raise RuntimeError(j.get("error", "unknown transform error"))
    return j["code"]


def _is_batch_package_dir(child: Path) -> bool:
    """一级子目录是否为「一个包」：根上直接有 package.json，或 malnpmdb 常见结构 child/package/package.json。"""
    if (child / "package.json").is_file():
        return True
    if (child / "package" / "package.json").is_file():
        return True
    return False


def discover_batch_packages(root: Path) -> List[Path]:
    """父目录下所有「一级子目录且可识别为 npm 包」的路径，按名排序。复制/变换仍以该子目录为根。"""
    if not root.is_dir():
        return []
    out: List[Path] = []
    for child in sorted(root.iterdir(), key=lambda p: p.name):
        if not child.is_dir():
            continue
        if _is_batch_package_dir(child):
            out.append(child)
    return out


def process_package(
    out_root: Path,
    transforms: List[str],
) -> None:
    for dirpath, _dirnames, filenames in os.walk(out_root, followlinks=False):
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix.lower() not in EXT_SOURCE:
                continue
            if p.name.endswith(".d.ts") and p.suffix == ".ts":
                continue
            if p.stat().st_size > MAX_BYTES:
                print(f"skip (large) {p}", file=sys.stderr)
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                print(f"read fail {p}: {e}", file=sys.stderr)
                continue
            rel = str(p.relative_to(out_root))
            try:
                new_text = apply_js_transform(text, rel, transforms)
            except Exception as e:
                print(f"transform fail {p}: {e} — 保留原文", file=sys.stderr)
                continue
            p.write_text(new_text, encoding="utf-8", newline="")


def main() -> None:
    ap = argparse.ArgumentParser(
        description="NPM 包对抗变换：输入/输出为完整包目录（含 package.json）"
    )
    ap.add_argument("-i", "--input", type=Path, required=True, help="单包时：包根；--batch 时：含多包的父目录")
    ap.add_argument(
        "-o",
        "--output",
        type=Path,
        required=True,
        help="单包时：输出包根；--batch 时：各包将写入 <output>/<包名>/",
    )
    ap.add_argument(
        "--batch",
        action="store_true",
        help="批量模式：处理 input 下每个可识别为包的一级子目录（根上有 package.json，或子目录 package/package.json），输出到 output/<子目录名>/",
    )
    ap.add_argument(
        "-t",
        "--transforms",
        nargs="+",
        default=["all"],
        help="all 为默认流水线(含 encoding, 不含 binary_array, 避免与 Buffer 内字面量叠化); "
        "六种: encoding | binary_array | reorder | api_obfuscation | "
        "junk_injection | identifier_rename（勿同时用 encoding 与 binary_array）",
    )
    ap.add_argument(
        "--no-copy",
        action="store_true",
        help="不复制源目录，仅在已有 output 上再跑变换（调试用）",
    )
    args = ap.parse_args()
    src = args.input.resolve()
    dst = args.output.resolve()
    if not src.is_dir():
        print("input 不是目录", file=sys.stderr)
        sys.exit(1)
    if not APPLY.is_file():
        print(f"未找到 {APPLY}", file=sys.stderr)
        sys.exit(1)
    tlist = [x.strip() for x in args.transforms if x.strip()]
    if not tlist:
        tlist = ["all"]

    if args.batch:
        packages = discover_batch_packages(src)
        if not packages:
            print(
                "batch 模式：在 input 下未找到可识别的包"
                "（一级子目录内需含 package.json 或 package/package.json）",
                file=sys.stderr,
            )
            sys.exit(1)
        dst.mkdir(parents=True, exist_ok=True)
        ok = 0
        for pkg in packages:
            outpkg = dst / pkg.name
            try:
                if not args.no_copy:
                    copy_tree(pkg, outpkg)
                else:
                    if not outpkg.is_dir():
                        print(
                            f"跳过(无 --no-copy 输出): {outpkg} 不存在",
                            file=sys.stderr,
                        )
                        continue
                process_package(outpkg, tlist)
                ok += 1
                print(f"[{ok}/{len(packages)}] 完成: {outpkg}", file=sys.stderr)
            except Exception as e:
                print(f"失败 {pkg.name}: {e}", file=sys.stderr)
        print(f"批量结束: 成功 {ok}/{len(packages)} 个，输出根目录: {dst}")
    else:
        if not args.no_copy:
            copy_tree(src, dst)
        if not dst.is_dir():
            print("output 目录不存在，请先 --input/--output 或去掉 --no-copy", file=sys.stderr)
            sys.exit(1)
        process_package(dst, tlist)
        print(f"完成: {dst}")


if __name__ == "__main__":
    main()
