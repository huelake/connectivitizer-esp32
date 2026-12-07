"""
Turns the single compilation unit of mlkem-native or mldsa-native (mlkem/mlkem_native.c,
mldsa/mldsa_native.c) into one self-contained C file for src/vendor/.

Why: the Arduino IDE compiles every .c file below a library's src/ folder. The upstream single
compilation unit #includes the library's other .c files; copied as they are, each of those would
also be compiled on its own, and the build would fail with duplicate symbols. Here every local
#include is replaced by the file it names, so src/vendor/ holds one .c file per library and
nothing else to compile. The code itself is not changed. A file is inlined once where it is
included unconditionally and skipped where it is included again after that (its include guard
would make that empty anyway); an inclusion inside an #if is inlined every time it occurs.

Left as #include directives: the configuration (which src/vendor/ provides, ours in place of
upstream's), the public header (copied next to the output) and the native backends (not used:
they are for x86-64 and AArch64, and their #includes sit in branches the configuration disables).

Usage: python -I amalgamate.py <upstream folder: mlkem or mldsa> <output .c> <upstream tag> <commit>
"""
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1]).resolve()
output = pathlib.Path(sys.argv[2])
tag, commit = sys.argv[3], sys.argv[4]
name = root.name  # mlkem or mldsa
prefix = "MLK" if name == "mlkem" else "MLD"
entry = root / f"{name}_native.c"

kept = {f"{name}_native.h", f"{name}_native_config.h"}
# Includes through a macro that common.h sets to a fixed file when no custom FIPS-202 code is configured.
macro_files = {
    f"{prefix}_FIPS202_HEADER_FILE": "fips202/fips202.h",
    f"{prefix}_FIPS202X4_HEADER_FILE": "fips202/fips202x4.h",
}
quoted = re.compile(r'^\s*#\s*include\s+"([^"]+)"\s*$')
macro = re.compile(r"^\s*#\s*include\s+([A-Z0-9_]+)\s*$")
opening = re.compile(r"^\s*#\s*(if|ifdef|ifndef)\b")
guard = re.compile(r"^\s*#\s*ifndef\s+[A-Z0-9_]+_H\s*$")
closing = re.compile(r"^\s*#\s*endif\b")

done = set()
lines = []


def emit(path: pathlib.Path, outer_conditions: int) -> None:
    """outer_conditions: how many #if (include guards not counted) enclose this file's #include."""
    relative = path.relative_to(root).as_posix()
    if outer_conditions == 0:
        done.add(path)
    lines.append(f"/* ==== {relative} ==== */\n")
    stack = []  # one entry per open #if of this file: whether it is the include guard
    seen_directive = False
    for line in path.read_text(encoding="utf-8").splitlines(keepends=True):
        if opening.match(line):
            stack.append(path.suffix == ".h" and not seen_directive and guard.match(line) is not None)
            seen_directive = True
        elif closing.match(line) and stack:
            stack.pop()
        elif line.lstrip().startswith("#"):
            seen_directive = True
        conditions = outer_conditions + sum(1 for is_guard in stack if not is_guard)

        match = quoted.match(line)
        target = None
        if match:
            included = match.group(1)
            if included in kept or "native/" in included:
                lines.append(line)
                continue
            target = (path.parent / included).resolve()
        else:
            match = macro.match(line)
            if match and match.group(1) in macro_files:
                target = (root / "src" / macro_files[match.group(1)]).resolve()
        if target is None:
            lines.append(line if line.endswith("\n") else line + "\n")
            continue
        if not target.is_file() or root not in target.parents:
            sys.exit(f"{relative}: cannot resolve {line.strip()}")
        if target in done:
            lines.append(f"/* {line.strip()}: included above */\n")
        else:
            emit(target, conditions)
            lines.append(f"/* ==== end of {target.relative_to(root).as_posix()}, back in {relative} ==== */\n")


emit(entry, 0)
header = (
    "/*\n"
    f" * {name}-native {tag} (https://github.com/pq-code-package/{name}-native, commit {commit}):\n"
    f" * {name}/{name}_native.c with every file it includes from {name}/src/ inlined by\n"
    " * extras/amalgamate.py, so that this is the only file of the library to compile. Not edited\n"
    f" * otherwise. Licence: Apache-2.0 OR ISC OR MIT (third-party/{name}-native-LICENSE).\n"
    " */\n"
)
output.write_text(header + "".join(lines), encoding="utf-8", newline="\n")
print(f"{output}: {len(lines)} lines from {len(done)} files inlined unconditionally")
