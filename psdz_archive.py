from __future__ import annotations

import argparse
import logging
import re
import sys
import time
from pathlib import Path

from engine import (
    ArchiveReader,
    ArchiveError,
    HARDWARE_CLASSES,
    _archive_cache_file,
    apply_override,
    build_archive_index,
    cache_last_error,
    is_archive,
    load_document,
    match_svt,
    missing_report,
    nearest_version,
    summarize,
)

logger = logging.getLogger("svt_archive")

LAYOUTS = ("psdzdata", "swe", "flat")
SWE_NAME_RE = re.compile(r"^(?P<kind>[a-z0-9]+)_[0-9a-fA-F]+\.[^.]+\.\d{3}_\d{3}_\d{3}$", re.IGNORECASE)


def dest_for(member: str, out: Path, layout: str) -> Path:
    parsed = SWE_NAME_RE.match(member.rsplit("/", 1)[-1])
    kind = parsed.group("kind").lower() if parsed else ""
    name = member.rsplit("/", 1)[-1]
    if layout == "flat":
        return out / name
    if layout == "swe":
        return out / kind / name
    return out / "psdzdata" / "swe" / kind / name


def build_pairs(matches, out: Path, layout: str) -> tuple[list[tuple[Path, str]], int]:
    """(dest, member) pairs for the found matches, deduped; skipped count."""
    pairs: dict[Path, str] = {}
    for match in matches:
        if not match.found:
            continue
        for pseudo in match.files:
            member = pseudo.as_posix()
            pairs.setdefault(dest_for(member, out, layout), member)
    return list(pairs.items()), len(pairs)


def filter_existing(reader, pairs: list[tuple[Path, str]]) -> tuple[list[tuple[Path, str]], int]:
    """Drop pairs whose dest already exists with a matching size."""
    todo: list[tuple[Path, str]] = []
    skipped = 0
    for dest, member in pairs:
        size = reader.member_size(member)
        if dest.is_file() and (size is None or dest.stat().st_size == size):
            skipped += 1
            continue
        todo.append((dest, member))
    return todo, skipped


def progress_logger(label: str):
    """Throttled progress: at most ~1% or every 200 files."""
    state = {"last": -1, "t0": time.perf_counter(), "next": 0}

    def progress(done: int, total: int, name: str) -> None:
        now = time.perf_counter()
        if done >= state["next"] or now - state["last"] > 5:
            rate = done / max(now - state["t0"], 1e-6)
            logger.info("%s %d / %d: %s (%.1f files/s)", label, done, total, name, rate)
            state["next"] = done + max(total // 100, 1)
            state["last"] = now

    return progress


def open_reader(archive: str) -> ArchiveReader:
    if not is_archive(archive):
        raise SystemExit(f"{archive} is not a .zip/.7z archive")
    return ArchiveReader(archive)


def matched_document(args, reader=None):
    index = build_archive_index(reader or args.archive)
    doc = load_document(args.svt)
    matches = match_svt(doc, index)
    if getattr(args, "nearest", False):
        for match in matches:
            if match.part.process_class and not match.found and match.other_versions:
                version = nearest_version(match)
                if version:
                    apply_override(match, index, version)
    return index, doc, matches


def print_transfer_hint(reader, pairs: list[tuple[Path, str]]) -> None:
    hint = reader.transfer_hint([member for _, member in pairs])
    if hint:
        print(f"Network transfer estimate: {hint}")


def print_missing(matches, archive: str, istep: str = "") -> int:
    stats = summarize(matches)
    missing = stats["missing"] + stats["other"]
    if missing:
        report = missing_report(
            [m for m in matches if m.part.process_class not in HARDWARE_CLASSES],
            "forum",
            istep=istep,
            psdz_name=Path(archive).name,
        )
        logger.info("\n%s", report)
    return missing


# ---------------------------------------------------------------- commands
def cmd_list(args) -> None:
    counts: dict[str, int] = {}
    shown = 0
    with open_reader(args.archive) as reader:
        for member in reader.iter_names():
            kind = member.rsplit("/", 1)[-1].split("_", 1)[0].lower()
            counts[kind] = counts.get(kind, 0) + 1
            if args.kind and kind == args.kind.lower() and (shown < args.limit or args.limit == 0):
                size = reader.member_size(member)
                print(f"{member}  ({(size or 0) / 1e6:.1f} MB)")
                shown += 1
    if args.kind:
        kind = args.kind.lower()
        print(f"\n{kind}: {counts.get(kind, 0)} files (shown {shown})")
    else:
        total = sum(counts.values())
        summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        print(f"SWE files: {total} ({summary})")


def cmd_index(args) -> None:
    index = build_archive_index(args.archive)
    print(f"Indexed {index.file_count} SWE files: " + ", ".join(f"{k}={v}" for k, v in sorted(index.kind_counts.items())))
    cache = _archive_cache_file(Path(args.archive))
    if cache is not None and cache.is_file():
        print(f"Cache: {cache} ({cache.stat().st_size / 1e6:.1f} MB)")
    else:
        reason = cache_last_error() or "unknown reason (see the log)"
        print(f"Cache: not saved\n  reason: {reason}\n  without the cache every run re-reads the archive directory")


def cmd_plan(args) -> None:
    with open_reader(args.archive) as reader:
        index, doc, matches = matched_document(args, reader)
        pairs, _ = build_pairs(matches, Path("."), "swe")
        stats = summarize(matches)
        print(
            f"{Path(args.svt).name}: ECU {len(doc.ecus)}, parts {stats['parts']}, "
            f"found {stats['found']}, files to extract {len(pairs)} "
            f"(missing {stats['missing']}, other versions {stats['other']})"
        )
        print_transfer_hint(reader, pairs)
        for match in matches:
            if match.found:
                names = ", ".join(p.name for p in match.files)
                print(f"  [{match.ecu.title}] {match.part.label} -> {names}")
        print_missing(matches, args.archive, doc.istep)


def cmd_extract(args) -> None:
    out = Path(args.out)
    with open_reader(args.archive) as reader:
        index, doc, matches = matched_document(args, reader)
        pairs, _ = build_pairs(matches, out, args.layout)
        if not pairs:
            print("Nothing found to extract.")
            print_missing(matches, args.archive, doc.istep)
            return
        out.mkdir(parents=True, exist_ok=True)
        todo, skipped = filter_existing(reader, pairs)
        print(f"Files to extract: {len(todo)} (already there: {skipped})")
        print_transfer_hint(reader, todo)
        errors = reader.extract_members(todo, progress_logger("Extracted"))
        missing = print_missing(matches, args.archive, doc.istep)
        if missing:
            target = out / "missing_swe.txt"
            target.write_text(
                missing_report(
                    [m for m in matches if m.part.process_class not in HARDWARE_CLASSES],
                    "forum",
                    istep=doc.istep,
                    psdz_name=Path(args.archive).name,
                ),
                encoding="utf-8",
            )
            print(f"Missing list: {target}")
    if errors:
        for err in errors:
            print("ERR", err)
        raise SystemExit(1)


def cmd_extract_swe(args) -> None:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    index = build_archive_index(args.archive)
    pairs: dict[Path, str] = {}
    for members in index.files.values():
        for pseudo in members:
            member = pseudo.as_posix()
            pairs.setdefault(dest_for(member, out, "swe"), member)
    with open_reader(args.archive) as reader:
        todo, skipped = filter_existing(reader, list(pairs.items()))
        known = sum(reader.member_size(m) or 0 for _, m in todo)
        print(f"swe subset: {len(pairs)} files, already extracted: {skipped}, to extract: {len(todo)} (~{known / 1e6:.0f} MB)")
        print_transfer_hint(reader, todo)
        if todo:
            print("This is designed to be interrupted: re-run and it continues where it stopped.")
            errors = reader.extract_members(todo, progress_logger("Extracted"))
        else:
            errors = []
        print(f"Done: {len(pairs) - len(errors)} files in {out}")
    if errors:
        for err in errors:
            print("ERR", err)
        raise SystemExit(1)
    print(f"Now point SVT-PSdZData-Export at '{out}' as a regular PSdZData folder — no network needed.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="PSdZData archive tool: inspect, cache, extract (part of SVT-PSdZData-Export)"
    )
    parser.add_argument("--verbose", action="store_true", help="Verbose logging")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_archive(p):
        p.add_argument("archive", help="PSdZData .zip or .7z archive")

    p = sub.add_parser("list", help="SWE file counts (optionally list names)")
    add_archive(p)
    p.add_argument("--kind", help="Only this kind (btld, swfl, cafd, ...)")
    p.add_argument("--limit", type=int, default=50, help="Max names to print (0 = all)")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("index", help="Build the local index cache")
    add_archive(p)
    p.set_defaults(func=cmd_index)

    p = sub.add_parser("plan", help="Dry run: what would be extracted for an SVT/TAL")
    add_archive(p)
    p.add_argument("--svt", required=True, help="SVT or TAL XML")
    p.add_argument("--nearest", action="store_true", help="Use the nearest version when the exact one is missing")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("extract", help="Extract the files an SVT/TAL needs")
    add_archive(p)
    p.add_argument("--svt", required=True, help="SVT or TAL XML")
    p.add_argument("--out", required=True, help="Output folder")
    p.add_argument("--nearest", action="store_true", help="Use the nearest version when the exact one is missing")
    p.add_argument("--layout", choices=LAYOUTS, default="psdzdata")
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("extract-swe", help="Bulk-mirror the whole swe subset to a local folder (resumable)")
    add_archive(p)
    p.add_argument("--out", required=True, help="Output folder (becomes a plain PSdZData/swe folder)")
    p.set_defaults(func=cmd_extract_swe)

    args = parser.parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-5s %(message)s",
        datefmt="%H:%M:%S",
    )
    try:
        args.func(args)
    except ArchiveError as exc:
        print(f"ERROR: {exc}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
