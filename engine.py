from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
from collections import defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path
from xml.etree import ElementTree as ET

logger = logging.getLogger("svt_export")

SWE_NAME_RE = re.compile(
    r"^(?P<kind>[a-z0-9]+)_(?P<ident>[0-9a-fA-F]+)\.(?P<ext>[^.]+)\.(?P<ver>\d{3}_\d{3}_\d{3})$",
    re.IGNORECASE,
)

SWE_KIND_DIRS = (
    "blup",
    "btld",
    "cafd",
    "fafp",
    "flsl",
    "flup",
    "gwtb",
    "ibad",
    "swfk",
    "swfl",
    "tlrt",
)

FLASH_CLASSES = frozenset({"BTLD", "SWFL", "SWFK", "CAFD", "GWTB", "FLSL", "FLUP", "BLUP", "IBAD", "FAFP", "TLRT"})
HARDWARE_CLASSES = frozenset({"HWEL", "HWAP", "HWSE"})
# Kinds that normally ship as a .bin + .xml pair.
PAIRED_KINDS = frozenset({"btld", "swfl", "swfk"})

# TAL actions that need SWE files from PSdZData.
TAL_FILE_ACTIONS = ("blFlash", "swDeploy", "cdDeploy", "ibaDeploy", "swfkDeploy", "gwtbDeploy")
SGBMID_RE = re.compile(
    r"\b(?P<cls>[A-Z]{4})[_-](?P<ident>[0-9A-Fa-f]{8})[_-](?P<main>\d{1,3})[_-](?P<sub>\d{1,3})[_-](?P<patch>\d{1,3})\b"
)

TAL_ACTION_RE = re.compile(r"(Deploy|Flash|Backup|Restore|Install|Deinstall|Delete|Update)$")

CHANGE_SAME = "same"
CHANGE_UPDATE = "update"
CHANGE_NEW = "new"


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1]


def _child_text(node: ET.Element, name: str) -> str:
    for child in list(node):
        if _local(child.tag) == name:
            return (child.text or "").strip()
    return ""


def _pad3(value: str) -> str:
    raw = (value or "").strip()
    if raw.isdigit():
        return f"{int(raw):03d}"
    return raw.zfill(3) if raw else "000"


@dataclass(frozen=True)
class PartId:
    process_class: str
    ident: str
    main: str
    sub: str
    patch: str
    action: str = field(default="", compare=False, hash=False)

    @property
    def kind(self) -> str:
        return self.process_class.lower()

    @property
    def version(self) -> str:
        return f"{self.main}_{self.sub}_{self.patch}"

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.kind, self.ident.lower(), self.version)

    @property
    def label(self) -> str:
        return f"{self.process_class} {self.ident} {self.version}"


@dataclass
class EcuEntry:
    index: int
    base_variant: str
    name_bntn: str
    address: int | None
    parts: list[PartId] = field(default_factory=list)

    @property
    def address_hex(self) -> str:
        if self.address is None:
            return "--"
        return f"{self.address:02X}"

    @property
    def title(self) -> str:
        if self.name_bntn:
            return f"{self.address_hex}  {self.base_variant}  {self.name_bntn}".strip()
        return f"{self.address_hex}  {self.base_variant or f'ECU {self.index + 1}'}".strip()

    @property
    def folder_name(self) -> str:
        raw = f"{self.address_hex}_{self.base_variant}_{self.name_bntn or 'ecu'}"
        cleaned = re.sub(r"[<>:\"/\\|?*]+", "_", raw).strip(" ._")
        return cleaned or f"ecu_{self.index + 1}"


@dataclass
class SvtDocument:
    path: Path
    ecus: list[EcuEntry]
    source: str = "svt"
    istep: str = ""

    @property
    def parts(self) -> list[tuple[EcuEntry, PartId]]:
        return [(ecu, part) for ecu in self.ecus for part in ecu.parts]


@dataclass
class SweIndex:
    swe_root: Path
    files: dict[tuple[str, str, str], list[Path]]
    versions: dict[tuple[str, str], list[str]]
    file_count: int
    kind_counts: dict[str, int]


@dataclass
class PartMatch:
    ecu: EcuEntry
    part: PartId
    files: list[Path]
    other_versions: list[str]
    change: str = ""
    ist_version: str = ""
    override_version: str = ""

    @property
    def found(self) -> bool:
        return bool(self.files)

    @property
    def status(self) -> str:
        if self.files and self.override_version:
            return "override"
        if self.files:
            return "found"
        if self.other_versions:
            return "other"
        return "missing"

    @property
    def export_version(self) -> str:
        return self.override_version or self.part.version

    @property
    def incomplete(self) -> str:
        """'' if fine, else the missing extension of a .bin/.xml pair."""
        if not self.files or self.part.kind not in PAIRED_KINDS:
            return ""
        exts = {_file_ext(path) for path in self.files}
        if "bin" in exts and "xml" not in exts:
            return "xml"
        if "xml" in exts and "bin" not in exts:
            return "bin"
        return ""


def _file_ext(path: Path) -> str:
    parsed = SWE_NAME_RE.match(path.name)
    return parsed.group("ext").lower() if parsed else ""


def parse_svt(path: str | Path) -> SvtDocument:
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8-sig") as handle:
        root = ET.parse(handle).getroot()

    ecus: list[EcuEntry] = []
    for node in root.iter():
        if _local(node.tag) != "ecu":
            continue
        base = (node.get("baseVariant") or "").strip()
        name = (node.get("nameBNTN") or "").strip()
        if not base and not name:
            continue
        address = _ecu_address(node)
        parts = [_parse_part(part_node) for part_node in node.iter() if _local(part_node.tag) == "partIdentification"]
        parts = [part for part in parts if part is not None]
        ecus.append(
            EcuEntry(
                index=len(ecus),
                base_variant=base,
                name_bntn=name,
                address=address,
                parts=parts,
            )
        )
    if not ecus:
        raise ValueError("no_ecu")
    return SvtDocument(path=file_path, ecus=ecus, source="svt", istep=_find_istep(root))


def _find_istep(root: ET.Element) -> str:
    """Best effort: an I-Step such as G030-24-07-550 anywhere in attributes or text."""
    pattern = re.compile(r"\b[A-Z]\d{3}-\d{2}-\d{2}-\d{3}\b")
    preferred = ""
    for node in root.iter():
        name = _local(node.tag).lower()
        values = list(node.attrib.items())
        if node.text and node.text.strip():
            values.append((name, node.text.strip()))
        for key, value in values:
            hit = pattern.search(value or "")
            if not hit:
                continue
            key_low = key.lower()
            if "target" in key_low or "soll" in key_low or "target" in name:
                return hit.group(0)
            if not preferred:
                preferred = hit.group(0)
    return preferred


def detect_xml_kind(path: str | Path) -> str:
    """'tal' or 'svt' by looking at the XML tags."""
    try:
        for _event, node in ET.iterparse(str(path), events=("start",)):
            name = _local(node.tag).lower()
            if name in ("tal", "talline"):
                return "tal"
            if name in ("svt", "standardsvt", "ecu"):
                return "svt"
    except ET.ParseError:
        return "svt"
    return "svt"


def parse_tal(path: str | Path) -> SvtDocument:
    """Read a PSdZ/E-Sys TAL. Each talLine becomes an ECU; parts carry the TAL action."""
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8-sig") as handle:
        root = ET.parse(handle).getroot()

    ecus: list[EcuEntry] = []
    by_key: dict[tuple, EcuEntry] = {}
    for line in root.iter():
        if _local(line.tag) != "talLine":
            continue
        base = (line.get("baseVariant") or _child_text(line, "baseVariant") or "").strip()
        address = _ecu_address(line)
        if address is None:
            raw = (line.get("diagAddress") or line.get("diagnosticAddress") or "").strip()
            if raw:
                try:
                    address = int(raw, 16)
                except ValueError:
                    address = None
        key = (address, base)
        ecu = by_key.get(key)
        if ecu is None:
            ecu = EcuEntry(index=len(ecus), base_variant=base, name_bntn=(line.get("nameBNTN") or "").strip(), address=address)
            by_key[key] = ecu
            ecus.append(ecu)
        for action_node in list(line):
            action = _local(action_node.tag)
            if action in ("baseVariant", "diagnosticAddress", "ecu"):
                continue
            seen: set[tuple] = {p.key for p in ecu.parts if p.action == action}
            for part in _parts_in(action_node):
                part = replace(part, action=action)
                if part.key in seen:
                    continue
                seen.add(part.key)
                ecu.parts.append(part)
            if not any(p.action == action for p in ecu.parts) and TAL_ACTION_RE.search(action):
                ecu.parts.append(
                    PartId(process_class="", ident="", main="", sub="", patch="", action=action)
                )
    ecus = [ecu for ecu in ecus if ecu.parts]
    if not ecus:
        raise ValueError("no_ecu")
    return SvtDocument(path=file_path, ecus=ecus, source="tal", istep=_find_istep(root))


def _parts_in(node: ET.Element) -> list[PartId]:
    parts: list[PartId] = []
    for child in node.iter():
        if _local(child.tag) == "partIdentification":
            part = _parse_part(child)
            if part is not None:
                parts.append(part)
    if parts:
        return parts
    # Fallback: SGBMIDs written as text, e.g. SWFL_00001A50_019_000_001
    for child in node.iter():
        values = list(child.attrib.values())
        if child.text:
            values.append(child.text)
        for value in values:
            for hit in SGBMID_RE.finditer(value or ""):
                parts.append(
                    PartId(
                        process_class=hit.group("cls").upper(),
                        ident=hit.group("ident").upper(),
                        main=_pad3(hit.group("main")),
                        sub=_pad3(hit.group("sub")),
                        patch=_pad3(hit.group("patch")),
                    )
                )
    return parts


def load_document(path: str | Path) -> SvtDocument:
    return parse_tal(path) if detect_xml_kind(path) == "tal" else parse_svt(path)


def _ecu_address(ecu: ET.Element) -> int | None:
    for node in ecu.iter():
        if _local(node.tag) != "diagnosticAddress":
            continue
        raw = (node.get("physicalOffset") or node.get("offset") or "").strip()
        if not raw:
            raw = (node.text or "").strip()
        if not raw:
            continue
        try:
            return int(raw, 10) if raw.isdigit() else int(raw, 0)
        except ValueError:
            continue
    return None


def _parse_part(node: ET.Element) -> PartId | None:
    process_class = _child_text(node, "processClass").upper()
    ident = _child_text(node, "id").strip()
    if not process_class or not ident:
        return None
    return PartId(
        process_class=process_class,
        ident=ident.upper(),
        main=_pad3(_child_text(node, "mainVersion")),
        sub=_pad3(_child_text(node, "subVersion")),
        patch=_pad3(_child_text(node, "patchVersion")),
    )


def resolve_swe_root(psdz_path: str | Path) -> Path:
    path = Path(psdz_path)
    if not path.exists():
        raise FileNotFoundError(path)

    candidates = [
        path / "psdzdata" / "swe",
        path / "swe",
        path,
    ]
    if path.name.lower() == "psdzdata":
        candidates.insert(0, path / "swe")

    for candidate in candidates:
        if candidate.is_dir() and _looks_like_swe(candidate):
            return candidate.resolve()

    nested = path / "psdzdata"
    if nested.is_dir():
        return resolve_swe_root(nested)
    raise FileNotFoundError(path)


def _looks_like_swe(path: Path) -> bool:
    names = {child.name.lower() for child in path.iterdir() if child.is_dir()}
    if names.intersection(SWE_KIND_DIRS):
        return True
    return any(SWE_NAME_RE.match(child.name) for child in path.iterdir() if child.is_file())


# ------------------------------------------------------------------ archives
ARCHIVE_SUFFIXES = frozenset({".zip", ".7z"})
# A SWE file name always ends in ".<ext>.ddd_ddd_ddd"; a cheap bytes check
# rejects most central-directory entries before any decoding happens.
_SWE_SUFFIX_RE = re.compile(rb"\.\d{3}_\d{3}_\d{3}$")
_CACHE_VERSION = 2
_CACHE_LAST_ERROR: str | None = None


class ArchiveError(RuntimeError):
    pass


def is_archive(path: str | Path) -> bool:
    return Path(path).suffix.lower() in ARCHIVE_SUFFIXES


def _find_7z_tool() -> str | None:
    for name in ("7z", "7za"):
        found = shutil.which(name)
        if found:
            return found
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env)
        if base:
            candidate = Path(base) / "7-Zip" / "7z.exe"
            if candidate.is_file():
                return str(candidate)
    return None


# " 47% 12 - psdzdata/swe/btld/btld_0000.bin.001_000_000"
_7Z_PROGRESS_RE = re.compile(r"(\d{1,3})%\s+\S+\s+[-+]\s+(.+)")


def _to_int(value: str | None) -> int:
    try:
        return int(value or 0)
    except ValueError:
        return 0


def _scratch_root(jobs: list[tuple[Path, str]]) -> Path:
    """Where the 7-Zip tool may unpack: the staging root, if it exists."""
    first = Path(jobs[0][0])
    root = first.parent.parent
    if root.is_dir():
        return root
    return first.parent if first.parent.is_dir() else Path(tempfile.gettempdir())


class ArchiveReader:
    """Random access to the members of a PSdZData .zip or .7z archive.

    Full PSdZData packs hold millions of files, so for .zip the central
    directory is downloaded with one sequential read and parsed streaming —
    only SWE-named entries are kept in memory. The directory is read lazily
    (on first use) so a cached session can skip it entirely. Keep one reader
    open for the whole session: reopening would re-read the directory.

    .7z archives are read through the 7-Zip tool when it is installed
    (streaming, low memory, one sequential pass for all needed files);
    py7zr is the fallback.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._7z = None
        self._7z_tool: str | None = None
        self._fh = None
        self._names: list[str] | None = None
        # name -> (local_offset, comp_size, uncomp_size, method, crc, flags)
        self._swe: dict[str, tuple[int, int, int, int, int, int]] = {}
        self._sizes: dict[str, int] = {}
        self._packed: dict[str, int] = {}
        self._blocks: dict[str, int] = {}
        self._ready = False
        self._cd_offset = 0
        self._cd_size = 0
        self._total_entries = 0
        if self.path.suffix.lower() == ".zip":
            try:
                logger.info("Opening archive (read-only): %s (%.1f GB)", self.path, self.path.stat().st_size / 1e9)
                self._fh = open(self.path, "rb", buffering=4 * 1024 * 1024)
                self._locate_zip_directory()
            except ArchiveError:
                self.close()
                raise
            except OSError as exc:
                self.close()
                raise ArchiveError(f"{self.path.name}: {exc}") from exc
        else:
            logger.info("Opening archive (read-only): %s (%.1f GB)", self.path, self.path.stat().st_size / 1e9)
            self._7z_tool = _find_7z_tool()
            if self._7z_tool:
                # The file list is read lazily (see _ensure_names): a full
                # pack has millions of entries and py7zr builds a Python
                # object per entry (gigabytes of RAM), the tool stays flat.
                logger.info("Will list via the 7-Zip tool: %s", self._7z_tool)
            else:
                try:
                    import py7zr  # fail fast; the listing itself is lazy
                except ImportError as exc:
                    raise ArchiveError("7z_requires_py7zr") from exc
                self._7z = py7zr
                logger.warning(
                    "The 7-Zip tool was not found, using py7zr — on huge archives it needs a lot of RAM"
                )
            self._ready = True

    # ---- 7z ----------------------------------------------------------
    def _ensure_names(self) -> None:
        """Read (or load from cache) the SWE member list of a .7z archive."""
        if self._names is not None:
            return
        entries = _load_entry_cache(self.path)
        if entries:
            self._names = [item[0] for item in entries]
            self._sizes = {item[0]: (item[1] if len(item) > 1 else 0) for item in entries}
            if len(entries[0]) >= 4:
                self._packed = {item[0]: item[2] for item in entries}
                self._blocks = {item[0]: item[3] for item in entries}
            logger.info("Index cache hit: %d SWE files (archive header not read)", len(self._names))
            return
        if self._7z_tool is not None:
            logger.info("Listing via the 7-Zip tool: %s", self._7z_tool)
            self._names = self._list_7z_cli()
        else:
            self._names, self._sizes = self._list_py7zr()
        logger.info("7z header read: %d SWE files", len(self._names))
        _save_entry_cache(
            self.path,
            [[name, self._sizes.get(name, 0), self._packed.get(name, 0), self._blocks.get(name, 0)] for name in self._names],
        )

    def transfer_hint(self, members: "list[str]") -> str | None:
        """Estimate of what a 7-Zip pass has to decompress for these members."""
        if not members or not self._blocks:
            return None
        blocks: set[int] = set()
        packed = 0
        for member in members:
            block = self._blocks.get(member)
            if block is not None:
                blocks.add(block)
            packed += self._packed.get(member, 0)
        note = ""
        if len(blocks) == 1:
            note = " (one solid block: everything in it is decompressed, this is a lower bound)"
        return f"{len(blocks)} solid block(s), the files themselves ~{packed / 1e6:.1f} MB compressed{note}"

    def _list_py7zr(self) -> tuple[list[str], dict[str, int]]:
        # py7zr.list() is what getnames() is built on; only the header is read.
        names: list[str] = []
        sizes: dict[str, int] = {}
        try:
            with self._7z.SevenZipFile(self.path, mode="r") as archive:
                for entry in archive.list():
                    if entry.is_directory:
                        continue
                    name = entry.filename.replace("\\", "/")
                    if not SWE_NAME_RE.match(name.rsplit("/", 1)[-1]):
                        continue
                    names.append(name)
                    try:
                        sizes[name] = int(getattr(entry, "uncompressed", 0) or 0)
                    except (TypeError, ValueError):
                        sizes[name] = 0
        except ArchiveError:
            raise
        except Exception as exc:
            raise ArchiveError(f"{self.path.name}: {exc}") from exc
        return names, sizes

    # ---- zip ---------------------------------------------------------
    def _locate_zip_directory(self) -> None:
        """Find the central directory; cheap reads only, parsing is lazy."""
        fh = self._fh
        file_size = fh.seek(0, os.SEEK_END)
        scan = min(file_size, 65536 + 22)
        fh.seek(file_size - scan)
        tail = fh.read(scan)
        eocd = tail.rfind(b"PK\x05\x06")
        if eocd < 0:
            raise ArchiveError(f"{self.path.name}: not a zip archive")
        disk, cd_disk, _, total_entries, cd_size, cd_offset = struct.unpack_from("<HHHHII", tail, eocd + 4)
        if disk or cd_disk:
            raise ArchiveError(f"{self.path.name}: multi-disk zip archives are not supported")
        if cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF or total_entries == 0xFFFF:
            loc = tail.rfind(b"PK\x06\x07")
            if loc < 0:
                raise ArchiveError(f"{self.path.name}: zip64 end record is missing")
            (z64_offset,) = struct.unpack_from("<Q", tail, loc + 8)
            fh.seek(z64_offset)
            head = fh.read(56)
            if len(head) < 56 or head[:4] != b"PK\x06\x06":
                raise ArchiveError(f"{self.path.name}: broken zip64 end record")
            z64_disk, z64_cd_disk, z64_entries, z64_total, cd_size, cd_offset = struct.unpack_from(
                "<IIQQQQ", head, 16
            )
            if z64_disk or z64_cd_disk:
                raise ArchiveError(f"{self.path.name}: multi-disk zip archives are not supported")
            if total_entries in (0xFFFF, 0xFFFFFFFF) or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
                total_entries = z64_total
        self._cd_offset = cd_offset
        self._cd_size = cd_size
        self._total_entries = total_entries
        logger.info(
            "Zip central directory: %.0f MB, %d entries (reading starts on search)",
            self._cd_size / 1e6,
            self._total_entries,
        )

    def _ensure_directory(self, progress=None) -> None:
        """Read and parse the central directory once. progress(phase, done, total)."""
        if self._ready:
            return
        try:
            self._read_zip_directory(progress)
            self._ready = True
        except OSError as exc:
            raise ArchiveError(f"{self.path.name}: {exc}") from exc

    def _read_zip_directory(self, progress=None) -> None:
        fh = self._fh
        fh.seek(self._cd_offset)
        remaining = self._cd_size
        source = fh
        tmp = None
        if remaining > 64 * 1024 * 1024:
            # The directory is multi-GB: pull it to the local disk with one
            # sequential read, then parse locally — the network stays busy
            # and is not slowed down by the parsing.
            tmp = tempfile.TemporaryFile()
            logger.info("Downloading central directory (%.0f MB) to local disk…", remaining / 1e6)
            done = 0
            next_log = 256 * 1024 * 1024
            t0 = time.perf_counter()
            while remaining:
                chunk = fh.read(min(8 * 1024 * 1024, remaining))
                if not chunk:
                    tmp.close()
                    raise ArchiveError(f"{self.path.name}: truncated zip central directory")
                remaining -= len(chunk)
                done += len(chunk)
                tmp.write(chunk)
                if done >= next_log:
                    next_log += 256 * 1024 * 1024
                    rate = done / max(time.perf_counter() - t0, 1e-6) / 1e6
                    logger.info("  read %d / %d MB (%.0f MB/s)", done / 1e6, self._cd_size / 1e6, rate)
                if progress:
                    progress("read", done // (1024 * 1024), self._cd_size // (1024 * 1024))
            logger.info(
                "Central directory downloaded: %.0f MB in %.0f s (%.0f MB/s)",
                done / 1e6,
                time.perf_counter() - t0,
                done / max(time.perf_counter() - t0, 1e-6) / 1e6,
            )
            tmp.seek(0)
            source = tmp
            remaining = self._cd_size
        try:
            self._parse_zip_directory(source, progress)
        finally:
            if tmp is not None:
                tmp.close()

    def _parse_zip_directory(self, source, progress=None) -> None:
        fh = source
        remaining = self._cd_size
        buf = bytearray()
        pos = 0
        parsed = 0
        next_log = 1_000_000
        t0 = time.perf_counter()
        logger.info("Parsing central directory (%d entries)…", self._total_entries)
        while True:
            if len(buf) - pos < 46:
                if remaining <= 0:
                    break
                chunk = fh.read(min(4 * 1024 * 1024, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                if pos:
                    del buf[:pos]
                    pos = 0
                buf += chunk
                continue
            if bytes(buf[pos:pos + 4]) != b"PK\x01\x02":
                raise ArchiveError(f"{self.path.name}: corrupt zip central directory")
            (
                _, _, flags, method, _, _,
                crc, csize, usize,
                name_len, extra_len, comment_len,
                _, _, _, offset,
            ) = struct.unpack_from("<HHHHHHIIIHHHHHII", buf, pos + 4)
            entry_len = 46 + name_len + extra_len + comment_len
            if len(buf) - pos < entry_len:
                if remaining <= 0:
                    raise ArchiveError(f"{self.path.name}: truncated zip central directory")
                chunk = fh.read(min(4 * 1024 * 1024, remaining))
                if not chunk:
                    raise ArchiveError(f"{self.path.name}: truncated zip central directory")
                remaining -= len(chunk)
                if pos:
                    del buf[:pos]
                    pos = 0
                buf += chunk
                continue
            name_raw = bytes(buf[pos + 46:pos + 46 + name_len])
            # Quick reject: only names ending in ".<ext>.ddd_ddd_ddd" can be
            # SWE files; most entries of a full pack are not.
            if not _SWE_SUFFIX_RE.search(name_raw):
                parsed += 1
                pos += entry_len
                if parsed >= next_log:
                    next_log += 1_000_000
                    logger.info("  parsed %d / %d entries (%.0f s)", parsed, self._total_entries, time.perf_counter() - t0)
                if progress and parsed % 100000 == 0:
                    progress("parse", parsed, self._total_entries)
                continue
            try:
                name = name_raw.decode("utf-8" if flags & 0x800 else "cp437").replace("\\", "/")
            except UnicodeDecodeError:
                name = name_raw.decode("cp437").replace("\\", "/")
            if csize == 0xFFFFFFFF or usize == 0xFFFFFFFF or offset == 0xFFFFFFFF:
                csize, usize, offset = self._zip64_extra(
                    bytes(buf[pos + 46 + name_len:pos + 46 + name_len + extra_len]),
                    csize, usize, offset,
                )
            parsed += 1
            pos += entry_len
            if progress and parsed % 100000 == 0:
                progress("parse", parsed, self._total_entries)
            if not SWE_NAME_RE.match(name.rsplit("/", 1)[-1]):
                continue
            self._swe[name] = (offset, csize, usize, method, crc, flags)
        if parsed != self._total_entries:
            raise ArchiveError(f"{self.path.name}: incomplete zip central directory")
        logger.info(
            "Central directory parsed: %d entries in %.0f s, %d SWE files kept",
            parsed,
            time.perf_counter() - t0,
            len(self._swe),
        )

    @staticmethod
    def _zip64_extra(extra: bytes, csize: int, usize: int, offset: int) -> tuple[int, int, int]:
        i = 0
        while i + 4 <= len(extra):
            header, size = struct.unpack_from("<HH", extra, i)
            body = extra[i + 4:i + 4 + size]
            if header == 0x0001:
                pos = 0
                if usize == 0xFFFFFFFF and pos + 8 <= len(body):
                    (usize,) = struct.unpack_from("<Q", body, pos)
                    pos += 8
                if csize == 0xFFFFFFFF and pos + 8 <= len(body):
                    (csize,) = struct.unpack_from("<Q", body, pos)
                    pos += 8
                if offset == 0xFFFFFFFF and pos + 8 <= len(body):
                    (offset,) = struct.unpack_from("<Q", body, pos)
            i += 4 + size
        return csize, usize, offset

    def _extract_zip(self, member: str, dest: Path) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        entry = self._swe.get(member)
        if entry is None:
            raise ArchiveError(f"{member}: not in archive")
        offset, csize, usize, method, crc, flags = entry
        if flags & 0x1:
            raise ArchiveError(f"{member}: encrypted entries are not supported")
        if method not in (0, 8):
            raise ArchiveError(f"{member}: zip compression method {method} is not supported")
        fh = self._fh
        fh.seek(offset)
        head = fh.read(30)
        if len(head) < 30 or head[:4] != b"PK\x03\x04":
            raise ArchiveError(f"{member}: broken zip local header")
        name_len, extra_len = struct.unpack_from("<HH", head, 26)
        fh.seek(name_len + extra_len, os.SEEK_CUR)
        crc_seen = 0
        written = 0
        decompressor = None
        with dest.open("wb") as out:
            left = csize
            while left:
                chunk = fh.read(min(1024 * 1024, left))
                if not chunk:
                    raise ArchiveError(f"{member}: truncated archive data")
                left -= len(chunk)
                if method == 0:
                    out.write(chunk)
                    written += len(chunk)
                    crc_seen = zlib.crc32(chunk, crc_seen)
                else:
                    if decompressor is None:
                        decompressor = zlib.decompressobj(-15)
                    data = decompressor.decompress(chunk)
                    if data:
                        out.write(data)
                        written += len(data)
                        crc_seen = zlib.crc32(data, crc_seen)
            if method == 8:
                data = decompressor.flush()
                if data:
                    out.write(data)
                    written += len(data)
                    crc_seen = zlib.crc32(data, crc_seen)
                if not decompressor.eof:
                    raise ArchiveError(f"{member}: truncated archive data")
        if written != usize or crc_seen != crc:
            raise ArchiveError(f"{member}: corrupt archive data (size/crc mismatch)")

    # ---- 7z via the tool ---------------------------------------------
    def _list_7z_cli(self) -> list[str]:
        names: list[str] = []
        pending: dict[str, str] = {}

        def flush() -> None:
            path = pending.get("path")
            if not path:
                return
            attrs = pending.get("attrs", "")
            if attrs.lstrip().startswith("D"):
                return
            name = path.replace("\\", "/")
            if not SWE_NAME_RE.match(name.rsplit("/", 1)[-1]):
                return
            names.append(name)
            self._sizes[name] = _to_int(pending.get("size"))
            self._packed[name] = _to_int(pending.get("packed"))
            self._blocks[name] = _to_int(pending.get("block"))

        t0 = time.perf_counter()
        try:
            proc = subprocess.Popen(
                [self._7z_tool, "l", "-slt", "-ba", str(self.path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise ArchiveError(f"{self._7z_tool}: {exc}") from exc
        for raw in proc.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                flush()
                pending = {}
            elif line.startswith("Path = "):
                flush()
                pending = {"path": line[7:]}
            elif line.startswith("Size = "):
                pending["size"] = line[7:].strip()
            elif line.startswith("Packed Size = "):
                pending["packed"] = line[14:].strip()
            elif line.startswith("Attributes = "):
                pending["attrs"] = line[13:]
            elif line.startswith("Block = "):
                pending["block"] = line[8:].strip()
        flush()
        proc.wait()
        if proc.returncode != 0:
            raise ArchiveError(f"{self.path.name}: 7z listing failed with code {proc.returncode}")
        logger.info("7z listing took %.0f s", time.perf_counter() - t0)
        if self._blocks:
            unique = len(set(self._blocks.values()))
            logger.info("Solid blocks holding SWE files: %d", unique)
        return names

    def _extract_batch(self, jobs: list[tuple[Path, str]], progress=None) -> list[str]:
        """Extract all members in ONE sequential 7z pass (solid-friendly).

        jobs: (dest, member). Returns error strings.
        """
        if not jobs:
            return []
        scratch = Path(tempfile.mkdtemp(prefix="svt7z_", dir=_scratch_root(jobs)))
        errors: list[str] = []
        try:
            listfile = scratch / "members.txt"
            listfile.write_text("\n".join(member for _, member in jobs), encoding="utf-8")
            logger.info("Extracting %d files with one 7-Zip pass…", len(jobs))
            proc = subprocess.Popen(
                [
                    self._7z_tool, "x", "-y",
                    str(self.path),
                    f"-o{scratch}",
                    f"@{listfile}",
                    "-bso0", "-bsp1",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            done = 0
            for raw in proc.stdout:
                line = raw.decode("utf-8", "replace")
                matches = _7Z_PROGRESS_RE.findall(line)
                if matches and progress:
                    percent, name = matches[-1]
                    progress(int(percent), 100, name.strip())
            _, err = proc.communicate()
            if proc.returncode != 0:
                detail = err.decode("utf-8", "replace").strip().splitlines()[-1:] or ["?"]
                raise ArchiveError(f"7z extraction failed: {detail[-1]}")
            for dest, member in jobs:
                produced = scratch / member
                if produced.is_file():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(produced), dest)
                    done += 1
                    if progress:
                        progress(done, len(jobs), dest.name)
                else:
                    errors.append(f"{member}: 7z did not extract it")
        except ArchiveError as exc:
            errors.append(str(exc))
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        logger.info("7z batch extraction done: %d ok, %d errors", len(jobs) - len(errors), len(errors))
        return errors

    # ---- common ------------------------------------------------------
    def iter_names(self):
        """Yield member names. Only SWE-named files are kept in memory."""
        if self._fh is not None:
            self._ensure_directory()
            yield from self._swe
            return
        self._ensure_names()
        yield from self._names

    def member_size(self, name: str) -> int | None:
        """Uncompressed size of a member, if known."""
        if self._fh is not None:
            entry = self._swe.get(name)
            return entry[2] if entry else None
        self._ensure_names()
        return self._sizes.get(name)

    def extract_members(self, pairs: "list[tuple[Path, str]]", progress=None) -> list[str]:
        """Extract (dest, member) pairs. One sequential pass for .7z."""
        if not pairs:
            logger.info("Extraction: no files to pull from the archive")
            return []
        errors: list[str] = []
        if self._fh is not None:
            self._ensure_directory()
            logger.info("Extracting %d files from the archive…", len(pairs))
            done = 0
            for dest, member in pairs:
                try:
                    t0 = time.perf_counter()
                    self._extract_zip(member, dest)
                    logger.info(
                        "  [%d/%d] %s (%.1f MB, %.1f s)",
                        done + 1,
                        len(pairs),
                        dest.name,
                        dest.stat().st_size / 1e6,
                        time.perf_counter() - t0,
                    )
                except (ArchiveError, OSError) as exc:
                    errors.append(f"{member}: {exc}")
                    logger.warning("  [%d/%d] FAILED %s: %s", done + 1, len(pairs), member, exc)
                done += 1
                if progress:
                    progress(done, len(pairs), dest.name)
            logger.info("Extraction done: %d ok, %d errors", len(pairs) - len(errors), len(errors))
            return errors
        if self._7z_tool is not None:
            return self._extract_batch(pairs, progress)
        logger.info("Extracting %d files with py7zr…", len(pairs))
        done = 0
        for dest, member in pairs:
            try:
                self.extract(member, dest)
            except (ArchiveError, OSError) as exc:
                errors.append(f"{member}: {exc}")
            done += 1
            if progress:
                progress(done, len(pairs), dest.name)
        logger.info("Extraction done: %d ok, %d errors", len(pairs) - len(errors), len(errors))
        return errors

    def extract(self, member: str, dest: Path) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if self._fh is not None:
            self._ensure_directory()
            self._extract_zip(member, dest)
            return
        if self._7z_tool is not None:
            errors = self._extract_batch([(dest, member)])
            if errors:
                raise ArchiveError(errors[0])
            return
        # py7zr extracts preserving the member's folders, so unpack into a
        # scratch dir next to dest and move the produced file into place.
        with tempfile.TemporaryDirectory(dir=dest.parent) as scratch:
            with self._7z.SevenZipFile(self.path, mode="r") as archive:
                archive.extract(targets=[member], path=scratch)
            produced = Path(scratch) / member
            if not produced.is_file():
                hits = [item for item in Path(scratch).rglob(dest.name) if item.is_file()]
                if not hits:
                    raise ArchiveError(f"{member}: not in archive")
                produced = hits[0]
            shutil.move(str(produced), dest)

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None

    def __enter__(self) -> "ArchiveReader":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _cache_dirs() -> list[Path]:
    """Cache locations in priority order. %TEMP% is deliberately avoided:
    Windows and antivirus wipe it. The app directory is the fallback for
    redirected or locked-down user profiles."""
    dirs = [Path.home() / ".svt_export_cache"]
    if getattr(sys, "frozen", False):
        dirs.append(Path(sys.executable).resolve().parent / "svt_export_cache")
    else:
        dirs.append(Path(__file__).resolve().parent / "svt_export_cache")
    return dirs


def _cache_file_candidates(archive_path: Path) -> list[Path]:
    """Cache file names for a given archive (keyed by path + size + mtime),
    one per cache location."""
    try:
        stat = archive_path.stat()
        key = f"{archive_path.resolve().as_posix()}|{stat.st_size}|{stat.st_mtime_ns}"
        digest = hashlib.sha1(key.encode("utf-8", "surrogatepass")).hexdigest()
    except OSError:
        return []
    name = f"{digest}.json"
    return [d / name for d in _cache_dirs()]


def _archive_cache_file(archive_path: Path) -> Path | None:
    """The cache file to read (first existing location) or the primary one."""
    candidates = _cache_file_candidates(archive_path)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0] if candidates else None


def cache_last_error() -> str | None:
    return _CACHE_LAST_ERROR


def _load_entry_cache(archive_path: Path) -> list | None:
    for cache_file in _cache_file_candidates(archive_path):
        if not cache_file.is_file():
            continue
        try:
            data = json.loads(cache_file.read_text(encoding="utf-8"))
            if data.get("v") == _CACHE_VERSION and isinstance(data.get("entries"), list):
                return data["entries"]
        except (OSError, ValueError):
            logger.warning("Index cache %s is unreadable, it will be rebuilt", cache_file)
    return None


def _save_entry_cache(archive_path: Path, entries: list) -> bool:
    """Best effort across all cache locations: the cache must never break
    a working export."""
    global _CACHE_LAST_ERROR
    _CACHE_LAST_ERROR = None
    candidates = _cache_file_candidates(archive_path)
    errors: list[str] = []
    for cache_file in candidates:
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = cache_file.with_suffix(".tmp")
            tmp.write_text(json.dumps({"v": _CACHE_VERSION, "entries": entries}), encoding="utf-8")
            os.replace(tmp, cache_file)
            return True
        except OSError as exc:
            errors.append(f"{cache_file}: {exc}")
            try:
                if tmp.exists():
                    tmp.unlink()
            except (OSError, NameError):
                pass
    if errors:
        _CACHE_LAST_ERROR = "; ".join(errors)
        logger.warning("Could not save the index cache: %s (continuing without it)", _CACHE_LAST_ERROR)
    else:
        _CACHE_LAST_ERROR = "no cache location available"
    return False


def build_archive_index(source: "str | Path | ArchiveReader", progress=None) -> SweIndex:
    """Index the SWE files inside a PSdZData archive without extracting it.

    The index maps part keys to in-archive member paths; they become real
    files under a staging folder after ensure_extracted() runs. Pass an
    already open ArchiveReader to avoid re-reading the archive directory.
    progress(phase, done, total) reports the directory phases ("read" in MB,
    "parse" in entries). A parsed archive is cached in the user profile,
    so repeated runs skip the directory read entirely.
    """
    if isinstance(source, ArchiveReader):
        reader = source
        archive_path = reader.path
        owns_reader = False
    else:
        archive_path = Path(source)
        if not archive_path.is_file():
            raise FileNotFoundError(archive_path)
        reader = ArchiveReader(archive_path)
        owns_reader = True
    try:
        if reader._fh is not None:  # zip: load the parsed directory or cache it
            entries = _load_entry_cache(archive_path)
            if entries is not None:
                logger.info("Index cache hit: %d entries from %s (no network reads)", len(entries), _archive_cache_file(archive_path))
                reader._swe = {name: tuple(rec) for name, *rec in entries}
                reader._ready = True
            else:
                logger.info("No index cache for this archive, reading it")
                reader._ensure_directory(progress)
                entries = [[name, *rec] for name, rec in reader._swe.items()]
                if _save_entry_cache(archive_path, entries):
                    cache_file = _archive_cache_file(archive_path)
                    logger.info("Index cache saved: %s (%.1f MB)", cache_file, (cache_file.stat().st_size if cache_file else 0) / 1e6)
        candidates: dict[tuple[str, str, str], dict[str, int]] = defaultdict(dict)
        versions: dict[tuple[str, str], set[str]] = defaultdict(set)
        kind_counts: dict[str, int] = defaultdict(int)
        counted = 0
        for member in reader.iter_names():
            parsed = SWE_NAME_RE.match(member.rsplit("/", 1)[-1])
            if not parsed:
                continue
            kind = parsed.group("kind").lower()
            ident = parsed.group("ident").lower()
            version = parsed.group("ver")
            # The same file can ship in several folders (swe, mainseries, ...);
            # prefer the copy under a real swe directory.
            priority = 1 if any(part.lower() == "swe" for part in member.split("/")[:-1]) else 0
            candidates[(kind, ident, version)][member] = priority
            versions[(kind, ident)].add(version)
            kind_counts[kind] += 1
            counted += 1
    finally:
        if owns_reader:
            reader.close()
    files: dict[tuple[str, str, str], list[Path]] = {}
    for key, members in candidates.items():
        top = max(members.values())
        files[key] = sorted(Path(member) for member, prio in members.items() if prio == top)
    return SweIndex(
        swe_root=archive_path,
        files=files,
        versions={key: sorted(values) for key, values in versions.items()},
        file_count=counted,
        kind_counts=dict(kind_counts),
    )


def new_staging_dir() -> Path:
    return Path(tempfile.mkdtemp(prefix="svt_export_psdz_"))


def ensure_extracted(
    matches: list[PartMatch],
    archive: "str | Path | ArchiveReader",
    staging: str | Path,
    progress=None,
) -> list[str]:
    """Point the found matches at real files under staging.

    Archive indexes store in-archive member paths; this extracts the needed
    members only (already extracted ones are reused) and rewrites match.files.
    Pass an already open ArchiveReader to avoid re-reading the archive
    directory. Returns error strings.
    """
    if isinstance(archive, ArchiveReader):
        return _extract_needed(archive, matches, staging, progress)
    with ArchiveReader(archive) as reader:
        return _extract_needed(reader, matches, staging, progress)


def _extract_needed(
    reader: ArchiveReader,
    matches: list[PartMatch],
    staging: str | Path,
    progress=None,
) -> list[str]:
    staging_path = Path(staging)
    todo: dict[Path, str] = {}
    for match in matches:
        if not match.found or all(path.exists() for path in match.files):
            continue
        mapped = []
        for pseudo in match.files:
            parsed = SWE_NAME_RE.match(pseudo.name)
            rel = f"{parsed.group('kind').lower()}/{pseudo.name}" if parsed else pseudo.name
            dest = staging_path / rel
            if not dest.exists():
                todo[dest] = pseudo.as_posix()
            mapped.append(dest)
        match.files = mapped
    if not todo:
        logger.info("Extraction: no files to pull from the archive")
        return []
    return reader.extract_members(list(todo.items()), progress)


def build_index(swe_root: str | Path, progress=None) -> SweIndex:
    root = Path(swe_root)
    files: dict[tuple[str, str, str], list[Path]] = defaultdict(list)
    versions: dict[tuple[str, str], set[str]] = defaultdict(set)
    kind_counts: dict[str, int] = defaultdict(int)
    counted = 0

    scan_dirs = [child for child in sorted(root.iterdir()) if child.is_dir()]
    if any(child.is_file() for child in root.iterdir()):
        scan_dirs.append(root)

    for folder in scan_dirs:
        kind_hint = folder.name.lower() if folder != root else ""
        with os.scandir(folder) as entries:
            for entry in entries:
                if not entry.is_file():
                    continue
                parsed = SWE_NAME_RE.match(entry.name)
                if not parsed:
                    continue
                kind = parsed.group("kind").lower()
                ident = parsed.group("ident").lower()
                version = parsed.group("ver")
                file_path = Path(entry.path)
                files[(kind, ident, version)].append(file_path)
                versions[(kind, ident)].add(version)
                kind_counts[kind] += 1
                counted += 1
                if progress and counted % 2500 == 0:
                    progress(counted, kind_hint or kind)
    return SweIndex(
        swe_root=root,
        files={key: sorted(paths) for key, paths in files.items()},
        versions={key: sorted(values) for key, values in versions.items()},
        file_count=counted,
        kind_counts=dict(kind_counts),
    )


def match_svt(doc: SvtDocument, index: SweIndex, include_classes: set[str] | None = None) -> list[PartMatch]:
    wanted = {item.upper() for item in include_classes} if include_classes else None
    results: list[PartMatch] = []
    for ecu, part in doc.parts:
        if not part.process_class:
            # TAL action without files (idBackup, fscDeploy, ...)
            results.append(PartMatch(ecu=ecu, part=part, files=[], other_versions=[]))
            continue
        if wanted is not None and part.process_class not in wanted:
            continue
        files = list(index.files.get(part.key, []))
        others = [
            version
            for version in index.versions.get((part.kind, part.ident.lower()), [])
            if version != part.version
        ]
        results.append(PartMatch(ecu=ecu, part=part, files=files, other_versions=others))
    return results


def _ecu_key(ecu: EcuEntry) -> tuple:
    return (ecu.address, ecu.base_variant.upper())


def match_diff(
    ist: SvtDocument,
    soll: SvtDocument,
    index: SweIndex,
    include_classes: set[str] | None = None,
) -> list[PartMatch]:
    """Match the target (Soll) SVT and mark what changes against the current (Ist) SVT."""
    ist_parts: dict[tuple, dict[tuple[str, str], str]] = {}
    for ecu in ist.ecus:
        table = ist_parts.setdefault(_ecu_key(ecu), {})
        for part in ecu.parts:
            table[(part.process_class, part.ident)] = part.version
    results = match_svt(soll, index, include_classes)
    for match in results:
        before = ist_parts.get(_ecu_key(match.ecu), {}).get((match.part.process_class, match.part.ident))
        if before is None:
            match.change = CHANGE_NEW
        elif before == match.part.version:
            match.change = CHANGE_SAME
            match.ist_version = before
        else:
            match.change = CHANGE_UPDATE
            match.ist_version = before
    return results


def nearest_version(match: PartMatch) -> str:
    """Closest version below the wanted one, else the closest above."""
    want = match.part.version
    lower = [v for v in match.other_versions if v < want]
    if lower:
        return max(lower)
    higher = [v for v in match.other_versions if v > want]
    return min(higher) if higher else ""


def apply_override(match: PartMatch, index: SweIndex, version: str) -> None:
    """Use another version of the same part (version='' resets)."""
    if not version or version == match.part.version:
        match.override_version = ""
        match.files = list(index.files.get(match.part.key, []))
        return
    match.override_version = version
    match.files = list(index.files.get((match.part.kind, match.part.ident.lower(), version), []))


def unique_source_files(matches: list[PartMatch]) -> list[Path]:
    seen: set[Path] = set()
    out: list[Path] = []
    for match in matches:
        for file_path in match.files:
            resolved = file_path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            out.append(file_path)
    return out


def destination_for(file_path: Path, match: PartMatch, dest_root: Path, layout: str) -> Path:
    name = file_path.name
    if layout == "flat":
        return dest_root / name
    if layout == "ecu":
        return dest_root / match.ecu.folder_name / name
    if layout == "swe":
        return dest_root / match.part.kind / name
    return dest_root / "psdzdata" / "swe" / match.part.kind / name


def file_sha1(path: Path) -> str:
    digest = hashlib.sha1()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _same_file(source: Path, target: Path, use_hash: bool) -> bool:
    if not target.exists():
        return False
    if target.stat().st_size != source.stat().st_size:
        return False
    if not use_hash:
        return True
    try:
        if os.path.samefile(source, target):
            return True
    except OSError:
        pass
    return file_sha1(source) == file_sha1(target)


def export_matches(
    matches: list[PartMatch],
    dest_root: str | Path,
    layout: str = "psdzdata",
    progress=None,
    use_hash: bool = False,
    hardlink: bool = False,
    make_zip: bool = False,
    all_matches: list[PartMatch] | None = None,
    meta: dict | None = None,
) -> tuple[int, int, list[str]]:
    dest = Path(dest_root)
    dest.mkdir(parents=True, exist_ok=True)
    copied = 0
    skipped = 0
    linked = 0
    errors: list[str] = []
    planned: list[tuple[Path, Path]] = []
    seen_dest: set[Path] = set()

    for match in matches:
        if not match.files:
            continue
        for source in match.files:
            target = destination_for(source, match, dest, layout)
            resolved = target.resolve() if target.parent.exists() else target
            if resolved in seen_dest or target in seen_dest:
                continue
            seen_dest.add(resolved)
            planned.append((source, target))

    total = len(planned)
    for index, (source, target) in enumerate(planned, start=1):
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if _same_file(source, target, use_hash):
                skipped += 1
            else:
                if target.exists():
                    target.unlink()
                done = False
                if hardlink:
                    try:
                        os.link(source, target)
                        linked += 1
                        done = True
                    except OSError:
                        done = False
                if not done:
                    shutil.copy2(source, target)
                copied += 1
        except OSError as exc:
            errors.append(f"{source.name}: {exc}")
        if progress:
            progress(index, total, source.name)
    write_manifest(
        dest / "svt_export_manifest.txt",
        all_matches if all_matches is not None else matches,
        copied,
        skipped,
        errors,
        exported=matches,
        linked=linked,
        meta=meta,
    )
    if make_zip:
        try:
            zip_folder(dest)
        except OSError as exc:
            errors.append(f"zip: {exc}")
    return copied, skipped, errors


def zip_folder(folder: Path) -> Path:
    """Pack folder into <folder>.zip next to it."""
    folder = Path(folder)
    archive = folder.with_name(folder.name + ".zip")
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(folder.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(folder).as_posix())
    return archive


def write_manifest(
    path: Path,
    matches: list[PartMatch],
    copied: int,
    skipped: int,
    errors: list[str],
    exported: list[PartMatch] | None = None,
    linked: int = 0,
    meta: dict | None = None,
) -> None:
    from version import APP_VERSION

    exported_ids = {id(item) for item in (exported if exported is not None else matches)}
    lines = [f"SVT PSdZData Export {APP_VERSION}"]
    for key, value in (meta or {}).items():
        if value:
            lines.append(f"{key}: {value}")
    lines.append(f"Copied: {copied}")
    if linked:
        lines.append(f"  of them hard links: {linked}")
    lines += [
        f"Skipped existing: {skipped}",
        f"Errors: {len(errors)}",
        "",
        "EXPORTED",
        "--------",
    ]

    def describe(match: PartMatch) -> str:
        text = f"{match.ecu.title} | {match.part.label}"
        if match.part.action:
            text += f" | {match.part.action}"
        if match.change == CHANGE_UPDATE:
            text += f" | Ist {match.ist_version}"
        elif match.change == CHANGE_NEW:
            text += " | new"
        return text

    for match in matches:
        if not match.found or id(match) not in exported_ids:
            continue
        names = ", ".join(item.name for item in match.files)
        extra = f" | REPLACED by {match.override_version}" if match.override_version else ""
        warn = f" | WARNING: .{match.incomplete} missing" if match.incomplete else ""
        lines.append(f"{describe(match)} | {names}{extra}{warn}")
    lines.extend(["", "MISSING", "-------"])
    for match in matches:
        if match.found or not match.part.process_class:
            continue
        if match.change == CHANGE_SAME:
            continue
        extra = f" | other versions: {', '.join(match.other_versions)}" if match.other_versions else ""
        lines.append(f"{describe(match)}{extra}")
    if errors:
        lines.extend(["", "ERRORS", "------", *errors])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def missing_matches(matches: list[PartMatch], include_other: bool = True) -> list[PartMatch]:
    """Parts whose exact files are not in PSdZData, plus found parts with half of a bin/xml pair."""
    out = []
    for match in matches:
        if not match.part.process_class or match.change == CHANGE_SAME:
            continue
        if match.part.process_class in HARDWARE_CLASSES:
            continue
        if match.found and not match.override_version:
            if match.incomplete:
                out.append(match)
            continue
        if match.other_versions and not include_other:
            continue
        out.append(match)
    return out


def missing_report(
    matches: list[PartMatch],
    fmt: str = "forum",
    include_other: bool = True,
    car: str = "",
    istep: str = "",
    psdz_name: str = "",
) -> str:
    """Text for a forum post, a plain file list or CSV."""
    from version import APP_VERSION

    items = missing_matches(matches, include_other)

    def names(match: PartMatch) -> list[str]:
        kind = match.part.kind
        ident = match.part.ident.lower()
        ver = match.part.version
        if match.found and match.incomplete and not match.override_version:
            return [f"{kind}_{ident}.{match.incomplete}.{ver}"]
        if kind == "cafd":
            return [f"cafd_{ident}.caf.{ver}"]
        if kind in PAIRED_KINDS:
            return [f"{kind}_{ident}.bin.{ver}", f"{kind}_{ident}.xml.{ver}"]
        return [f"{kind}_{ident}.*.{ver}"]

    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(["address", "base_variant", "ecu", "class", "id", "version", "action", "other_versions", "files"])
        for match in items:
            writer.writerow([
                match.ecu.address_hex,
                match.ecu.base_variant,
                match.ecu.name_bntn,
                match.part.process_class,
                match.part.ident,
                match.part.version,
                match.part.action,
                " ".join(match.other_versions),
                " ".join(names(match)),
            ])
        return buffer.getvalue()

    if fmt == "names":
        out: list[str] = []
        for match in items:
            out.extend(names(match))
        return "\n".join(out) + ("\n" if out else "")

    where = f" ({psdz_name} doesn't have them)" if psdz_name else ""
    lines = [f"Looking for these SWE files{where}:", ""]
    head = []
    if car:
        head.append(f"Car: {car}")
    if istep:
        head.append(f"I-Step target: {istep}")
    if head:
        lines += ["  ".join(head), ""]
    if not items:
        lines.append("-- nothing missing --")
    for match in items:
        tag = f"[{match.ecu.address_hex} {match.ecu.base_variant}]"
        lines.append(f"{tag} {match.part.label}")
        for name in names(match):
            lines.append(f"  {name}")
        if match.override_version:
            lines.append(f"  (using {match.override_version} for now)")
        elif match.other_versions:
            lines.append(f"  (have: {', '.join(match.other_versions)})")
    lines += ["", f"Generated by SVT-PSdZData Export {APP_VERSION}", "github.com/LeonB1ham/svt-psdzdata-export"]
    return "\n".join(lines) + "\n"


def full_report_csv(matches: list[PartMatch]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow([
        "address", "base_variant", "ecu", "action", "class", "id", "version", "ist_version",
        "change", "status", "export_version", "incomplete", "other_versions", "files",
    ])
    for match in matches:
        writer.writerow([
            match.ecu.address_hex,
            match.ecu.base_variant,
            match.ecu.name_bntn,
            match.part.action,
            match.part.process_class,
            match.part.ident,
            match.part.version,
            match.ist_version,
            match.change,
            match.status if match.part.process_class else "no_files",
            match.export_version if match.found else "",
            match.incomplete,
            " ".join(match.other_versions),
            " ".join(path.name for path in match.files),
        ])
    return buffer.getvalue()


def batch_name(svt_path: Path, used: set[str]) -> str:
    """Folder name for one car: the SVT's folder, else its file name."""
    raw = svt_path.parent.name or svt_path.stem
    if raw.lower() in ("svt", "", ".") or raw in used:
        raw = svt_path.stem
    cleaned = re.sub(r"[<>:\"/\\|?*]+", "_", raw).strip(" ._") or "car"
    name = cleaned
    n = 2
    while name in used:
        name = f"{cleaned}_{n}"
        n += 1
    used.add(name)
    return name


def summarize(matches: list[PartMatch]) -> dict[str, int]:
    real = [item for item in matches if item.part.process_class]
    found = sum(1 for item in real if item.found)
    other = sum(1 for item in real if item.status == "other")
    missing = sum(1 for item in real if item.status == "missing")
    files = sum(len(item.files) for item in real)
    unique = len(unique_source_files(real))
    return {
        "parts": len(real),
        "found": found,
        "other": other,
        "missing": missing,
        "files": files,
        "unique_files": unique,
        "incomplete": sum(1 for item in real if item.incomplete),
        "changed": sum(1 for item in real if item.change in (CHANGE_UPDATE, CHANGE_NEW)),
        "same": sum(1 for item in real if item.change == CHANGE_SAME),
        "no_files": len(matches) - len(real),
        "bytes": sum(path.stat().st_size for path in unique_source_files(real) if path.exists()),
    }
