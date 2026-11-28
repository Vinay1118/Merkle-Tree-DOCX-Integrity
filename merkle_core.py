"""Core cryptographic, Merkle tree, and OpenXML forensic helpers for DOCX Integrity Guard."""

from __future__ import annotations

import difflib
import hashlib
import html
import re
import zipfile
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

MAX_COMPONENTS = 2000
MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB ZIP-bomb safety limit
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
W_PREFIX = f"{{{W_NS}}}"

_PARAGRAPH_RE = re.compile(r"(<w:p\b[^>]*>.*?</w:p>)", re.DOTALL)
_TEXT_TAG_RE = re.compile(r"(<w:t\b([^>]*)>)(.*?)(</w:t>)", re.DOTALL)


def sha256(data: bytes) -> bytes:
    """Return the raw SHA-256 digest of a byte sequence."""
    return hashlib.sha256(data).digest()


def format_fingerprint(hex_digest: str) -> str:
    """Format a hex digest into colon-separated pairs for human inspection."""
    short = hex_digest[:32]
    return ":".join(short[i : i + 2] for i in range(0, len(short), 2))


def _is_safe_archive_member(name: str) -> bool:
    """Guard against absolute paths or parent-directory traversal inside ZIP archives."""
    if not name or name.startswith(("/", "\\")):
        return False
    normalized = name.replace("\\", "/")
    parts = PurePosixPath(normalized).parts
    return ".." not in parts


def _guard_xml_safety(xml_bytes: bytes) -> None:
    """Reject XML documents containing DTD/ENTITY declarations."""
    head = xml_bytes[:4096].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise ValueError("Unsafe XML content detected (DOCTYPE/ENTITY declarations are not allowed).")


def extract_components(docx_path: Path) -> dict[str, bytes]:
    """Read and validate each file component inside a DOCX ZIP package."""
    if not zipfile.is_zipfile(docx_path):
        raise ValueError("The uploaded file is not a valid DOCX/ZIP package.")

    components: dict[str, bytes] = {}
    total_bytes = 0

    with zipfile.ZipFile(docx_path, "r") as archive:
        names = archive.namelist()
        if "word/document.xml" not in names:
            raise ValueError("This ZIP file does not contain word/document.xml.")

        infos = sorted(archive.infolist(), key=lambda item: item.filename)
        for item in infos:
            if item.is_dir():
                continue
            if not _is_safe_archive_member(item.filename):
                raise ValueError(f"Unsafe archive entry path detected: {item.filename}")
            if len(components) >= MAX_COMPONENTS:
                raise ValueError(f"DOCX contains too many components (limit: {MAX_COMPONENTS}).")
            if item.file_size < 0 or total_bytes + item.file_size > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("DOCX uncompressed contents exceed the 100 MB safety limit.")

            content = archive.read(item.filename)
            total_bytes += len(content)
            if total_bytes > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("DOCX uncompressed contents exceed the 100 MB safety limit.")

            components[item.filename] = content

    if not components:
        raise ValueError("No document components were found.")
    return components


def build_merkle_tree_from_leaves(leaf_records: list[dict]) -> dict:
    """Construct all levels of a binary Merkle tree from precomputed leaf records."""
    if not leaf_records:
        raise ValueError("Cannot build a Merkle Tree without components.")

    normalized_leaves: list[dict] = []
    current_level: list[dict] = []

    for idx, rec in enumerate(leaf_records):
        leaf_hash = rec["leaf_hash"]
        normalized = {
            "index": idx,
            "name": rec["name"],
            "size": int(rec.get("size", 0)),
            "content_sha256": rec.get("content_sha256", ""),
            "leaf_hash": leaf_hash,
        }
        normalized_leaves.append(normalized)
        current_level.append(
            {
                "level": 0,
                "index": idx,
                "hash": leaf_hash,
                "short_hash": leaf_hash[:10],
                "label": rec["name"],
                "left_index": None,
                "right_index": None,
                "is_duplicated": False,
            }
        )

    levels: list[list[dict]] = [current_level]
    level_num = 1
    while len(current_level) > 1:
        next_level: list[dict] = []
        for idx in range(0, len(current_level), 2):
            left_node = current_level[idx]
            is_dup = idx + 1 >= len(current_level)
            right_node = left_node if is_dup else current_level[idx + 1]
            parent_hash = sha256(
                b"\x01" + bytes.fromhex(left_node["hash"]) + bytes.fromhex(right_node["hash"])
            ).hex()
            node_idx = len(next_level)
            next_level.append(
                {
                    "level": level_num,
                    "index": node_idx,
                    "hash": parent_hash,
                    "short_hash": parent_hash[:10],
                    "label": f"L{level_num}·{node_idx}",
                    "left_index": left_node["index"],
                    "right_index": right_node["index"],
                    "is_duplicated": is_dup,
                }
            )
        levels.append(next_level)
        current_level = next_level
        level_num += 1

    root_hex = levels[-1][0]["hash"]
    levels[-1][0]["label"] = "Merkle Root"

    return {
        "root": root_hex,
        "component_count": len(normalized_leaves),
        "tree_depth": len(levels),
        "total_bytes": sum(item["size"] for item in normalized_leaves),
        "components": normalized_leaves,
        "levels": levels,
        "levels_top_down": list(reversed(levels)),
    }


def build_merkle_tree(components: dict[str, bytes]) -> dict:
    """Build leaf digests and full binary Merkle tree from DOCX components."""
    if not components:
        raise ValueError("Cannot build a Merkle Tree without components.")

    leaf_records: list[dict] = []
    for idx, (name, content) in enumerate(sorted(components.items())):
        component_digest = sha256(content)
        leaf_hash = sha256(b"\x00" + name.encode("utf-8") + b"\x00" + component_digest).hex()
        leaf_records.append(
            {
                "index": idx,
                "name": name,
                "size": len(content),
                "content_sha256": component_digest.hex(),
                "leaf_hash": leaf_hash,
            }
        )

    return build_merkle_tree_from_leaves(leaf_records)


def build_merkle_root(components: dict[str, bytes]) -> tuple[str, int]:
    """Build a binary Merkle Tree and return (root_hex, component_count)."""
    tree = build_merkle_tree(components)
    return tree["root"], tree["component_count"]


def generate_merkle_proof(tree: dict, leaf_index: int) -> list[dict]:
    """Generate the Merkle inclusion audit path for a leaf index."""
    levels = tree["levels"]
    if leaf_index < 0 or leaf_index >= len(levels[0]):
        raise IndexError(f"Leaf index {leaf_index} is out of range.")

    proof: list[dict] = []
    idx = leaf_index
    for lvl in range(len(levels) - 1):
        nodes = levels[lvl]
        is_right = idx % 2 == 1
        if is_right:
            sibling_idx = idx - 1
            position = "left"
        else:
            sibling_idx = idx + 1 if idx + 1 < len(nodes) else idx
            position = "right"

        parent_idx = idx // 2
        proof.append(
            {
                "level": lvl,
                "position": position,
                "sibling_index": sibling_idx,
                "sibling_hash": nodes[sibling_idx]["hash"],
                "sibling_label": nodes[sibling_idx]["label"],
                "parent_hash": levels[lvl + 1][parent_idx]["hash"],
                "is_self_duplicate": sibling_idx == idx,
            }
        )
        idx = parent_idx
    return proof


def verify_merkle_proof(leaf_hash: str, proof: list[dict], expected_root: str) -> bool:
    """Verify a Merkle inclusion proof from leaf hash up to the expected root."""
    current = bytes.fromhex(leaf_hash)
    for step in proof:
        sibling = bytes.fromhex(step["sibling_hash"])
        if step["position"] == "left":
            current = sha256(b"\x01" + sibling + current)
        else:
            current = sha256(b"\x01" + current + sibling)
    return current.hex() == expected_root


def extract_document_paragraphs(xml_bytes: bytes) -> list[str]:
    """Extract readable non-empty paragraphs from word/document.xml."""
    _guard_xml_safety(xml_bytes)
    root = ET.fromstring(xml_bytes)
    paragraphs: list[str] = []
    for para in root.findall(f".//{W_PREFIX}p"):
        text = "".join(para.itertext()).strip()
        if text:
            paragraphs.append(text)
    return paragraphs


def extract_xml_entries(xml_bytes: bytes) -> list[str]:
    """Extract readable tag/value lines from an OpenXML metadata/config XML part."""
    _guard_xml_safety(xml_bytes)
    root = ET.fromstring(xml_bytes)
    lines: list[str] = []
    for elem in root.iter():
        text = (elem.text or "").strip()
        if text:
            local = elem.tag.split("}", 1)[-1]
            lines.append(f"{local}: {text}")
    return lines


def _replace_across_runs(xml_text: str, old_value: str, new_value: str) -> tuple[str, bool]:
    """Replace old_value even if Word split the phrase across multiple <w:t> runs."""
    replaced = False

    def _rewrite_paragraph(para_match: re.Match[str]) -> str:
        nonlocal replaced
        if replaced:
            return para_match.group(0)

        para_xml = para_match.group(0)
        runs = list(_TEXT_TAG_RE.finditer(para_xml))
        if not runs:
            return para_xml

        decoded_segments = [html.unescape(m.group(3)) for m in runs]
        full_text = "".join(decoded_segments)
        pos = full_text.find(old_value)
        if pos == -1:
            return para_xml

        end_pos = pos + len(old_value)
        cursor = 0
        rebuilt_parts: list[str] = []
        last_xml_end = 0

        for m, seg_text in zip(runs, decoded_segments):
            seg_start = cursor
            seg_end = cursor + len(seg_text)
            cursor = seg_end

            rebuilt_parts.append(para_xml[last_xml_end : m.start()])
            last_xml_end = m.end()

            if seg_end <= pos or seg_start >= end_pos:
                rebuilt_parts.append(m.group(0))
                continue

            prefix = seg_text[: max(0, pos - seg_start)]
            suffix = seg_text[max(0, end_pos - seg_start) :]
            if seg_start <= pos < seg_end:
                updated_seg = prefix + new_value + suffix
            else:
                updated_seg = suffix

            attrs = m.group(2)
            if updated_seg != updated_seg.strip() and "xml:space" not in attrs:
                attrs = f'{attrs} xml:space="preserve"'

            rebuilt_parts.append(f"<w:t{attrs}>{xml_escape(updated_seg)}</w:t>")

        rebuilt_parts.append(para_xml[last_xml_end:])
        replaced = True
        return "".join(rebuilt_parts)

    updated_xml = _PARAGRAPH_RE.sub(_rewrite_paragraph, xml_text)
    return updated_xml, replaced


def tamper_docx_component(
    source_path: Path,
    target_path: Path,
    component_name: str,
    old_value: str,
    new_value: str,
) -> dict:
    """Create a modified DOCX copy by safely altering a target OpenXML component."""
    if not old_value or not new_value or old_value == new_value:
        raise ValueError("Enter different, non-empty old and new text values.")

    components = extract_components(source_path)
    if component_name not in components:
        raise ValueError(f"Component '{component_name}' was not found in the DOCX package.")

    raw_bytes = components[component_name]
    before_sha = sha256(raw_bytes).hex()
    before_size = len(raw_bytes)

    old_escaped_bytes = xml_escape(old_value).encode("utf-8")
    new_escaped_bytes = xml_escape(new_value).encode("utf-8")

    method = "direct_xml_replace"
    if old_escaped_bytes in raw_bytes:
        modified_bytes = raw_bytes.replace(old_escaped_bytes, new_escaped_bytes, 1)
    elif component_name == "word/document.xml":
        xml_text = raw_bytes.decode("utf-8")
        updated_text, ok = _replace_across_runs(xml_text, old_value, new_value)
        if not ok:
            raise ValueError(
                f"Text '{old_value}' was not found in {component_name}. "
                "Check the Document Preview below for exact text present in the file."
            )
        modified_bytes = updated_text.encode("utf-8")
        method = "cross_run_paragraph_replace"
    else:
        raise ValueError(f"Text '{old_value}' was not found in {component_name}.")

    # Ensure modified XML stays well-formed when modifying an XML component
    if component_name.lower().endswith(".xml"):
        _guard_xml_safety(modified_bytes)
        ET.fromstring(modified_bytes)

    with zipfile.ZipFile(source_path, "r") as source, zipfile.ZipFile(
        target_path, "w", compression=zipfile.ZIP_DEFLATED
    ) as target:
        for item in source.infolist():
            if item.is_dir():
                continue
            data = modified_bytes if item.filename == component_name else source.read(item.filename)
            info = zipfile.ZipInfo(filename=item.filename, date_time=item.date_time)
            target.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)

    return {
        "component": component_name,
        "old_value": old_value,
        "new_value": new_value,
        "method": method,
        "before_sha256": before_sha,
        "after_sha256": sha256(modified_bytes).hex(),
        "before_size": before_size,
        "after_size": len(modified_bytes),
    }


def _extract_lines_for_diff(component_name: str, data: bytes) -> list[str]:
    """Extract human-readable lines from an OpenXML file for diffing."""
    if component_name == "word/document.xml":
        return extract_document_paragraphs(data)
    if component_name.lower().endswith(".xml") or component_name.lower().endswith(".rels"):
        entries = extract_xml_entries(data)
        if entries:
            return entries
        return data.decode("utf-8", errors="replace").splitlines()
    return [f"<binary data: {len(data)} bytes, sha256={sha256(data).hex()[:16]}...>"]


def compute_line_diff(old_lines: list[str], new_lines: list[str]) -> list[dict]:
    """Compute changed lines between two lists of strings."""
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines)
    changes: list[dict] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        for line in old_lines[i1:i2]:
            changes.append({"type": "removed", "text": line})
        for line in new_lines[j1:j2]:
            changes.append({"type": "added", "text": line})
    return changes


def compare_trees_and_components(
    baseline_components: list[dict] | None,
    current_tree: dict,
    baseline_bytes: dict[str, bytes] | None = None,
    current_bytes: dict[str, bytes] | None = None,
) -> dict:
    """Compare baseline signed components/tree against the current document tree."""
    current_by_name = {c["name"]: c for c in current_tree["components"]}
    baseline_by_name = {c["name"]: c for c in baseline_components} if baseline_components else {}

    all_names = sorted(set(current_by_name) | set(baseline_by_name))
    component_diffs: list[dict] = []
    summary = {"total_baseline": len(baseline_by_name), "total_current": len(current_by_name), "matched": 0, "modified": 0, "added": 0, "removed": 0}

    for name in all_names:
        old = baseline_by_name.get(name)
        cur = current_by_name.get(name)
        if old and cur:
            if old["leaf_hash"] == cur["leaf_hash"]:
                status = "match"
                summary["matched"] += 1
            else:
                status = "modified"
                summary["modified"] += 1
        elif cur and not old:
            status = "added" if baseline_components else "current"
            if baseline_components:
                summary["added"] += 1
        else:
            status = "removed"
            summary["removed"] += 1

        component_diffs.append(
            {
                "name": name,
                "status": status,
                "old_size": old["size"] if old else None,
                "new_size": cur["size"] if cur else None,
                "old_sha256": old.get("content_sha256") if old else None,
                "new_sha256": cur.get("content_sha256") if cur else None,
                "old_leaf_hash": old["leaf_hash"] if old else None,
                "new_leaf_hash": cur["leaf_hash"] if cur else None,
                "current_index": cur["index"] if cur else None,
                "baseline_index": old.get("index") if old else None,
            }
        )

    baseline_tree = build_merkle_tree_from_leaves(baseline_components) if baseline_components else None
    annotated_levels_top_down: list[list[dict]] = []

    for nodes in current_tree["levels_top_down"]:
        node_level = nodes[0]["level"] if nodes else 0
        baseline_level = None
        if baseline_tree and node_level < len(baseline_tree["levels"]):
            baseline_level = baseline_tree["levels"][node_level]

        row: list[dict] = []
        for node_idx, node in enumerate(nodes):
            base_node = baseline_level[node_idx] if baseline_level and node_idx < len(baseline_level) else None
            if node["level"] == 0:
                base_leaf = baseline_by_name.get(node["label"])
                changed = bool(baseline_components and (not base_leaf or base_leaf["leaf_hash"] != node["hash"]))
                baseline_hash = base_leaf["leaf_hash"] if base_leaf else None
            else:
                changed = bool(baseline_tree and (not base_node or base_node["hash"] != node["hash"]))
                baseline_hash = base_node["hash"] if base_node else None

            annotated = dict(node)
            annotated["changed"] = changed
            annotated["baseline_hash"] = baseline_hash
            row.append(annotated)
        annotated_levels_top_down.append(row)

    text_diffs: list[dict] = []
    if baseline_bytes and current_bytes:
        for item in component_diffs:
            if item["status"] != "modified":
                continue
            name = item["name"]
            if name in baseline_bytes and name in current_bytes:
                try:
                    old_lines = _extract_lines_for_diff(name, baseline_bytes[name])
                    new_lines = _extract_lines_for_diff(name, current_bytes[name])
                    changes = compute_line_diff(old_lines, new_lines)
                    if changes:
                        text_diffs.append({"component": name, "changes": changes})
                except Exception:
                    text_diffs.append(
                        {
                            "component": name,
                            "changes": [
                                {"type": "removed", "text": f"SHA-256: {item['old_sha256']}"},
                                {"type": "added", "text": f"SHA-256: {item['new_sha256']}"},
                            ],
                        }
                    )

    return {
        "component_diffs": component_diffs,
        "summary": summary,
        "annotated_levels_top_down": annotated_levels_top_down,
        "text_diffs": text_diffs,
    }
