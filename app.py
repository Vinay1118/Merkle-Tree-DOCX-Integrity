from __future__ import annotations

import base64
import json
import os
import re
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from flask import Flask, flash, redirect, render_template, request, send_file, session, url_for
from werkzeug.utils import secure_filename

try:
    from .merkle_core import (
        build_merkle_root,
        build_merkle_tree,
        compare_trees_and_components,
        extract_components,
        extract_document_paragraphs,
        extract_xml_entries,
        format_fingerprint,
        generate_merkle_proof,
        sha256,
        tamper_docx_component,
        verify_merkle_proof,
    )
except ImportError:
    from merkle_core import (
        build_merkle_root,
        build_merkle_tree,
        compare_trees_and_components,
        extract_components,
        extract_document_paragraphs,
        extract_xml_entries,
        format_fingerprint,
        generate_merkle_proof,
        sha256,
        tamper_docx_component,
        verify_merkle_proof,
    )

BASE_DIR = Path(__file__).resolve().parent
STORAGE = BASE_DIR / "storage"
UPLOADS = STORAGE / "uploads"
TAMPERED = STORAGE / "tampered"
SIGNATURES = STORAGE / "signatures"
KEYS = STORAGE / "keys"
REPORTS = STORAGE / "reports"
TEMP_DIR = STORAGE / "tmp"

for folder in (UPLOADS, TAMPERED, SIGNATURES, KEYS, REPORTS, TEMP_DIR):
    folder.mkdir(parents=True, exist_ok=True)

PRIVATE_KEY_FILE = KEYS / "private.pem"
PUBLIC_KEY_FILE = KEYS / "public.pem"
SECRET_KEY_FILE = STORAGE / ".flask_secret"
DOC_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def _load_flask_secret() -> str:
    env_secret = os.environ.get("FLASK_SECRET_KEY")
    if env_secret:
        return env_secret
    if SECRET_KEY_FILE.exists():
        stored = SECRET_KEY_FILE.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_hex(32)
    SECRET_KEY_FILE.write_text(generated, encoding="utf-8")
    return generated


app = Flask(__name__)
app.secret_key = _load_flask_secret()
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB upload limit


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_valid_doc_id(doc_id: str | None) -> bool:
    return bool(doc_id and DOC_ID_RE.match(doc_id))


def ensure_keys(force_regenerate: bool = False) -> None:
    """Create a local Ed25519 key pair if missing, or rotate when explicitly requested."""
    if not force_regenerate and PRIVATE_KEY_FILE.exists() and PUBLIC_KEY_FILE.exists():
        return

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    PRIVATE_KEY_FILE.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    PUBLIC_KEY_FILE.write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def get_key_info() -> dict:
    """Return status and fingerprint of the active local Ed25519 key pair."""
    has_private = PRIVATE_KEY_FILE.exists()
    has_public = PUBLIC_KEY_FILE.exists()
    if not (has_private and has_public):
        return {
            "ready": False,
            "has_private": has_private,
            "has_public": has_public,
            "fingerprint": None,
            "fingerprint_hex": None,
            "public_pem": None,
        }

    pub_pem_bytes = PUBLIC_KEY_FILE.read_bytes()
    pub_key = serialization.load_pem_public_key(pub_pem_bytes)
    pub_der = pub_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fp_hex = sha256(pub_der).hex()
    return {
        "ready": True,
        "has_private": True,
        "has_public": True,
        "fingerprint": format_fingerprint(fp_hex),
        "fingerprint_hex": fp_hex,
        "public_pem": pub_pem_bytes.decode("utf-8").strip(),
    }


def _read_json(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=4), encoding="utf-8")


def _get_doc_filename(doc_id: str) -> str:
    meta = _read_json(UPLOADS / f"{doc_id}.meta.json")
    if meta and meta.get("filename"):
        return meta["filename"]
    manifest = _read_json(SIGNATURES / f"{doc_id}.json")
    if manifest and manifest.get("filename"):
        return manifest["filename"]
    return f"{doc_id[:12]}.docx"


def get_doc_paths() -> tuple[str | None, Path | None, Path | None]:
    doc_id = session.get("doc_id")
    if not _is_valid_doc_id(doc_id):
        return None, None, None
    return (
        doc_id,
        UPLOADS / f"{doc_id}.docx",
        TAMPERED / f"{doc_id}.docx",
    )


def list_saved_documents() -> list[dict]:
    """List DOCX files currently stored in storage/uploads for quick workspace selection."""
    docs: list[dict] = []
    for docx_file in sorted(UPLOADS.glob("*.docx"), key=lambda p: p.stat().st_mtime, reverse=True):
        doc_id = docx_file.stem
        if not _is_valid_doc_id(doc_id):
            continue
        docs.append(
            {
                "doc_id": doc_id,
                "filename": _get_doc_filename(doc_id),
                "size_kb": round(docx_file.stat().st_size / 1024, 1),
                "has_signature": (SIGNATURES / f"{doc_id}.json").exists(),
                "has_tampered": (TAMPERED / f"{doc_id}.docx").exists(),
            }
        )
    return docs


def _verify_signature_over_root(manifest: dict) -> tuple[bool, str]:
    """Verify the Ed25519 signature stored in manifest against the local public key."""
    if not PUBLIC_KEY_FILE.exists():
        return False, "Public key file (storage/keys/public.pem) is missing."

    try:
        public_key = serialization.load_pem_public_key(PUBLIC_KEY_FILE.read_bytes())
        signature = base64.b64decode(manifest["signature"])
        public_key.verify(signature, bytes.fromhex(manifest["merkle_root"]))
        return True, "Ed25519 signature over the signed Merkle Root is valid."
    except InvalidSignature:
        return False, "Ed25519 signature check failed (signature does not match public key or Merkle Root)."
    except Exception as exc:
        return False, f"Signature verification error: {exc}"


def _build_proofs_map(tree: dict) -> dict[str, list[dict]]:
    return {
        str(comp["index"]): generate_merkle_proof(tree, comp["index"])
        for comp in tree["components"]
    }


def _build_page_context() -> dict:
    doc_id, original_path, tampered_path = get_doc_paths()
    has_document = bool(original_path and original_path.exists())
    manifest_path = (SIGNATURES / f"{doc_id}.json") if doc_id else None
    manifest = _read_json(manifest_path) if manifest_path else None
    has_signature = manifest is not None
    has_tampered = bool(tampered_path and tampered_path.exists())

    filename = session.get("filename")
    if has_document and doc_id and not filename:
        filename = _get_doc_filename(doc_id)
        session["filename"] = filename

    key_info = get_key_info()
    original_tree = None
    preview_paragraphs: list[str] = []
    core_entries: list[str] = []
    xml_components: list[str] = []
    tamper_info = _read_json(TAMPERED / f"{doc_id}.meta.json") if doc_id else None
    verification_report = _read_json(REPORTS / f"{doc_id}.json") if doc_id else None

    if has_document and original_path:
        try:
            components = extract_components(original_path)
            original_tree = build_merkle_tree(components)
            original_tree["proofs_by_index"] = _build_proofs_map(original_tree)
            xml_components = [
                name for name in sorted(components) if name.lower().endswith(".xml")
            ]
            if "word/document.xml" in components:
                preview_paragraphs = extract_document_paragraphs(components["word/document.xml"])
            if "docProps/core.xml" in components:
                core_entries = extract_xml_entries(components["docProps/core.xml"])
        except Exception as exc:
            flash(f"Could not inspect stored document: {exc}", "error")

    # Decide which tree/component view to display in the inspector:
    # - If a verification report exists, display its verified/tampered annotated tree & component diffs
    # - Otherwise, display the uploaded document's Merkle tree & components
    active_tree_levels = None
    active_proofs = None
    active_components_table = None
    if verification_report:
        active_tree_levels = verification_report.get("annotated_levels_top_down")
        active_proofs = verification_report.get("proofs_by_index")
        active_components_table = verification_report.get("component_diffs")
    elif original_tree:
        active_tree_levels = [
            [{**node, "changed": False, "baseline_hash": None} for node in row]
            for row in original_tree["levels_top_down"]
        ]
        active_proofs = original_tree["proofs_by_index"]
        active_components_table = [
            {
                "name": comp["name"],
                "status": "signed" if has_signature else "ready",
                "old_size": comp["size"],
                "new_size": comp["size"],
                "old_sha256": comp["content_sha256"],
                "new_sha256": comp["content_sha256"],
                "old_leaf_hash": comp["leaf_hash"],
                "new_leaf_hash": comp["leaf_hash"],
                "current_index": comp["index"],
            }
            for comp in original_tree["components"]
        ]

    return {
        "doc_id": doc_id,
        "filename": filename,
        "has_document": has_document,
        "has_signature": has_signature,
        "has_tampered": has_tampered,
        "key_info": key_info,
        "original_tree": original_tree,
        "manifest": manifest,
        "manifest_json": json.dumps(manifest, indent=2) if manifest else None,
        "tamper_info": tamper_info,
        "verification_report": verification_report,
        "active_tree_levels": active_tree_levels,
        "active_proofs": active_proofs,
        "active_components_table": active_components_table,
        "preview_paragraphs": preview_paragraphs,
        "core_entries": core_entries,
        "xml_components": xml_components,
        "saved_documents": list_saved_documents(),
    }


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html", **_build_page_context())


@app.route("/upload", methods=["POST"])
def upload():
    uploaded = request.files.get("document")
    if not uploaded or not uploaded.filename:
        flash("Please choose a DOCX file first.", "error")
        return redirect(url_for("index"))

    safe_name = secure_filename(uploaded.filename)
    if not safe_name.lower().endswith(".docx"):
        flash("Only .docx files are accepted.", "error")
        return redirect(url_for("index"))

    doc_id = uuid.uuid4().hex
    destination = UPLOADS / f"{doc_id}.docx"
    uploaded.save(destination)

    try:
        components = extract_components(destination)
        tree = build_merkle_tree(components)
    except Exception as exc:
        destination.unlink(missing_ok=True)
        flash(str(exc), "error")
        return redirect(url_for("index"))

    _write_json(
        UPLOADS / f"{doc_id}.meta.json",
        {
            "doc_id": doc_id,
            "filename": safe_name,
            "uploaded_at": _utc_now_iso(),
            "component_count": tree["component_count"],
        },
    )

    session["doc_id"] = doc_id
    session["filename"] = safe_name
    flash(
        f"Uploaded and validated {safe_name} ({tree['component_count']} OpenXML components, "
        f"initial Merkle Root: {tree['root'][:16]}...).",
        "success",
    )
    return redirect(url_for("index"))


@app.route("/select/<doc_id>", methods=["POST"])
def select_document(doc_id: str):
    if not _is_valid_doc_id(doc_id):
        flash("Invalid document identifier.", "error")
        return redirect(url_for("index"))

    doc_path = UPLOADS / f"{doc_id}.docx"
    if not doc_path.exists():
        flash("Selected document was not found in storage.", "error")
        return redirect(url_for("index"))

    filename = _get_doc_filename(doc_id)
    session["doc_id"] = doc_id
    session["filename"] = filename
    flash(f"Loaded workspace document: {filename}", "success")
    return redirect(url_for("index"))


@app.route("/keys", methods=["POST"])
def generate_keys():
    try:
        already_existed = PRIVATE_KEY_FILE.exists() and PUBLIC_KEY_FILE.exists()
        ensure_keys(force_regenerate=False)
        info = get_key_info()
        action = "Verified existing" if already_existed else "Generated new"
        flash(f"{action} Ed25519 key pair (Fingerprint: {info['fingerprint']}).", "success")
    except Exception as exc:
        flash(f"Key generation failed: {exc}", "error")
    return redirect(url_for("index"))


@app.route("/keys/rotate", methods=["POST"])
def rotate_keys():
    try:
        ensure_keys(force_regenerate=True)
        info = get_key_info()
        flash(
            f"Rotated Ed25519 key pair (New Fingerprint: {info['fingerprint']}). "
            "Previously signed manifests will now fail signature verification unless re-signed.",
            "success",
        )
    except Exception as exc:
        flash(f"Key rotation failed: {exc}", "error")
    return redirect(url_for("index"))


@app.route("/sign", methods=["POST"])
def sign_document():
    doc_id, original_path, _ = get_doc_paths()
    if not doc_id or not original_path or not original_path.exists():
        flash("Upload a DOCX document before signing.", "error")
        return redirect(url_for("index"))

    try:
        components = extract_components(original_path)
        tree = build_merkle_tree(components)
        ensure_keys()
        key_info = get_key_info()

        private_key = serialization.load_pem_private_key(PRIVATE_KEY_FILE.read_bytes(), password=None)
        signature = private_key.sign(bytes.fromhex(tree["root"]))

        manifest = {
            "schema_version": 2,
            "filename": session.get("filename") or _get_doc_filename(doc_id),
            "signed_at": _utc_now_iso(),
            "hash_algorithm": "SHA-256",
            "signature_algorithm": "Ed25519",
            "public_key_fingerprint": key_info["fingerprint_hex"],
            "merkle_root": tree["root"],
            "component_count": tree["component_count"],
            "tree_depth": tree["tree_depth"],
            "total_bytes": tree["total_bytes"],
            "signature": base64.b64encode(signature).decode("ascii"),
            "components": tree["components"],
        }
        _write_json(SIGNATURES / f"{doc_id}.json", manifest)
        (REPORTS / f"{doc_id}.json").unlink(missing_ok=True)

        flash(
            f"Document signed successfully ({tree['component_count']} components, "
            f"tree depth {tree['tree_depth']}). Merkle Root: {tree['root']}",
            "success",
        )
    except Exception as exc:
        flash(f"Signing failed: {exc}", "error")

    return redirect(url_for("index"))


@app.route("/tamper", methods=["POST"])
def tamper_document():
    doc_id, original_path, tampered_path = get_doc_paths()
    if not doc_id or not original_path or not original_path.exists() or not tampered_path:
        flash("Upload a DOCX document first.", "error")
        return redirect(url_for("index"))

    old_value = request.form.get("old_value", "")
    new_value = request.form.get("new_value", "")
    target_component = request.form.get("component", "word/document.xml").strip() or "word/document.xml"

    try:
        tamper_result = tamper_docx_component(
            source_path=original_path,
            target_path=tampered_path,
            component_name=target_component,
            old_value=old_value,
            new_value=new_value,
        )
        tamper_result["created_at"] = _utc_now_iso()
        _write_json(TAMPERED / f"{doc_id}.meta.json", tamper_result)
        (REPORTS / f"{doc_id}.json").unlink(missing_ok=True)
        flash(
            f"Tampered copy created by modifying {target_component} "
            f"('{old_value}' → '{new_value}'). Select 'Modified copy' in Step 04 to test detection.",
            "success",
        )
    except Exception as exc:
        tampered_path.unlink(missing_ok=True)
        (TAMPERED / f"{doc_id}.meta.json").unlink(missing_ok=True)
        flash(f"Tampering simulation failed: {exc}", "error")

    return redirect(url_for("index"))


@app.route("/verify", methods=["POST"])
def verify_document():
    doc_id, original_path, tampered_path = get_doc_paths()
    if not doc_id or not original_path or not original_path.exists():
        flash("Upload a DOCX document first.", "error")
        return redirect(url_for("index"))

    manifest_path = SIGNATURES / f"{doc_id}.json"
    manifest = _read_json(manifest_path)
    if not manifest:
        flash("Sign the original document before verification.", "error")
        return redirect(url_for("index"))

    version = request.form.get("version", "original")
    temp_custom_path: Path | None = None

    try:
        if version == "custom":
            custom_file = request.files.get("custom_document")
            if not custom_file or not custom_file.filename:
                flash("Choose a .docx file to verify against the active signature.", "error")
                return redirect(url_for("index"))
            safe_custom_name = secure_filename(custom_file.filename)
            if not safe_custom_name.lower().endswith(".docx"):
                flash("Only .docx files can be verified.", "error")
                return redirect(url_for("index"))
            temp_custom_path = TEMP_DIR / f"verify_{uuid.uuid4().hex}.docx"
            custom_file.save(temp_custom_path)
            verify_path = temp_custom_path
            target_label = f"External upload: {safe_custom_name}"
        elif version == "tampered":
            if not tampered_path or not tampered_path.exists():
                flash("No modified copy exists. Create one using Step 03 first.", "error")
                return redirect(url_for("index"))
            verify_path = tampered_path
            target_label = "Simulated modified copy"
        else:
            verify_path = original_path
            target_label = f"Original uploaded document ({_get_doc_filename(doc_id)})"

        current_components = extract_components(verify_path)
        current_tree = build_merkle_tree(current_components)
        original_root = manifest["merkle_root"]
        current_root = current_tree["root"]

        signature_valid, signature_message = _verify_signature_over_root(manifest)
        root_matches = current_root == original_root

        # Reconstruct baseline components & XML bytes when available so v1 manifests and text diffs work
        baseline_bytes = None
        if original_path.exists():
            orig_components = extract_components(original_path)
            orig_tree = build_merkle_tree(orig_components)
            if orig_tree["root"] == original_root:
                baseline_bytes = orig_components
                if not manifest.get("components"):
                    manifest["components"] = orig_tree["components"]

        baseline_components = manifest.get("components")
        comparison = compare_trees_and_components(
            baseline_components=baseline_components,
            current_tree=current_tree,
            baseline_bytes=baseline_bytes,
            current_bytes=current_components,
        )

        if root_matches and signature_valid:
            verdict_status = "verified"
            verdict_title = "DIGITAL SIGNATURE VALID · DOCUMENT INTACT"
            verdict_summary = (
                "Recalculated Merkle Root matches the signed root and the Ed25519 signature verified cleanly."
            )
            flash_category = "success"
        elif not root_matches and signature_valid:
            verdict_status = "tampered"
            changed_names = [
                d["name"] for d in comparison["component_diffs"] if d["status"] in ("modified", "added", "removed")
            ]
            changed_label = ", ".join(changed_names) if changed_names else "document structure"
            verdict_title = "TAMPERING DETECTED · MERKLE ROOT MISMATCH"
            verdict_summary = (
                f"The Ed25519 manifest signature is authentic, proving the document was altered after signing. "
                f"Changed component(s): {changed_label}."
            )
            flash_category = "error"
        elif root_matches and not signature_valid:
            verdict_status = "invalid_signature"
            verdict_title = "DIGITAL SIGNATURE INVALID · UNTRUSTED KEY OR MANIFEST"
            verdict_summary = signature_message
            flash_category = "error"
        else:
            verdict_status = "compromised"
            verdict_title = "TAMPERING & SIGNATURE FAILURE DETECTED"
            verdict_summary = (
                f"Neither the Merkle Root nor the Ed25519 signature passed verification. {signature_message}"
            )
            flash_category = "error"

        key_info = get_key_info()
        report = {
            "doc_id": doc_id,
            "verified_at": _utc_now_iso(),
            "target_version": version,
            "target_label": target_label,
            "verdict_status": verdict_status,
            "verdict_title": verdict_title,
            "verdict_summary": verdict_summary,
            "root_matches": root_matches,
            "signature_valid": signature_valid,
            "signature_message": signature_message,
            "original_root": original_root,
            "current_root": current_root,
            "tree_depth": current_tree["tree_depth"],
            "component_count": current_tree["component_count"],
            "manifest_public_key_fingerprint": manifest.get("public_key_fingerprint"),
            "active_public_key_fingerprint": key_info.get("fingerprint_hex"),
            "active_public_key_formatted": key_info.get("fingerprint"),
            "summary": comparison["summary"],
            "component_diffs": comparison["component_diffs"],
            "annotated_levels_top_down": comparison["annotated_levels_top_down"],
            "text_diffs": comparison["text_diffs"],
            "proofs_by_index": _build_proofs_map(current_tree),
        }
        _write_json(REPORTS / f"{doc_id}.json", report)
        flash(f"{verdict_title} — {verdict_summary}", flash_category)

    except Exception as exc:
        flash(f"Verification failed: {exc}", "error")
    finally:
        if temp_custom_path:
            temp_custom_path.unlink(missing_ok=True)

    return redirect(url_for("index"))


@app.route("/download/<artifact>", methods=["GET"])
def download_artifact(artifact: str):
    doc_id, _, tampered_path = get_doc_paths()

    if artifact == "public-key":
        if not PUBLIC_KEY_FILE.exists():
            flash("Generate keys first before downloading the public key.", "error")
            return redirect(url_for("index"))
        return send_file(
            PUBLIC_KEY_FILE,
            as_attachment=True,
            download_name="ed25519_public.pem",
            mimetype="application/x-pem-file",
        )

    if not doc_id:
        flash("Select or upload a document first.", "error")
        return redirect(url_for("index"))

    stem = Path(_get_doc_filename(doc_id)).stem or doc_id[:12]

    if artifact == "manifest":
        path = SIGNATURES / f"{doc_id}.json"
        if not path.exists():
            flash("Sign the document first to download its manifest.", "error")
            return redirect(url_for("index"))
        return send_file(path, as_attachment=True, download_name=f"{stem}_manifest.json", mimetype="application/json")

    if artifact == "tampered":
        if not tampered_path or not tampered_path.exists():
            flash("Create a tampered copy first before downloading it.", "error")
            return redirect(url_for("index"))
        return send_file(
            tampered_path,
            as_attachment=True,
            download_name=f"{stem}_tampered.docx",
            mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )

    if artifact == "report":
        path = REPORTS / f"{doc_id}.json"
        if not path.exists():
            flash("Run verification first to download the forensic report.", "error")
            return redirect(url_for("index"))
        return send_file(path, as_attachment=True, download_name=f"{stem}_verification_report.json", mimetype="application/json")

    flash("Unknown download artifact requested.", "error")
    return redirect(url_for("index"))


@app.errorhandler(413)
def file_too_large(_error):
    flash("File is too large. Maximum upload size is 20 MB.", "error")
    return redirect(url_for("index"))


if __name__ == "__main__":
    # Local lab use only. Do not expose the Flask development server to the internet.
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "1") == "1"
    app.run(host=host, port=port, debug=debug)
