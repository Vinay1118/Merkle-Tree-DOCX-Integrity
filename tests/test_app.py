from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

APP_DIR = Path(__file__).resolve().parents[1]
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import app as flask_app_module
import merkle_core


def _make_sample_docx(
    path: Path,
    body_xml: str | None = None,
    extra_parts: dict[str, bytes] | None = None,
) -> Path:
    if body_xml is None:
        body_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body>"
            "<w:p><w:r><w:t>MERKLE TREE DIGITAL SIGNATURE</w:t></w:r></w:p>"
            "<w:p><w:r><w:t>Student Name: Vinay</w:t></w:r></w:p>"
            "<w:p><w:r><w:t>Experiment: Document Integrity Verification</w:t></w:r></w:p>"
            "</w:body></w:document>"
        )

    parts: dict[str, bytes] = {
        "[Content_Types].xml": b'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>',
        "_rels/.rels": b'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"></Relationships>',
        "docProps/core.xml": (
            b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            b'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            b"<dc:creator>python-docx</dc:creator>"
            b"</cp:coreProperties>"
        ),
        "word/document.xml": body_xml.encode("utf-8"),
    }
    if extra_parts:
        parts.update(extra_parts)

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in parts.items():
            zf.writestr(name, data)
    return path


class MerkleCoreTests(unittest.TestCase):
    def test_merkle_tree_proofs_for_single_odd_and_even(self):
        for count in (1, 3, 4, 5):
            components = {f"part_{i}.xml": f"data-{i}".encode("utf-8") for i in range(count)}
            tree = merkle_core.build_merkle_tree(components)
            self.assertEqual(tree["component_count"], count)
            root_only, cnt_only = merkle_core.build_merkle_root(components)
            self.assertEqual(root_only, tree["root"])
            self.assertEqual(cnt_only, count)

            for idx, comp in enumerate(tree["components"]):
                proof = merkle_core.generate_merkle_proof(tree, idx)
                self.assertTrue(
                    merkle_core.verify_merkle_proof(comp["leaf_hash"], proof, tree["root"]),
                    f"Proof failed for count={count}, idx={idx}",
                )

    def test_merkle_determinism_regardless_of_dict_order(self):
        comp_a = {"b.xml": b"2", "a.xml": b"1", "c.xml": b"3"}
        comp_b = {"c.xml": b"3", "a.xml": b"1", "b.xml": b"2"}
        self.assertEqual(
            merkle_core.build_merkle_root(comp_a),
            merkle_core.build_merkle_root(comp_b),
        )

    def test_extract_components_rejects_traversal_and_invalid_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_file = Path(tmp) / "not_a_zip.docx"
            bad_file.write_bytes(b"hello world")
            with self.assertRaises(ValueError):
                merkle_core.extract_components(bad_file)

            traversal_docx = Path(tmp) / "traversal.docx"
            with zipfile.ZipFile(traversal_docx, "w") as zf:
                zf.writestr("word/document.xml", b"<w:document/>")
                zf.writestr("../escape.txt", b"bad")
            with self.assertRaises(ValueError):
                merkle_core.extract_components(traversal_docx)

    def test_tamper_handles_xml_special_chars_and_split_runs(self):
        split_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body>"
            "<w:p><w:r><w:t>Student Name: </w:t></w:r><w:r><w:t>Vin</w:t></w:r><w:r><w:t>ay</w:t></w:r></w:p>"
            "</w:body></w:document>"
        )
        with tempfile.TemporaryDirectory() as tmp:
            src = _make_sample_docx(Path(tmp) / "split.docx", body_xml=split_xml)
            dst = Path(tmp) / "tampered.docx"
            result = merkle_core.tamper_docx_component(
                src, dst, "word/document.xml", "Vinay", "Bob & <Mallory>"
            )
            self.assertEqual(result["method"], "cross_run_paragraph_replace")
            comps = merkle_core.extract_components(dst)
            ET.fromstring(comps["word/document.xml"])  # Must stay valid XML
            paragraphs = merkle_core.extract_document_paragraphs(comps["word/document.xml"])
            self.assertEqual(paragraphs, ["Student Name: Bob & <Mallory>"])


class FlaskIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        root = Path(self.tmp_dir.name)
        self.orig_paths = {
            "STORAGE": flask_app_module.STORAGE,
            "UPLOADS": flask_app_module.UPLOADS,
            "TAMPERED": flask_app_module.TAMPERED,
            "SIGNATURES": flask_app_module.SIGNATURES,
            "KEYS": flask_app_module.KEYS,
            "REPORTS": flask_app_module.REPORTS,
            "TEMP_DIR": flask_app_module.TEMP_DIR,
            "PRIVATE_KEY_FILE": flask_app_module.PRIVATE_KEY_FILE,
            "PUBLIC_KEY_FILE": flask_app_module.PUBLIC_KEY_FILE,
        }

        storage = root / "storage"
        flask_app_module.STORAGE = storage
        flask_app_module.UPLOADS = storage / "uploads"
        flask_app_module.TAMPERED = storage / "tampered"
        flask_app_module.SIGNATURES = storage / "signatures"
        flask_app_module.KEYS = storage / "keys"
        flask_app_module.REPORTS = storage / "reports"
        flask_app_module.TEMP_DIR = storage / "tmp"
        for folder in (
            flask_app_module.UPLOADS,
            flask_app_module.TAMPERED,
            flask_app_module.SIGNATURES,
            flask_app_module.KEYS,
            flask_app_module.REPORTS,
            flask_app_module.TEMP_DIR,
        ):
            folder.mkdir(parents=True, exist_ok=True)
        flask_app_module.PRIVATE_KEY_FILE = flask_app_module.KEYS / "private.pem"
        flask_app_module.PUBLIC_KEY_FILE = flask_app_module.KEYS / "public.pem"

        flask_app_module.app.config["TESTING"] = True
        self.client = flask_app_module.app.test_client()

    def tearDown(self):
        for attr, val in self.orig_paths.items():
            setattr(flask_app_module, attr, val)
        self.tmp_dir.cleanup()

    def _upload_sample(self) -> Path:
        sample_path = Path(self.tmp_dir.name) / "sample.docx"
        _make_sample_docx(sample_path)
        res = self.client.post(
            "/upload",
            data={"document": (io.BytesIO(sample_path.read_bytes()), "sample.docx")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"sample.docx", res.data)
        return sample_path

    def test_full_sign_tamper_verify_and_downloads(self):
        self._upload_sample()

        # Generate keys & sign
        res_keys = self.client.post("/keys", follow_redirects=True)
        self.assertEqual(res_keys.status_code, 200)
        res_sign = self.client.post("/sign", follow_redirects=True)
        self.assertEqual(res_sign.status_code, 200)
        self.assertIn(b"SIGNED MANIFEST ACTIVE", res_sign.data)

        # Verify original
        res_ok = self.client.post("/verify", data={"version": "original"}, follow_redirects=True)
        self.assertEqual(res_ok.status_code, 200)
        self.assertIn(b"DIGITAL SIGNATURE VALID", res_ok.data)
        self.assertIn(b"EXACT MATCH", res_ok.data)

        # Tamper word/document.xml
        res_tamper = self.client.post(
            "/tamper",
            data={"component": "word/document.xml", "old_value": "Vinay", "new_value": "Attacker"},
            follow_redirects=True,
        )
        self.assertEqual(res_tamper.status_code, 200)
        self.assertIn(b"Tampered copy created", res_tamper.data)

        # Verify tampered copy -> must pinpoint component & text diff
        res_bad = self.client.post("/verify", data={"version": "tampered"}, follow_redirects=True)
        self.assertEqual(res_bad.status_code, 200)
        self.assertIn(b"TAMPERING DETECTED", res_bad.data)
        self.assertIn(b"word/document.xml", res_bad.data)
        self.assertIn(b"Student Name: Vinay", res_bad.data)
        self.assertIn(b"Student Name: Attacker", res_bad.data)

        # Downloads work cleanly
        for route in ("manifest", "public-key", "tampered", "report"):
            dl = self.client.get(f"/download/{route}")
            self.assertEqual(dl.status_code, 200, f"Download failed for {route}")
            dl.close()

    def test_custom_external_verify_and_key_rotation(self):
        self._upload_sample()
        self.client.post("/sign", follow_redirects=True)

        # Upload a custom modified file directly in Step 04
        custom_path = Path(self.tmp_dir.name) / "external.docx"
        _make_sample_docx(
            custom_path,
            extra_parts={"word/rogue.xml": b"<rogue>injected</rogue>"},
        )
        res_custom = self.client.post(
            "/verify",
            data={
                "version": "custom",
                "custom_document": (io.BytesIO(custom_path.read_bytes()), "external.docx"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(res_custom.status_code, 200)
        self.assertIn(b"TAMPERING DETECTED", res_custom.data)
        self.assertIn(b"word/rogue.xml", res_custom.data)

        # Rotate keys -> verifying original now reports invalid signature
        self.client.post("/keys/rotate", follow_redirects=True)
        res_rot = self.client.post("/verify", data={"version": "original"}, follow_redirects=True)
        self.assertEqual(res_rot.status_code, 200)
        self.assertIn(b"DIGITAL SIGNATURE INVALID", res_rot.data)

    def test_v1_manifest_backward_compatibility(self):
        sample_path = self._upload_sample()
        self.client.post("/sign", follow_redirects=True)

        # Strip manifest down to v1 schema fields
        sig_files = list(flask_app_module.SIGNATURES.glob("*.json"))
        self.assertEqual(len(sig_files), 1)
        manifest = json.loads(sig_files[0].read_text(encoding="utf-8"))
        v1_manifest = {
            "hash_algorithm": manifest["hash_algorithm"],
            "signature_algorithm": manifest["signature_algorithm"],
            "merkle_root": manifest["merkle_root"],
            "component_count": manifest["component_count"],
            "signature": manifest["signature"],
        }
        sig_files[0].write_text(json.dumps(v1_manifest, indent=4), encoding="utf-8")

        # Tamper metadata component docProps/core.xml
        self.client.post(
            "/tamper",
            data={"component": "docProps/core.xml", "old_value": "python-docx", "new_value": "forged-author"},
            follow_redirects=True,
        )
        res_bad = self.client.post("/verify", data={"version": "tampered"}, follow_redirects=True)
        self.assertEqual(res_bad.status_code, 200)
        self.assertIn(b"TAMPERING DETECTED", res_bad.data)
        self.assertIn(b"docProps/core.xml", res_bad.data)
        self.assertTrue(sample_path.exists())


if __name__ == "__main__":
    unittest.main()
