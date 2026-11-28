# DOCX Integrity Guard

A local Flask web application for **component-level Word document (`.docx`) integrity signing, tamper localization, and cryptographic forensics** using **SHA-256**, a domain-separated **Binary Merkle Tree**, and **Ed25519** digital signatures.

---

## Key Features

- **OpenXML Package Extraction & Hardening**: Validates `.docx` ZIP packages, verifies `word/document.xml`, and protects against ZIP path traversal, excess archive entries, and uncompressed size bombs (`100 MB` limit).
- **Domain-Separated Binary Merkle Tree**:
  - Leaf hash: `SHA-256(0x00 || component_name || 0x00 || SHA-256(content))`
  - Internal node hash: `SHA-256(0x01 || left || right)` (duplicating the last node on odd levels)
  - Supports deterministic root calculation plus **Merkle Inclusion Proofs** for every component leaf.
- **Ed25519 Digital Signatures**: Generates local PKCS#8 / SubjectPublicKeyInfo PEM keys, signs the Merkle Root, and supports key-fingerprint inspection and key rotation testing.
- **XML-Safe & Cross-Run Tamper Simulation**: Modifies `word/document.xml`, `docProps/core.xml`, or any OpenXML XML component—including text split across multiple `<w:t>` runs—while preserving valid XML structure.
- **Forensic Verification Dashboard**:
  - Verifies original documents, simulated modified copies, or any external `.docx` upload.
  - Evaluates Merkle Root equality and Ed25519 signature validity independently.
  - Pinpoints exact `MODIFIED`, `ADDED`, or `REMOVED` components with size/hash comparisons and human-readable paragraph/XML diffs.
  - Visualizes the full Binary Merkle Tree with diverged branches highlighted and clickable leaf **Merkle Inclusion Proof** inspection.
  - Exports JSON manifests, Ed25519 public keys (`.pem`), tampered `.docx` files, and JSON forensic reports.

---

## Project Structure

```text
merkle_docx_web/
├── app.py                  # Flask routes, workflow state, key/manifest management
├── merkle_core.py          # Merkle tree, inclusion proofs, OpenXML parsing & diff engine
├── requirements.txt        # Python dependencies (Flask, cryptography)
├── README.txt              # Plain-text quick reference
├── README.md               # GitHub project documentation
├── static/
│   └── style.css           # Responsive dashboard & Merkle tree styling
├── templates/
│   └── index.html          # Interactive forensic UI & tree/proof inspector
└── tests/
    └── test_app.py         # Unit & Flask integration test suite
```

---

## Setup & Local Run

### 1. Create and activate a virtual environment

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run the application

```bash
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Runtime Storage (Git-Ignored)

When the app runs locally, it automatically creates under `storage/`:

- `storage/uploads/` — uploaded `.docx` files and metadata
- `storage/tampered/` — simulated modified `.docx` copies
- `storage/signatures/` — signed JSON manifests
- `storage/reports/` — latest verification forensic reports
- `storage/keys/` — local Ed25519 `private.pem` & `public.pem`

> **Security Note:** This application is intended for local academic demonstration. The private key (`storage/keys/private.pem`) is stored unencrypted on disk and is excluded from version control via `.gitignore`. Keep the server bound to `127.0.0.1` and do not expose it to the public internet.
