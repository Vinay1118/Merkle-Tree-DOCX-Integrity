DOCX Integrity Guard - Local Flask Demonstration

Overview
--------
DOCX Integrity Guard demonstrates OpenXML (.docx) document signing and tamper
forensics using SHA-256 leaf/internal hashing, a domain-separated binary Merkle
Tree, and Ed25519 digital signatures.

Setup & Run (Windows PowerShell)
--------------------------------
1. Activate the virtual environment:
   .\.venv\Scripts\Activate.ps1
2. Install dependencies:
   pip install -r requirements.txt
3. Run the application:
   python app.py
4. Open http://127.0.0.1:5000 in your browser.

Workflow & Output Features
--------------------------
1. Upload a DOCX (or load a previously saved workspace document).
2. Generate/check the local Ed25519 key pair (displays public key fingerprint)
   and sign the document's Merkle Root (produces a detailed JSON manifest).
3. Simulate tampering on any XML component (e.g., word/document.xml or
   docProps/core.xml) with built-in document text preview and XML-safe updates.
4. Verify either the original document, the simulated modified copy, or any
   external .docx upload.
5. Inspect the output dashboard:
   - Verdict banner with independent Merkle Root and Ed25519 Signature checks
   - Exact modified/added/removed OpenXML component localization
   - Human-readable paragraph and XML content diff
   - Visual Binary Merkle Tree highlighting diverged nodes from leaf to root
   - Interactive Merkle Inclusion Proof inspector for every leaf component
   - Exportable JSON manifest, Ed25519 public key (.pem), tampered .docx, and
     forensic verification report (.json)

Running Tests
-------------
python -m unittest discover -s tests -v

Storage Directories (created automatically)
-------------------------------------------
- storage/uploads: uploaded original .docx files and metadata
- storage/tampered: simulated modified .docx copies
- storage/signatures: signed JSON manifests
- storage/reports: latest verification forensic reports
- storage/keys: Ed25519 key pair (private.pem, public.pem)

Security Note
-------------
This is a local academic demonstration, not a production deployment. The private
key is stored unencrypted on disk. Keep the app bound to localhost and do not
expose it to the internet. Protect storage/keys/private.pem.
