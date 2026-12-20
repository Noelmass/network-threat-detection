# Dataset Artifact Security Audit

**Audit date:** `2026-12-20` (around `10:26 +05:30`)
**Project root:** `/home/noel/network-threat-detection`
**Audit type:** Strictly passive, static read-only inspection (no files executed, extracted, imported, modified, moved, deleted, or uploaded).

## Scan Scope

- `data/raw/` (6 subdirectories, **10 files** total; `data/raw/cic_bell_dns/` is empty)
- `data/processed/` (empty — 0 files)
- `data/sample_pcaps/` (empty — 0 files)
- `data/manifests/` (empty — 0 files)
- Other dataset staging directories in project root: **none found** (checked `find . -maxdepth 2`).

No hidden files were found under `data/`.

## Tool & Antivirus Availability

| Tool | Status | Path | Notes |
| --- | --- | --- | --- |
| `file` | Available | `/usr/bin/file` | Used for magic-byte file type and MIME detection |
| `7z` | Available | `/usr/bin/7z` | Not needed (0 archives found) |
| `unzip` | Available | `/usr/bin/unzip` | Not needed (0 archives found) |
| `tar` | Available | `/usr/bin/tar` | Not needed (0 archives found) |
| `unrar` | Available | `/usr/bin/unrar` | Not needed (0 archives found) |
| `rar` | Available | `/usr/bin/rar` | Not needed (0 archives found) |
| `clamscan` | **Unavailable** | Not found on `PATH` | Antivirus scanning could **not** be performed |
| `freshclam` | **Unavailable** | Not found on `PATH` | Signature updates could **not** be checked |
| `sigtool` | **Unavailable** | Not found on `PATH` | Signature database metadata could **not** be checked |

**ClamAV signature database status:** **Unavailable / Unknown** (`clamscan`, `freshclam`, and `sigtool` were not found on `PATH`). No antivirus scan was executed, and no file received a `NO_DETECTION` result.

*(Note: `which` returned exit code `1` with sandbox notice; only `/usr/bin/file`, `/usr/bin/7z`, `/usr/bin/unzip`, `/usr/bin/tar`, `/usr/bin/unrar`, and `/usr/bin/rar` were located on `PATH`.)*

---

## Per-File Audit Results

All 10 files have permissions `-rw-rw-r--` (no executable bit set). No Windows PE (`MZ`), Linux ELF, Mach-O, script shebang (`#!`), or archive (`ZIP`/`7z`/`RAR`/`tar`/compressed) signatures were found.

### 1. `data/raw/cic_ids2017/Friday-WorkingHours.pcap`
- **File type (`file`):** `pcapng capture file - version 1.0` (`application/octet-stream`)
- **Magic bytes (first 16):** `0a0d0d0a480000004d3c2b1a01000000`
- **Extension mismatch:** **YES** — filename ends in `.pcap`, but file signature is **PCAPNG** (`pcapng capture file - version 1.0`).
- **File size:** `4,278,291,008` bytes during `find data -ls`, then `4,327,131,358` bytes at start of SHA-256 read (`changed_during_read=True` — file size/mtime changed while being hashed; likely still downloading/writing).
- **SHA-256 (snapshot — NOT final):** `0e3c4990762ed031e880d30225202d39cd73456049eb47d13400b525aecfe0dc` *(computed while file was actively changing; invalid as a final integrity hash)*
- **Archive members:** Not applicable (not an archive).
- **Antivirus result:** Not scanned (`clamscan` unavailable; signature database status unknown).
- **Classification:** `UNVERIFIED`
- **Reason for classification:** File was actively growing/modifying during static inspection (`changed_during_read=True`), so its complete contents and final SHA-256 could not be verified. Additionally, its `.pcap` extension does not match its actual `pcapng` format, and ClamAV is unavailable.
- **Recommended action:** Wait until the download/write completes, re-run static signature + SHA-256 hashing and `inventory.validate_pcap()`, and handle the `.pcapng` format explicitly (keep original untouched; note extension mismatch in corpus manifests).

### 2. `data/raw/ctu_botnet42/botnet-capture-20110810-neris.pcap`
- **File type (`file`):** `pcap capture file, microsecond ts (little-endian) - version 2.4 (Ethernet, capture length 65535)` (`application/vnd.tcpdump.pcap`)
- **Magic bytes (first 16):** `d4c3b2a1020004000000000000000000`
- **Extension mismatch:** No.
- **File size:** `58,266,506` bytes (`changed_during_read=False`)
- **SHA-256:** `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36`
- **Archive members:** Not applicable (not an archive).
- **Antivirus result:** Not scanned (`clamscan` unavailable; signature database status unknown).
- **Classification:** `NON_EXECUTABLE_DATA`
- **Reason for classification:** Verified PCAP capture format matching `.pcap` extension; non-executable file permissions (`-rw-rw-r--`). *(Note: as a CTU botnet capture, it contains simulated/captured malicious network traffic by design, not a standalone executable binary.)*
- **Recommended action:** Keep read-only under `data/raw/`; process strictly offline with passive tools only.

### 3. `data/raw/ctu_botnet42/SOURCE_README.md`
- **File type (`file`):** `ASCII text, with very long lines (352)` (`text/plain`)
- **Magic bytes (first 16):** `23204354552d4d616c776172652d4361` (`# CTU-Malware-Ca`)
- **Extension mismatch:** No.
- **File size:** `5,137` bytes (`changed_during_read=False`)
- **SHA-256:** `218f8941e3842dc060feec044689733af22e78495b6ab291f7396ea460fa392a`
- **Archive members:** Not applicable (not an archive).
- **Antivirus result:** Not scanned (`clamscan` unavailable; signature database status unknown).
- **Classification:** `NON_EXECUTABLE_DATA`
- **Reason for classification:** Plain ASCII documentation file matching `.md` extension; non-executable mode.
- **Recommended action:** Preserve unchanged as source documentation.

### 4. `data/raw/ctu_mixed_adware/2015-07-28_mixed.pcap`
- **File type (`file`):** `pcap capture file, microsecond ts (little-endian) - version 2.4 (Ethernet, capture length 262144)` (`application/vnd.tcpdump.pcap`)
- **Magic bytes (first 16):** `d4c3b2a1020004000000000000000000`
- **Extension mismatch:** No.
- **File size:** `893,718,425` bytes (`changed_during_read=False`)
- **SHA-256:** `30b8bf1c330825222b118205f73ecc8041ed305bfc82aed52781d998591665dd`
- **Archive members:** Not applicable (not an archive).
- **Antivirus result:** Not scanned (`clamscan` unavailable; signature database status unknown).
- **Classification:** `NON_EXECUTABLE_DATA`
- **Reason for classification:** Verified PCAP capture format matching `.pcap` extension; non-executable mode. *(Contains captured mixed/adware traffic by design, not a standalone executable.)*
- **Recommended action:** Keep read-only under `data/raw/`; process strictly offline with passive tools only.

### 5. `data/raw/ctu_mixed_adware/SOURCE_README.md`
- **File type (`file`):** `ASCII text` (`text/plain`)
- **Magic bytes (first 16):** `23204354552d4d697865642d43617074` (`# CTU-Mixed-Capt`)
- **Extension mismatch:** No.
- **File size:** `16,588` bytes (`changed_during_read=False`)
- **SHA-256:** `e6e1170efb0267f819f1e430cf74ff7de7359b8611a7b524833af53782bdb2d0`
- **Archive members:** Not applicable (not an archive).
- **Antivirus result:** Not scanned (`clamscan` unavailable; signature database status unknown).
- **Classification:** `NON_EXECUTABLE_DATA`
- **Reason for classification:** Plain ASCII documentation file matching `.md` extension; non-executable mode.
- **Recommended action:** Preserve unchanged as source documentation.

### 6. `data/raw/ctu_normal_dns/2015-03-24_capture1-only-dns.pcap`
- **File type (`file`):** `pcap capture file, microsecond ts (little-endian) - version 2.4 (Ethernet, capture length 262144)` (`application/vnd.tcpdump.pcap`)
- **Magic bytes (first 16):** `d4c3b2a1020004000000000000000000`
- **Extension mismatch:** No.
- **File size:** `772,961` bytes (`changed_during_read=False`)
- **SHA-256:** `7fbefbe1a18867bc683f59890cbc0124e5f6166e5aa13035fcf1ccf2f06f7ae4`
- **Archive members:** Not applicable (not an archive).
- **Antivirus result:** Not scanned (`clamscan` unavailable; signature database status unknown).
- **Classification:** `NON_EXECUTABLE_DATA`
- **Reason for classification:** Verified PCAP capture format matching `.pcap` extension; non-executable mode.
- **Recommended action:** Keep read-only under `data/raw/`; process strictly offline.

### 7. `data/raw/ctu_normal_dns/SOURCE_README.md`
- **File type (`file`):** `ASCII text` (`text/plain`)
- **Magic bytes (first 16):** `23204465736372697074696f6e0a2d20` (`# Description\n- `)
- **Extension mismatch:** No.
- **File size:** `928` bytes (`changed_during_read=False`)
- **SHA-256:** `567b7e7b0e3edf26ecb3ac9f68de2ad02cebc48698b8a255c087f7b52d069766`
- **Archive members:** Not applicable (not an archive).
- **Antivirus result:** Not scanned (`clamscan` unavailable; signature database status unknown).
- **Classification:** `NON_EXECUTABLE_DATA`
- **Reason for classification:** Plain ASCII documentation file matching `.md` extension; non-executable mode.
- **Recommended action:** Preserve unchanged as source documentation.

### 8. `data/raw/ctu_normal_https/2017-04-30_win-normal.pcap`
- **File type (`file`):** `pcap capture file, microsecond ts (little-endian) - version 2.4 (Ethernet, capture length 65535)` (`application/vnd.tcpdump.pcap`)
- **Magic bytes (first 16):** `d4c3b2a1020004000000000000000000`
- **Extension mismatch:** No.
- **File size:** `282,415,864` bytes (`changed_during_read=False`)
- **SHA-256:** `c78a00728f115ab8fc495fd395894c43fd90cb61054eb9ef4f2d024658d5ffc5`
- **Archive members:** Not applicable (not an archive).
- **Antivirus result:** Not scanned (`clamscan` unavailable; signature database status unknown).
- **Classification:** `NON_EXECUTABLE_DATA`
- **Reason for classification:** Verified PCAP capture format matching `.pcap` extension; non-executable mode. SHA-256 matches the previously reported inventory hash. *(Note: carries documented `ANOMALOUS_EPOCH_TIMESTAMPS` metadata anomaly recorded in `docs/agent_handoff/KNOWN_ISSUES.md`.)*
- **Recommended action:** Keep read-only under `data/raw/`; use relative timestamps during future offline event replay.

### 9. `data/raw/ctu_normal_https/SOURCE_README.md`
- **File type (`file`):** `ASCII text, with very long lines (306), with CRLF line terminators` (`text/plain`)
- **Magic bytes (first 16):** `23204465736372697074696f6e0d0a2d` (`# Description\r\n-`)
- **Extension mismatch:** No.
- **File size:** `2,633` bytes (`changed_during_read=False`)
- **SHA-256:** `e4ec481d387727d763928cd1ce9d98e3503153019a6c885ca631df3944a99dbd`
- **Archive members:** Not applicable (not an archive).
- **Antivirus result:** Not scanned (`clamscan` unavailable; signature database status unknown).
- **Classification:** `NON_EXECUTABLE_DATA`
- **Reason for classification:** Plain ASCII documentation file matching `.md` extension; non-executable mode.
- **Recommended action:** Preserve unchanged as source documentation.

### 10. `data/raw/dga_reference/dga_domains_sample.csv`
- **File type (`file`):** `CSV ASCII text` (`text/csv`)
- **Magic bytes (first 16):** `6467612c676f7a692c6d6f7274697363` (`dga,gozi,mortisc`)
- **Extension mismatch:** No.
- **File size:** `294,998` bytes (`changed_during_read=False`)
- **SHA-256:** `8e6ed2cce7cf9230c92401748847c3955b53cca355fa568263aadd615e1e1ef1`
- **Archive members:** Not applicable (not an archive).
- **Antivirus result:** Not scanned (`clamscan` unavailable; signature database status unknown).
- **Classification:** `NON_EXECUTABLE_DATA`
- **Reason for classification:** Plain ASCII CSV file matching `.csv` extension; non-executable mode.
- **Recommended action:** Preserve unchanged as reference domain data; treat domain strings purely as inert data (never resolve or connect to them).

---

## Summary Counts

| Metric | Count | Notes |
| --- | --- | --- |
| 1. Total files inspected | `10` | All located under `data/raw/` |
| 2. Executables found | `0` | No PE/ELF/Mach-O/script signatures or `+x` modes |
| 3. Archives found | `0` | No ZIP/7z/RAR/tar/compressed archives present |
| 4. Confirmed antivirus detections (`MALICIOUS_DETECTED`) | `0` | ClamAV unavailable — no AV scans executed |
| 5. Suspicious files (`SUSPICIOUS_EXECUTABLE` / `ARCHIVE_CONTAINS_EXECUTABLE`) | `0` | None found |
| 6. Unverified files (`UNVERIFIED`) | `1` | `data/raw/cic_ids2017/Friday-WorkingHours.pcap` (actively changing during read; `.pcap` ext vs `pcapng` format) |
| 7. Files with no detection (`NO_DETECTION`) | `0` | ClamAV unavailable; remaining 9 static files are `NON_EXECUTABLE_DATA` |
| 8. Unavailable tools | `3` | `clamscan`, `freshclam`, `sigtool` (not found on `PATH`; ClamAV DB status unknown) |

## Additional Security Notes

- **Packet payloads:** While no standalone executables or archives exist on disk, CTU botnet/mixed PCAPs contain real/simulated malicious network traffic **inside packet payloads** by design. Always process them strictly offline using passive tools and never replay raw packets onto a network.
- **DGA domain CSV:** Contains domain strings; treat strictly as inert text data and never perform DNS lookups against them.
- **No automated AV certification:** Even after ClamAV is optionally installed (requiring explicit user approval) and run, a clean result does not certify absolute safety.

---

## Addendum — Post-Download Verification of CIC-IDS2017 Friday (`2026-12-20`)

> **Historical Preservation Notice:** The findings recorded above remain unchanged as a point-in-time static audit snapshot from `~10:26 +05:30` on `2026-12-20`, when `Friday-WorkingHours.pcap` was still actively downloading/writing. This addendum records the subsequent completed download and offline validation result without rewriting the original snapshot.

- **Correct filename:** `data/raw/cic_ids2017/Friday-WorkingHours.pcapng` *(extension now matches actual PCAPNG format)*
- **Actual file size:** `8,839,309,056` bytes (`expected_size_match: True`, file stable — `changed: False`)
- **SHA-256:** `beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0` (`expected_sha256_match: True`)
- **Packet count:** `9,997,874`
- **Format:** `PCAPNG` (`pcapng`) — matches `.pcapng` extension
- **Capture start (UTC):** `2017-07-07T11:59:39.599128+00:00`
- **Capture end (UTC):** `2017-07-07T20:02:41.169108+00:00`
- **Duration:** `28,981.56998` seconds
- **Capinfos:** successful (`capinfos_ok: True`)
- **TShark:** successful (`tshark_ok: True`)
- **Inventory validation (`src.pcap.inventory.validate_pcap`):** `is_valid=True`, `errors=[]`
- **Antivirus note:** ClamAV (`clamscan`, `freshclam`, `sigtool`) remains unavailable, so no antivirus scan has been performed on this file.
- **Updated data-integrity status:** Static PCAPNG integrity and checksum verification are **complete**; original file is preserved unchanged under `data/raw/cic_ids2017/`.
