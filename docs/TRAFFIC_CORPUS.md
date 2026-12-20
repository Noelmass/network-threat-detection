# Traffic Corpus

**Last verified:** `2026-12-20` (all PCAPs validated offline using `src.pcap.inventory.validate_pcap` without modifying any original file).

## Approved Detection Scope Mapping

| Detection Module (In Scope) | Primary Dataset(s) | Supplementary / Reference Dataset(s) | Status |
| --- | --- | --- | --- |
| **1. DDoS Detection** | CIC-IDS2017 Friday (`Friday-WorkingHours.pcapng`) + compatible labelled flow dataset *(not yet acquired)* | — | Raw PCAPNG acquired & verified; labelled flow CSV not yet acquired |
| **2. Botnet C2 Beaconing Detection** | CTU-13 Scenario 42 (`botnet-capture-20110810-neris.pcap`) | CTU Mixed Capture 1 (`2015-07-28_mixed.pcap`), labelled synthetic event fixtures | Raw captures acquired & verified; periodic behavior still to be verified |
| **3. DGA Domain Detection** | DGA Domains Sample CSV (`dga_domains_sample.csv`) | CTU Normal DNS (`2015-03-24_capture1-only-dns.pcap`) | CSV & DNS PCAP acquired & verified; keep CSV training separate from packet-level testing |
| **4. Port Scanning Detection** | CIC-IDS2017 Friday (`Friday-WorkingHours.pcapng`) + compatible labelled flow dataset *(not yet acquired)* | — | Raw PCAPNG acquired & verified; labelled flow CSV not yet acquired |

### Deferred / Excluded Datasets & Categories
- **CIC-Bell-DNS-EXF-2021** (`data/raw/cic_bell_dns/` is empty): **DEFERRED** — do **not** download or use.
- **Excluded detection categories (out of scope):** DNS Tunnelling, Malware Inside Encrypted Sessions, Data Exfiltration. Do not create datasets, placeholders, detectors, models, or dashboard entries for them.

---

## Verified Acquired Corpus Inventory

All raw files reside under `data/raw/` (Git-ignored) and are preserved unchanged. No captures have been merged yet, and no timestamp offsets have been applied.

### 1. CIC-IDS2017 Friday (`data/raw/cic_ids2017/Friday-WorkingHours.pcapng`)
- **Dataset status:** `ACQUIRED_AND_VERIFIED`
- **Format / extension check:** `pcapng` — matches `.pcapng` extension *(note: during the earlier `DATASET_ARTIFACT_AUDIT.md` snapshot it was named `.pcap` and was still downloading; it is now complete and named `.pcapng`)*
- **Validation result (`inventory.validate_pcap`):** `is_valid=True`, `capinfos_ok=True`, `tshark_ok=True`, `errors=[]`
- **File size:** `8839309056` bytes (**exact match** to expected `8839309056`)
- **Packet count:** `9997874`
- **Capture start (UTC):** `2017-07-07T11:59:39.599128+00:00`
- **Capture end (UTC):** `2017-07-07T20:02:41.169108+00:00`
- **Duration:** `28981.56998` seconds
- **SHA-256:** `beff0dcce1eebc9b2454582f4dc8ed0ba0112b2c619a710bf03af93147254cd0` (**exact match** to expected checksum)
- **Intended role:** Primary source for **DDoS Detection** and **Port Scanning Detection** (note: raw PCAPNG itself does **not** carry ground-truth labels; a compatible labelled flow dataset is needed separately for supervised ML training).

### 2. CTU-13 Scenario 42 — Neris (`data/raw/ctu_botnet42/botnet-capture-20110810-neris.pcap`)
- **Dataset status:** `ACQUIRED_AND_VERIFIED`
- **Format / extension check:** `pcap` — matches `.pcap` extension
- **Validation result (`inventory.validate_pcap`):** `is_valid=True`, `capinfos_ok=True`, `tshark_ok=True`, `errors=[]`
- **File size:** `58266506` bytes
- **Packet count:** `323154`
- **Capture start (UTC):** `2011-08-10T09:01:40.475792+00:00`
- **Capture end (UTC):** `2011-08-10T13:49:29.289628+00:00`
- **Duration:** `17268.813836` seconds
- **SHA-256:** `b89cd5931f62d87ceff266568c97c6e36e56dd0330813cacadbc14a6c5576a36`
- **Source README:** `data/raw/ctu_botnet42/SOURCE_README.md` (notes this public capture contains botnet-only traffic from the infected VM; SHA-256 differs from the README's zip/malware hash, which is for the original `.exe` sample, not the PCAP).
- **Intended role:** Primary source for **Botnet C2 Beaconing Detection**. Periodic behavior must be empirically verified during extraction/analysis before claiming detector validation.

### 3. CTU Mixed Capture 1 (`data/raw/ctu_mixed_adware/2015-07-28_mixed.pcap`)
- **Dataset status:** `ACQUIRED_AND_VERIFIED`
- **Format / extension check:** `pcap` — matches `.pcap` extension
- **Validation result (`inventory.validate_pcap`):** `is_valid=True`, `capinfos_ok=True`, `tshark_ok=True`, `errors=[]`
- **File size:** `893718425` bytes
- **Packet count:** `1437980`
- **Capture start (UTC):** `2015-07-25T15:51:36.806330+00:00`
- **Capture end (UTC):** `2015-07-28T06:18:45.535840+00:00`
- **Duration:** `224828.72951` seconds
- **SHA-256:** `30b8bf1c330825222b118205f73ecc8041ed305bfc82aed52781d998591665dd`
- **Source README:** `data/raw/ctu_mixed_adware/SOURCE_README.md` (normal + adware infection + post-clean mixed traffic; notes UPnP traffic was intentionally kept because it is strongly periodic — important false-positive test case for beaconing!).
- **Intended role:** Supplementary traffic for **Botnet C2 Beaconing Detection**.

### 4. CTU Normal DNS (`data/raw/ctu_normal_dns/2015-03-24_capture1-only-dns.pcap`)
- **Dataset status:** `ACQUIRED_AND_VERIFIED`
- **Format / extension check:** `pcap` — matches `.pcap` extension
- **Validation result (`inventory.validate_pcap`):** `is_valid=True`, `capinfos_ok=True`, `tshark_ok=True`, `errors=[]`
- **File size:** `772961` bytes
- **Packet count:** `5966`
- **Capture start (UTC):** `2015-03-24T17:23:32.619989+00:00`
- **Capture end (UTC):** `2015-03-24T19:18:13.528959+00:00`
- **Duration:** `6880.90897` seconds
- **SHA-256:** `7fbefbe1a18867bc683f59890cbc0124e5f6166e5aa13035fcf1ccf2f06f7ae4`
- **Source README:** `data/raw/ctu_normal_dns/SOURCE_README.md` (normal home-network DNS-only traffic; matches 5966 packets and ~1.9h duration).
- **Intended role:** Benign DNS reference traffic for **DGA Domain Detection** packet-level testing.

### 5. CTU Normal-20 HTTPS (`data/raw/ctu_normal_https/2017-04-30_win-normal.pcap`)
- **Dataset status:** `ACQUIRED_AND_VERIFIED` (with documented timestamp anomaly)
- **Timestamp status:** **`ANOMALOUS_EPOCH_TIMESTAMPS`**
- **Format / extension check:** `pcap` — matches `.pcap` extension
- **Validation result (`inventory.validate_pcap`):** `is_valid=True`, `capinfos_ok=True`, `tshark_ok=True`, `errors=[]`
- **File size:** `282415864` bytes
- **Packet count:** `402724`
- **Embedded capture start (UTC):** `1970-01-01T00:00:00.000070+00:00`
- **Embedded capture end (UTC):** `1970-01-01T03:10:42.011831+00:00`
- **Embedded duration:** `11442.011761` seconds
- **SHA-256:** `c78a00728f115ab8fc495fd395894c43fd90cb61054eb9ef4f2d024658d5ffc5`
- **Source README:** `data/raw/ctu_normal_https/SOURCE_README.md` (identifies capture start as `2017/04/30 15:06:11 CEST`, April 30, 2017).
- **Handling & replay rule:** Preserve the original capture completely unchanged. Do **not** apply timestamp offsets yet. Use **relative timestamps** (elapsed offset from capture start) during future offline replay rather than treating `1970-01-01` as the real capture date.
- **Intended role:** Benign background/normal Windows HTTPS reference traffic.

### 6. DGA Domains Sample CSV (`data/raw/dga_reference/dga_domains_sample.csv`)
- **Dataset status:** `ACQUIRED_AND_VERIFIED` (CSV reference file — **not a PCAP**)
- **File size:** `294998` bytes
- **Row count:** `10000` lines (no header row; format: `<label>,<family_or_source>,<domain>`)
- **Label distribution observed:** `legit: 5019` (`legit:alexa`), `dga: 4981` (across `25` DGA families; top observed: `fobber: 233`, `tinba: 233`, `emotet: 231`, `kraken: 222`, `symmi: 207`, `ramnit: 206`, `simda: 203`, `pykspa: 202`, `corebot: 200`, `murofet: 200`)
- **SHA-256:** `8e6ed2cce7cf9230c92401748847c3955b53cca355fa568263aadd615e1e1ef1`
- **Intended role:** Primary training/evaluation corpus for **DGA Domain Detection** (character-level TF-IDF n-grams + Logistic Regression, optional entropy support). Keep CSV training separate from packet-level testing. **Never resolve these domains over DNS.**

---

## Pending / Not Yet Acquired
- **CIC-IDS2017 Friday compatible labelled flow CSV dataset** (for supervised DDoS / Port Scanning ML training, if desired; raw `Friday-WorkingHours.pcapng` does not contain ground-truth labels). Do **not** download without explicit user approval.

## Deferred
- **CIC-Bell-DNS-EXF-2021** — deferred; do **not** download or use.
