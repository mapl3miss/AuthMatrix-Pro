# AuthMatrix Pro+ — IDOR Passive Scanner & JWT Security Tool for Burp Suite

> **v1.1.0** | A Jython-based Burp Suite passive scanner that automatically detects **Unauthorized Access, Horizontal Privilege Escalation, and Vertical Privilege Escalation** vulnerabilities across full CRUD operations, with a built-in **JWT security toolkit** (alg:none passive scan + HMAC key brute-force passive scan).

---

## Features

### IDOR Detection Engine

| Detection Type | Description |
|---------------|-------------|
| **Unauthorized Access** | Strips all authentication info and replays the request, or substitutes a Guest Token |
| **Horizontal Privilege Escalation** | Replaces credentials with another user of the same privilege level |
| **Vertical Privilege Escalation** | Replaces credentials with a lower-privilege user |

### Full Request Logging

- **Every replayed request is logged** in the scan results, classified by auth type (Unauthorized / Horizontal / Vertical)
- Entries with detected vulnerabilities show IDOR tags (Read / Create / Update / Delete); entries with no findings are marked as gray "Safe"
- Status bar displays both total records and alert count for easy progress tracking

### Context Menu Integration

- Right-click selected requests in Burp Proxy History, Repeater, or other panels and choose **"Send to AuthMatrix Pro+"** to push them directly into the plugin for scanning
- Supports batch selection of multiple requests at once

### Result Sorting & Searching

- Scan results table supports **column header sorting** (toggle ascending / descending)
- Built-in **real-time search filter bar** — type a keyword to instantly filter matching result rows (case-insensitive)

### Full CRUD Coverage

| Operation | Detection Method | Default |
|-----------|-----------------|---------|
| **Read** | Response body similarity comparison against configurable threshold | Always On |
| **Create** | Path keyword matching + response keywords (e.g., "already exist", "duplicate") | On |
| **Update** | Path keyword matching + response keywords (e.g., "unchanged", "same value") | Off |
| **Delete** | Path keyword matching + response keywords (e.g., "not found", "deleted") | Off |

- A single alert can carry multiple IDOR tags, e.g., `Read+Create`, `Read+Delete`
- CUD detection operates independently from Read detection

### JWT Security Toolkit

**Interactive Tools:**
- **Decode / Encode**: Paste a JWT to split into Header/Payload/Signature; edit JSON and re-encode
- **alg:none Attack**: Generate 4 variants of `alg:none` attack vectors in one click
- **Secret Brute-Force**: Built-in dictionary of ~350 common weak secrets for offline HS256/HS384/HS512 brute-forcing; dictionary is fully editable
- **Expiry Check**: Automatically warns if the `exp` field has expired
- **Timestamp Tool**: Convert between Unix timestamps and human-readable dates (Local + UTC)

**Passive Scanning (Automated):**
- **alg:none Passive Scan**: Automatically detects JWT tokens in traffic, replaces `alg` with `none/None/NONE/nOnE` variants with empty signature, and replays. When a request contains multiple JWTs, all JWTs are replaced simultaneously — the vulnerability is only flagged if the response remains similar after all JWTs are bypassed. If the server doesn't validate the signature (returns a similar response), it flags a JWT signature bypass vulnerability
- **HMAC Key Brute-Force Passive Scan**: For JWTs signed with HS256/HS384/HS512, automatically attempts offline key brute-forcing using the built-in dictionary. If a key is found, re-signs and replays the JWT to confirm, then flags the vulnerability with the discovered key
- Each unique JWT token combination is scanned only once — no duplicate detection
- Results are unified with IDOR findings in the Scan Results tab, with `JWT` shown in the IDOR Tags column

---

## Installation

### Prerequisites

1. **Burp Suite** Professional or Community Edition
2. **Jython** Standalone JAR (2.7.x)

### Steps

1. Download Jython JAR: https://www.jython.org/download
2. In Burp Suite: `Extender` -> `Options` -> `Python Environment` -> Set Jython JAR path
3. `Extender` -> `Extensions` -> `Add`
   - Extension Type: **Python**
   - Extension File: Select `AuthMatrix Pro.py`
4. Once loaded, an **AuthMatrix Pro+** tab will appear in Burp Suite

---

## Usage Guide

### 1. Basic Configuration

| Setting | Description | Recommended |
|---------|-------------|-------------|
| Enable Plugin | Master switch | Enable during testing |
| Similarity Threshold | Body similarity percentage to flag as potential IDOR | 80% |
| HTTP Methods | Select which methods to scan (IDOR only; JWT scan is method-independent) | GET + POST to start |
| Response Exclusion Keywords | Responses containing these words are excluded (Read only) | error, denied, forbidden |
| Host / Path Filters | Control scan scope (shared by IDOR and JWT scanning) | Configure as needed |

### 2. Authentication Credentials

Configure credentials for three detection types in the **"Auth Config"** tab (Unauthorized / Horizontal / Vertical):

- **Request Headers**: Visual table — fill in the header name (e.g., `Cookie`) and value (e.g., `session=xxx`)
- **Request Parameters**: Visual table — fill in the parameter name (e.g., `csrf_token`) and value (e.g., `guest_token`)
- Supports dynamically adding / deleting rows; both GET and POST parameters will be replaced
- **Smart matching**: Headers and parameters are only replaced if they already exist in the original request — no new headers or parameters are injected, avoiding ineffective scans

### 3. CUD Detection

Configure in the "CUD Configuration" tab:

- **Path Keywords**: Keywords are matched against only the **last path segment** (e.g., `create` in `/api/users/create`), reducing false matches from intermediate path components
- **Response Keywords**: Flags as suspicious when the replayed response body contains these keywords
- `PUT`/`PATCH` requests are automatically classified as "Update"; `DELETE` as "Delete"
- Update and Delete switches are off by default — enable with caution

### 4. JWT Passive Scanning

Configure in "JWT Tool" -> "Passive Scan" sub-tab:

- **alg:none Passive Scan**: On by default. Tests whether JWT signature validation can be bypassed
- **HMAC Key Brute-Force Passive Scan**: On by default. Attempts offline dictionary-based key recovery for HMAC-signed JWTs
- The brute-force dictionary is maintained in the "Key Brute-Force" sub-tab and is fully editable
- JWT passive scanning is not subject to HTTP method filters but shares host/path filter rules

### 5. Scan Results

All replayed requests are logged in the results table, classified by authentication type.

| Column | Description |
|--------|-------------|
| Auth Type | Unauthorized (Physical Delete) / Unauthorized (GuestToken) / Horizontal / Vertical / JWT:alg:none(...) / JWT:WeakKey=... |
| IDOR Tags | Read / Create / Update / Delete / JWT (combinable) / Safe (no vulnerability found) |
| Sim% | Response similarity between original and replayed |

**Color Coding:**
- Purple: JWT vulnerability
- Blue: Read IDOR
- Green: Create IDOR
- Orange: Update IDOR
- Red: Delete IDOR
- Gray: Safe (no vulnerability detected)

### 6. JWT Interactive Tools

**Decode / Encode:**
1. Paste JWT Token -> Click "Decode"
2. Edit Header/Payload JSON
3. Click "Encode" to regenerate the token

**Secret Brute-Force:**
1. Paste the JWT Token to brute-force
2. ~350 common weak secrets are built in; add your own freely
3. Click "Start Brute Force" — supports HS256/HS384/HS512

**Timestamp Tool:**
- Convert between Unix timestamps and dates
- Displays both Local and UTC timezones

---

## Detection Principles

### Read IDOR

```
Original Request (UserA)  -> 200 + Business Data
Replay with New Creds     -> 200 + ???
Verdict: Body similarity >= threshold AND no exclusion keywords hit -> Suspected IDOR
```

### CUD IDOR

Dual-criteria detection — either condition triggers an alert:

- **Condition A (Similarity):** Same body similarity comparison as Read detection
- **Condition B (Response Semantics):** Response contains operation-specific keywords AND status code is not 401/403

| Operation | Example Keywords | Reasoning |
|-----------|-----------------|-----------|
| Create | "already exist", "duplicate" | Request bypassed auth and reached business logic |
| Update | "unchanged", "same value" | Server compared old/new values — auth was missing |
| Delete | "not found", "already deleted" | Server queried the target resource — auth was missing |

### JWT alg:none Passive Scan

```
Original Request: Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.xxx.sig
  1. Detect JWT tokens in request
  2. Build 4 alg:none variants: none / None / NONE / nOnE
  3. Replace all JWTs with empty signatures and replay
  4. Compare response: similarity >= threshold AND status != 401/403 -> Signature bypass found
```

### JWT HMAC Key Brute-Force Passive Scan

```
Original Request contains JWT (alg: HS256):
  1. Offline computation: HMAC-SHA256(header.payload, each dictionary key)
  2. Compare signatures: if match -> key discovered
  3. Re-sign JWT with found key and replay for verification
  4. Confirm and flag: JWT:WeakKey=discovered_key
```

---

## Important Notes

1. **Use with caution in production**: CUD detection and JWT scanning replay requests that may have side effects
2. **Credential validity**: Sessions/Tokens expire — ensure credentials are valid before scanning
3. **Performance impact**: 8 concurrent threads replay requests; be mindful of target load under high traffic. Task queue capped at 500 — oldest pending tasks are discarded when full
4. **False positives**: Public endpoints may produce high-similarity false positives; use allowlist/blocklist filters
5. **JWT deduplication**: Each unique JWT combination is scanned only once; clearing results also resets the dedup cache
6. **Log capacity**: Scan results are capped at 5,000 entries; clear results to resume logging when the limit is reached
7. **Large response protection**: Response bodies exceeding 256 KB are automatically truncated before similarity comparison, preventing excessive processing time
