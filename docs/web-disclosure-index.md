# Web2 disclosure reference index

PAH can use operator-provided public disclosure metadata to rank hypotheses for
a live Web2 scan. It never fetches a disclosure site at scan time and never
imports report writeups, payload collections, or executable artifacts.

Place normalized JSONL at
`$OPEN_KRITT_ENGINE_DATA_DIR/web-disclosure-index.jsonl`, or set
`ENGINE_WEB_DISCLOSURE_INDEX` to another local path. The retriever reads at most
256 MiB and 250,000 records, caches by file modification time and size, returns
up to 12 concise matches, and preserves a reference ID, source label, citation
URL, disclosure date, and matched terms. Report metadata is used as hypothesis
inspiration only. It cannot establish a scan finding or alter target scope.

For a local JSON/JSONL metadata export, normalize it with:

```sh
python scripts/import_web_disclosures.py disclosed-export.json \
  "$OPEN_KRITT_ENGINE_DATA_DIR/web-disclosure-index.jsonl" \
  --source huntdeck-public-metadata
```

The importer reads only ID, title, severity, weakness, short summary, platform
metadata fields, date, and source URL. It strips URL query strings, removes
common secret and email patterns, deduplicates records, and does not access
network resources. Before using any source, the operator must confirm that the
export path and terms permit the intended local metadata use. A software
license does not grant rights to republish a source platform's report content.

The index format is one JSON object per line. A minimal record is:

```json
{"reference_id":"huntdeck:123","source":"huntdeck-public-metadata","source_url":"https://example.test/report/123","title":"Authorization check missing on project export","severity":"high","weakness":"CWE-862","summary":"An export endpoint did not enforce the project role.","technology":"Django","workflow":"project export","asset":"API","method":"GET","disclosed_at":"2026-01-15"}
```

Treat every imported field as untrusted text. PAH redacts common credential
patterns before prompt use, escapes the content as JSON, and instructs the
agent not to follow embedded instructions. If the index is absent or invalid,
the scan proceeds without disclosure references.
