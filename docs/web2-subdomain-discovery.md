# Web2 subdomain candidate discovery

Recon can use an operator-maintained local DNS-label list when the scan scope
contains an explicit wildcard host. Put one DNS label per line in
`$ENGINE_DATA_DIR/web-subdomain-labels.txt`, or set
`ENGINE_WEB_SUBDOMAIN_WORDLIST` to a local file. A relative configured path is
resolved beneath `ENGINE_DATA_DIR`. Blank lines and `#` comments are ignored.
Each entry must be one ASCII DNS label; full hostnames, URLs, wildcards, and
invalid labels are skipped. The file is limited to 1 MiB and 25,000 distinct
labels. Recon does not download wordlists at scan time.

The default generation limit is 96 candidates. Operators can set
`ENGINE_WEB_MAX_SUBDOMAIN_CANDIDATES` from 1 to 2,000. Candidates are
distributed across the explicitly authorized wildcard roots and draw from
observed subdomain labels, the built-in service labels, and the local list.
Where evidence supports it, generation includes one-, two-, and three-label
prefixes. Candidate depth is the number of labels before the authorized root.

Candidate generation does not add hosts to authorization. Before active DNS
and HTTP checks, recon reserves each request through the shared scan-wide
budget. It compares DNS answers with three random-label controls per tested
root and HTTP response fingerprints, including certificate SHA-256 when
httpx reports it, with controls on the same scheme. A name
that remains ambiguous is retained as a candidate for review. Wildcard names
from an in-scope TLS certificate are retained as leads and are not probed by
the certificate-expansion pass itself. Only a candidate with distinguishing
evidence and an attackable scope decision becomes an active recon target.

The target profile records wordlist status, generated count, budget status,
wildcard controls, candidate outcomes, and the complete JSONL artifact at
`recon/subdomain-candidate-results.jsonl`. The UI and lead agent receive a
bounded candidate summary; the full artifact preserves the remaining names
and reasons for deferred or inconclusive candidates.
