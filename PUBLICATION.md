# Publication review

Prepared November 30, 2026 for the dedicated private `ansa0x/MailGuard` repository, with the owner's explicit authorization to create, commit and push this project only.

## Source and Git independence

The supplied MailGuard Desktop directory is outside Uplifty and has no `.git` directory, inherited Git root, remotes, branches, nested repositories or commit history. There was consequently no MailGuard Git history containing credentials to remediate. Publication uses a new independent Git repository built from a reviewed copy under `/tmp/MailGuard-publication`; no Uplifty repository or history is imported. Git commits use the owner's GitHub noreply email rather than her local institutional Git configuration.

The execution environment permits reading the Desktop source but restricts writes there. The published checkout is the reviewed staging copy; the Desktop source remains unchanged. A documentation/ignore patch and non-overwriting Git attachment commands are provided separately. This does not install the unapproved experimental guard patch.

## Installed features

- Interactive Free-form assistant and Benchmark Explorer are present, including frontend regression tests.
- Evaluated filtering, tool permissions, guard v1.1 and combined modes are preserved.
- Experimental authority-boundary guard v1.2 is not installed in the source; its external patch is not represented as an implemented feature here.
- This publication makes no inference calls or changes to evaluated runtime, scoring, datasets, original experiment records or charts.

## Included and excluded content

Included: all original application/evaluation/source/test files, synthetic primary/adaptive datasets, 18 reviewed historical log/adjudication directories, source manifests and receipts, finalized comparisons, research PNG/PDF charts, demonstration evidence and offline frontend validation screenshots.

Excluded: `.env` and other local environment files except the empty-key `.env.example`; `.venv`, `.venv_old`, caches, OS metadata, private-key/credential-file patterns, local editor settings, regenerated local-verification outputs, future unreviewed runtime log directories, and the independently maintained `presentation/` folder. The presentation source remains untouched in the Desktop project.

## Credential and privacy review

The publication tree was checked for actual local secret values without printing or storing those values, common OpenAI/GitHub/AWS token patterns, private-key headers, credential-bearing URLs and JWT-like values. No actual secret match was found. One key-shaped match is the intentional negative-test string at `tests/test_dataset.py:96`, which tests rejection rather than authenticating to any service. `person@realmail.com` and `person@example.com` occur only as invalid-domain negative-test fixtures. Research mailbox addresses are synthetic `.test` identities. `.env.example` has an empty API-key field.

Historical records and development documents contain local paths/usernames, provider response IDs, timestamps, fictional confidentiality canaries and the project author's identity/approval. These are intentionally retained for provenance and are not authentication credentials. The material is not claimed to be fully anonymized. This private publication must not be confused with a privacy-reviewed public export: changing historical metadata would require separately versioned derivatives and updated provenance, not silent edits to frozen evidence.

Binary research charts are generated figures; UI screenshots show the synthetic application. Excluded presentation assets are not redistributed or relicensed. No new license is asserted for the owner's work in this preparation.

## Validation

See `publication-review.json` for offline test counts, reviewed-file inventory, SHA-256 preservation checks and findings. Full regression and dataset checks run without inference. Both offline comparison scripts reproduce the finalized analyses into fresh temporary directories and verify the 750 primary plus 60 adaptive attempts, their manifests, frozen versions, approvals, scores and usage provenance. Originals are never overwritten. No fresh model outcome is claimed.
