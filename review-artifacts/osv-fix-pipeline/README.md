# OSV fix pipeline regression replay

This test independently checks [pip-audit PR #1147](https://github.com/pypa/pip-audit/pull/1147), authored by chaitanyagarware. It exercises dependency collection, OSV queries, fix selection and the requirements-file update. It does not install the affected packages.

The eight cases cover `fastmcp` and `fastmcp-slim`, vulnerable versions `3.4.9` and `4.1.1`, and both orders of the advisory's affected entries. The expected fixed versions are `3.4.10` and `4.1.2`, respectively. Unexpected live HTTP requests are rejected by the test.

Download [GHSA-7xgj-8392-5q4r from OSV](https://api.osv.dev/v1/vulns/GHSA-7xgj-8392-5q4r) and save the original response bytes beside the test as `GHSA-7xgj-8392-5q4r.json`. The captured response used for these results has SHA-256 `f9b9652298d40b9353fc7ef8219c1a09a406b44c95b5703911b7aa3b2bec1a28`. If OSV has updated the advisory, the downloaded response may differ and should be reviewed before comparing results.

In an environment with the repository's test dependencies installed, set `PIP_AUDIT_REVIEW_SOURCE` to an absolute checkout path for the commit being tested. Then run:

```sh
python -m pytest review-artifacts/osv-fix-pipeline/test_osv_fix_pipeline.py -q --tb=short
```

On Windows with Python 3.11.9, base `864264baeb9a9e30115a0f2838fe4769cf5a0840` passes four cases and fails four. Head `95c7ff3d9dc7a2c8ded45de7bf872db2f6a7a6ff` passes all eight. With the original advisory order, the base moves `3.4.9` to `4.1.2`; with reversed order, it leaves `4.1.1` unchanged. The head writes the expected patch release in each case and queries it again before updating the file.

The existing offline tests in `test/service/test_osv.py` and `test/test_fix.py` also passed: 26 passed, five online tests deselected. The full suite was not completed. This is a replay of one advisory, not a live audit of every advisory affecting these packages.
