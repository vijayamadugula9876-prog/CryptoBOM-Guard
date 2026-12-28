# CI Gate Demonstration

## Failing test: MD5 in a production-path source file

A temporary Python file outside `testrepo/` was scanned. The scanner detected MD5 and the CI gate rejected the finding.

```text
CI GATE FAILED: Broken now cryptographic findings detected:
- MD5 (key size: 128) at docs/ci_gate_demo_md5.py:2
```

## Passing test: clean source findings

The CI gate was run with an empty findings list.

```text
CI GATE PASSED: 0 production findings checked. 0 total findings retained.
```

The original `out/source.json` was restored after both tests. Temporary demo files were removed.
