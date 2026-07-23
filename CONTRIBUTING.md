# Contributing

Use Python 3.11 or newer. Runtime changes must remain dependency-free unless a compelling portability case is documented. Keep policy and certificate output deterministic across Windows and Unix.

Before submitting a change, run:

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
python -m autonomy_authz verify examples/vehicle-policy.json
```

Add tests for malformed input, denied policies, boundary values, and ordering whenever behavior changes. Certificate-format changes require a version increment and coordinated independent-checker fixtures. Do not weaken limits or silently fall back from exact synthesis to heuristics.

