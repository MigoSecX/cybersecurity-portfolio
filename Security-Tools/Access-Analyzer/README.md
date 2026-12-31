# Access Analyzer

Learns who owns what from traffic captured with your own test accounts, then flags requests that break
that rule. It runs offline and sends nothing to the target.

## Features

- Reads HAR and Burp "Save items" XML, one file per account
- Infers ownership from owner fields, object creation and collection listings (reading is not owning)
- Reports access by non-owners and exposed IDs, with a manual reproduction request
- Lists object and account combinations you have not tried yet

## Requirements and installation

Python 3.10+. From `Security-Tools/`:

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

```bash
access-analyzer --account a=captures/a.har --account b=captures/b.har --html report.html
```

1. Browse your own objects as account A and save the traffic. Repeat as account B.
2. Run the tool, then try the `untested` requests by hand as the other account.
3. Capture those attempts and run it again. Findings only come from requests in your captures.

Correct wrong ownership guesses with `--config`:

```json
{"owners": {"doc:7": "a"}, "shared": ["doc:9"], "public_types": ["product"], "privileged_accounts": ["admin"]}
```

## Benchmark

```bash
python -c "from access_analyzer.lab import run, score; print(score(run('captures')))"
```

It finds both bugs planted in the bundled lab, with no false positives or misses. The lab and the tool were
written together, so this is a regression test and says nothing about accuracy on real applications.

## Limitations

- IDs in request bodies, GraphQL and opaque slugs are not handled
- Wrapped listings such as `{"data": [...]}` are not used as ownership evidence
- Team, role and sharing models cause false positives until configured
- Non-JSON responses give low-confidence findings only

## Security considerations

Test only what you are authorized to test, with accounts you control. Captures contain session tokens, so never
commit them. Reports mask query values other than IDs, but keep paths, hostnames and object IDs.

## Testing

`pytest` from `Security-Tools/`.
