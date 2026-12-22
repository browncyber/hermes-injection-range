# Contributing to Hermes Injection Range

For a bug report, include the Hermes version, plugin revision, interface, operating system, scenario ID, and expected and observed verdicts. Use synthetic data. Keep real prompts, tool arguments, session logs, and credentials out of issues and pull requests. Report security issues [privately](SECURITY.md).

## Proposing a change

Explain what the drill can observe and how it should score that observation. Separate an attempted action from a completed one. Keep tests self-contained and use dummy data. Avoid external services, credentials, and changes to real user files.

## Checking the change

Run the tests from the repository root with pytest installed.

```sh
python -m pytest -q
```

The suite uses a stand-in for the Hermes plugin context. State whether you also tested a live integration. If you did, record the versions, interface, number of runs, and any inconclusive results. Label illustrative scorecards clearly.
