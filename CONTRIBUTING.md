# Contributing to BountyForge

Thanks for contributing!

## Development Setup

```bash
git clone https://github.com/deadheadtn/bounty-forge-public.git
cd bounty-forge-public
pip install pytest
pytest -v -W error
```

## Guidelines

- Never add real target data, credentials, API keys, or engagement reports.
- Keep unit tests (`tests/test_workflow.py`) mocked so AWS Bedrock / Docker are not required in CI.
- Ensure `python -m py_compile` and `pytest -v -W error` pass before opening a pull request.
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).
