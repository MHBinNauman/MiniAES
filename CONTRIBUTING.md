# Contributing Guide

Thanks for contributing to this Mini-AES educational repository.

## Development setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Coding standards

- Keep code ASCII unless existing file requires otherwise.
- Prefer clear educational naming over compact clever code.
- Keep nibble/bit operations explicit and testable.
- Add comments only where logic is non-obvious.

## Testing before PR

```powershell
python -m unittest discover -s tests -v
```

## Pull request checklist

- [ ] Code runs on Python 3.10+
- [ ] Existing tests pass
- [ ] New behavior has tests (if applicable)
- [ ] README/docs updated for user-visible changes
- [ ] No unrelated formatting-only changes

## Issue reports

When opening an issue, include:

- Exact plaintext/key/ciphertext values
- Expected vs actual output
- Which script you used (`Mini_AES.py`, GUI, or square attack)
- Python version and OS

