# Nelex Hybrid — Makefile
#
# Quick commands for developers:
#   make install   create .venv and install the package + test deps
#   make test      run the full test suite
#   make demo      run the Alice -> Bob end-to-end demo
#   make check     run tests + a bytecode compile check of all sources
#   make clean     remove caches and build artefacts

PY ?= python3
VENV ?= .venv
VENV_PY := $(VENV)/bin/python
VENV_PIP := $(VENV)/bin/pip

.PHONY: install test demo check clean

install:
	$(PY) -m venv $(VENV)
	$(VENV_PIP) install --upgrade pip
	$(VENV_PIP) install -r requirements.txt
	$(VENV_PIP) install -e .

test:
	@if [ -x "$(VENV_PY)" ]; then $(VENV_PY) -m pytest -v; \
	else $(PY) -m pytest -v; fi

demo:
	@if [ -x "$(VENV_PY)" ]; then $(VENV_PY) -m nelex_crypto.demo; \
	else $(PY) -m nelex_crypto.demo; fi

check: test
	$(PY) -m compileall -q src/nelex_crypto tests

clean:
	rm -rf .pytest_cache src/nelex_crypto.egg-info build dist
	find . -name '__pycache__' -type d -exec rm -rf {} + 2>/dev/null || true
