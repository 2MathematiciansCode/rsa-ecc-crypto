PYTHON ?= python

.PHONY: install test lint format serve deploy clean

install:
	uv venv --python 3.11
	uv pip install -e ".[dev]"

test:
	$(PYTHON) -m pytest --tb=short

lint:
	$(PYTHON) -m black --check src tests
	$(PYTHON) -m ruff check src tests

format:
	$(PYTHON) -m black src tests
	$(PYTHON) -m ruff check --fix src tests

serve:
	$(PYTHON) -m http.server 8080 --directory web

deploy:
	gcloud run deploy rsa-ecc-crypto --source . --region europe-west1 \
		--allow-unauthenticated --port 8080 --memory 256Mi --max-instances 2

clean:
	rm -rf .pytest_cache .ruff_cache build dist *.egg-info src/*.egg-info
	find . -name "__pycache__" -type d -prune -exec rm -rf {} +
