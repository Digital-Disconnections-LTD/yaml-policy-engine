.PHONY: build publish test clean install-dev

build:
	python -m build

publish:
	python -m twine upload dist/*

test:
	python -m pytest tests/ -v

clean:
	rm -rf dist/ build/ *.egg-info policy_engine/*.egg-info

install-dev:
	pip install -e .
