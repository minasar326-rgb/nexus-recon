.PHONY: install dev test cov lint run docker up down bench clean

install:        ## install the package
	pip install -r requirements.txt
	pip install .

dev:            ## install with dev/test dependencies
	pip install -r requirements.txt
	pip install -e ".[dev]"

test:           ## run the test suite
	python -m pytest -q

cov:            ## run tests with a coverage report
	python -m pytest -q --cov=nexus --cov-report=term-missing

run:            ## run the API + dashboard locally (SQLite)
	python -m nexus serve --port 8000

docker:         ## build the image
	docker build -t nexus-recon .

up:             ## start with docker compose (SQLite)
	docker compose up -d --build

up-pg:          ## start with docker compose (PostgreSQL)
	docker compose --profile postgres up -d --build

down:           ## stop the compose stack
	docker compose --profile postgres down

bench:          ## accuracy benchmark against the built-in lab
	python -m nexus bench

clean:
	rm -rf .pytest_cache .coverage htmlcov **/__pycache__
