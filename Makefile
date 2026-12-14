.PHONY: certs up dev down migrate admin enroll test test-integration test-host lint security demo
certs:
	bash deploy/opensearch/generate-certs.sh
up:
	docker compose up --build -d
dev:
	docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d
down:
	docker compose down
migrate:
	docker compose exec backend alembic -c backend/alembic.ini upgrade head
admin:
	docker compose exec backend python scripts/bootstrap_admin.py
enroll:
	docker compose exec backend python scripts/create_enrollment_token.py
test:
	pytest -m "not integration and not host" --cov=backend --cov=agent --cov-report=term-missing
test-integration:
	pytest -m integration -v
test-host:
	sudo -u forgeguard pytest -m host -v tests/test_collectors.py
lint:
	ruff check backend agent tests scripts
security:
	bandit -c pyproject.toml -r backend agent
	pip-audit
demo:
	bash scripts/demo_e2e.sh
