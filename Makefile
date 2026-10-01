
graph:
	.venv/bin/python scripts/build_context_graph.py

bundle:
	@echo "Packaging lab for transport..."
	tar --exclude='./.venv' --exclude='./.git' --exclude='*.tar.gz' --exclude='*/__pycache__/*' --exclude='./clickhouse_data' -czvf threat_hunter_lab.tar.gz .
	@echo "Saved to threat_hunter_lab.tar.gz"

deploy:
	@echo "Bootstrapping lab..."
	docker compose up -d
	python3 -m venv .venv
	.venv/bin/pip install -r requirements.txt

run-sweep:
	@echo "Executing N=40 Boundary Sweep..."
	.venv/bin/python scripts/evaluate_jitter_boundary.py --count 40 --baseline-runs 5
