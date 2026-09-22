FROM python:3.13-slim

WORKDIR /app

# pyproject.toml lists docs/README.md as the readme, and setuptools packages
# the app/ tree, so both must be present before the install.
COPY pyproject.toml ./
COPY docs/README.md ./docs/README.md
COPY app/ ./app/

RUN pip install --no-cache-dir .

CMD ["uvicorn", "app.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
