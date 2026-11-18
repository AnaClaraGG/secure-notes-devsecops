import asyncio
from contextlib import asynccontextmanager

import httpx
import pytest

from app.main import app


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "notes.db"))


@asynccontextmanager
async def api_client():
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield client


def test_create_and_read_note(isolated_database):
    async def scenario():
        async with api_client() as client:
            response = await client.post(
                "/notes",
                json={
                    "title": "Estudar DevSecOps",
                    "content": "Executar o pipeline",
                },
            )

            assert response.status_code == 201

            created = response.json()
            assert created["id"] > 0

            fetched = await client.get(f"/notes/{created['id']}")

            assert fetched.status_code == 200
            assert fetched.json() == created

    asyncio.run(scenario())


def test_reject_empty_title(isolated_database):
    async def scenario():
        async with api_client() as client:
            response = await client.post(
                "/notes",
                json={"title": "", "content": "Conteúdo válido"},
            )

            assert response.status_code == 422

    asyncio.run(scenario())


def test_missing_note_returns_404(isolated_database):
    async def scenario():
        async with api_client() as client:
            response = await client.get("/notes/999")

            assert response.status_code == 404

    asyncio.run(scenario())
