import os
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field


def database_path() -> Path:
    return Path(os.getenv("DATABASE_PATH", "data/notes.db"))


def connect() -> sqlite3.Connection:
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


@asynccontextmanager
async def lifespan(app: FastAPI):
    with connect() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL
            )
            """
        )
    yield


app = FastAPI(title="Secure Notes API", lifespan=lifespan)


class NoteInput(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    content: str = Field(min_length=1, max_length=2000)


class NoteOutput(NoteInput):
    id: int


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/notes", response_model=NoteOutput, status_code=201)
async def create_note(note: NoteInput):
    with connect() as connection:
        cursor = connection.execute(
            "INSERT INTO notes (title, content) VALUES (?, ?)",
            (note.title, note.content),
        )
        note_id = cursor.lastrowid

    return NoteOutput(id=note_id, **note.model_dump())


@app.get("/notes", response_model=list[NoteOutput])
async def list_notes():
    with connect() as connection:
        rows = connection.execute(
            "SELECT id, title, content FROM notes ORDER BY id"
        ).fetchall()

    return [NoteOutput(**dict(row)) for row in rows]


@app.get("/notes/{note_id}", response_model=NoteOutput)
async def get_note(note_id: int):
    with connect() as connection:
        row = connection.execute(
            "SELECT id, title, content FROM notes WHERE id = ?",
            (note_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Anotação não encontrada")

    return NoteOutput(**dict(row))
