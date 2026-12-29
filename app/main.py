from contextlib import asynccontextmanager

from fastapi import FastAPI

from app import database
from app.auth import router as auth_router
from app.routes import router as customers_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    database.Base.metadata.create_all(
        bind=database.engine
    )
    yield


app = FastAPI(
    title="Customer REST API",
    description=(
        "Бизнес-ориентированное REST API для учета "
        "контрагентов с JWT-аутентификацией, "
        "refresh-токенами, пагинацией, фильтрацией, "
        "базой данных SQLite и ролевой моделью доступа."
    ),
    version="1.2.0",
    lifespan=lifespan
)

app.include_router(auth_router)
app.include_router(customers_router)


@app.get(
    "/",
    summary="Проверка работы сервера",
    tags=["Система"]
)
def root():
    return {
        "message": "Customer REST API is running"
    }