import os
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt

from app.models import (
    LoginRequest,
    TokenResponse,
    RefreshRequest,
    AccessTokenResponse
)


router = APIRouter(
    prefix="/api/v1/auth",
    tags=["Аутентификация"]
)

SECRET_KEY = os.getenv("JWT_SECRET_KEY") or secrets.token_hex(32)
ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

security = HTTPBearer(
    auto_error=False,
    bearerFormat="JWT"
)


# Учебные учетные записи пользователей
USERS = {
    "admin": {
        "password": "secret",
        "role": "admin"
    },
    "user": {
        "password": "user123",
        "role": "user"
    }
}


# Формирование JWT-токена
def create_token(
    username: str,
    token_type: str,
    expires_delta: timedelta
) -> str:

    expire = datetime.now(timezone.utc) + expires_delta

    payload = {
        "sub": username,
        "role": USERS[username]["role"],
        "exp": expire,
        "type": token_type,
        "jti": secrets.token_hex(16)
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )


# Создание access-токена
def create_access_token(username: str) -> str:

    return create_token(
        username=username,
        token_type="access",
        expires_delta=timedelta(
            minutes=ACCESS_TOKEN_EXPIRE_MINUTES
        )
    )


# Создание refresh-токена
def create_refresh_token(username: str) -> str:

    return create_token(
        username=username,
        token_type="refresh",
        expires_delta=timedelta(
            days=REFRESH_TOKEN_EXPIRE_DAYS
        )
    )


# Проверка действительности и типа токена
def decode_token(
    token: str,
    expected_type: str
) -> str:

    unauthorized = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Отсутствует или недействителен токен",
        headers={"WWW-Authenticate": "Bearer"}
    )

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
            options={
                "require_exp": True,
                "require_sub": True
            }
        )

        username = payload.get("sub")

        if (
            username not in USERS
            or payload.get("type") != expected_type
        ):
            raise unauthorized

        return username

    except JWTError:
        raise unauthorized


# Проверка аутентификации пользователя
def auth_required(
    credentials: HTTPAuthorizationCredentials | None = Depends(security)
) -> str:

    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Отсутствует или недействителен токен",
            headers={"WWW-Authenticate": "Bearer"}
        )

    return decode_token(
        credentials.credentials,
        expected_type="access"
    )


# Проверка прав администратора
def admin_required(
    username: str = Depends(auth_required)
) -> str:

    if USERS[username]["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Недостаточно прав. Требуется роль администратора"
        )

    return username


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Получение JWT-токенов",
    description="Авторизация администратора или обычного пользователя",
    responses={
        401: {"description": "Неверный логин или пароль"}
    }
)
def login(data: LoginRequest):

    user = USERS.get(data.username)

    if user is None or user["password"] != data.password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверный логин или пароль"
        )

    return TokenResponse(
        access_token=create_access_token(data.username),
        refresh_token=create_refresh_token(data.username)
    )


@router.post(
    "/refresh",
    response_model=AccessTokenResponse,
    summary="Обновление access-токена",
    description="Получение нового access-токена без повторного входа",
    responses={
        401: {"description": "Недействительный refresh-токен"}
    }
)
def refresh(data: RefreshRequest):

    username = decode_token(
        data.refresh_token,
        expected_type="refresh"
    )

    return AccessTokenResponse(
        access_token=create_access_token(username)
    )