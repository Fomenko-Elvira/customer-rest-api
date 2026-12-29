from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from jose import jwt
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.main import app
from app import database
from app.auth import SECRET_KEY, ALGORITHM


BASE_URL = "/api/v1/customers"
LOGIN_URL = "/api/v1/auth/login"
REFRESH_URL = "/api/v1/auth/refresh"

CUSTOMER_DATA = {
    "name": "Иван Петров",
    "email": "petrov@example.com",
    "phone": "+79001234567",
    "segment": "VIP"
}


# Создание отдельной тестовой базы данных
@pytest.fixture
def test_database(tmp_path, monkeypatch):

    db_path = tmp_path / "test_customers.db"

    engine = create_engine(
        f"sqlite:///{db_path.as_posix()}",
        connect_args={"check_same_thread": False}
    )

    testing_session = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False
    )

    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(
        database,
        "SessionLocal",
        testing_session
    )

    yield engine

    engine.dispose()


@pytest.fixture
def client(test_database):
    with TestClient(app) as test_client:
        yield test_client


# Вспомогательная функция авторизации
def login_as(client, username, password):

    response = client.post(
        LOGIN_URL,
        json={
            "username": username,
            "password": password
        }
    )

    assert response.status_code == 200

    return response.json()


# Формирование заголовков авторизации
def bearer_headers(token):
    return {
        "Authorization": f"Bearer {token}"
    }


@pytest.fixture
def admin_headers(client):

    tokens = login_as(
        client, "admin", "secret"
    )

    return bearer_headers(tokens["access_token"])


@pytest.fixture
def user_headers(client):

    tokens = login_as(
        client, "user", "user123"
    )

    return bearer_headers(tokens["access_token"])


@pytest.fixture
def created_customer(client, admin_headers):

    response = client.post(
        BASE_URL,
        json=CUSTOMER_DATA,
        headers=admin_headers
    )

    assert response.status_code == 201

    return response.json()


# Проверка доступности приложения
def test_root(client):

    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "message": "Customer REST API is running"
    }


# Успешная авторизация обеих ролей
@pytest.mark.parametrize(
    "username,password",
    [
        ("admin", "secret"),
        ("user", "user123")
    ]
)
def test_login_success(client, username, password):

    tokens = login_as(client, username, password)

    assert "access_token" in tokens
    assert "refresh_token" in tokens
    assert tokens["token_type"] == "bearer"

    payload = jwt.decode(
        tokens["access_token"],
        SECRET_KEY,
        algorithms=[ALGORITHM]
    )

    assert payload["sub"] == username
    assert payload["role"] == username
    assert payload["type"] == "access"


# Авторизация с неверными учетными данными
@pytest.mark.parametrize(
    "username,password",
    [
        ("admin", "wrong_password"),
        ("unknown", "secret")
    ]
)
def test_invalid_login(client, username, password):

    response = client.post(
        LOGIN_URL,
        json={
            "username": username,
            "password": password
        }
    )

    assert response.status_code == 401


# Доступ без токена
def test_access_without_token(client):

    response = client.get(BASE_URL)

    assert response.status_code == 401


# Доступ с неправильным токеном
def test_invalid_token(client):

    response = client.get(
        BASE_URL,
        headers=bearer_headers("invalid_token")
    )

    assert response.status_code == 401


# Доступ с просроченным JWT
def test_expired_token(client):

    token = jwt.encode(
        {
            "sub": "admin",
            "type": "access",
            "exp": datetime.now(timezone.utc)
            - timedelta(minutes=5)
        },
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    response = client.get(
        BASE_URL,
        headers=bearer_headers(token)
    )

    assert response.status_code == 401


# Токен несуществующего пользователя
def test_unknown_token_subject(client):

    token = jwt.encode(
        {
            "sub": "unknown",
            "type": "access",
            "exp": datetime.now(timezone.utc)
            + timedelta(minutes=30)
        },
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    response = client.get(
        BASE_URL,
        headers=bearer_headers(token)
    )

    assert response.status_code == 401


# Токен без срока действия
def test_token_without_expiration(client):

    token = jwt.encode(
        {
            "sub": "admin",
            "type": "access"
        },
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    response = client.get(
        BASE_URL,
        headers=bearer_headers(token)
    )

    assert response.status_code == 401


# Обновление access-токена для обеих ролей
@pytest.mark.parametrize(
    "username,password",
    [
        ("admin", "secret"),
        ("user", "user123")
    ]
)
def test_refresh_success(client, username, password):

    tokens = login_as(client, username, password)

    response = client.post(
        REFRESH_URL,
        json={
            "refresh_token": tokens["refresh_token"]
        }
    )

    assert response.status_code == 200

    new_token = response.json()["access_token"]

    assert new_token != tokens["access_token"]

    payload = jwt.decode(
        new_token,
        SECRET_KEY,
        algorithms=[ALGORITHM]
    )

    assert payload["sub"] == username
    assert payload["role"] == username

    check = client.get(
        BASE_URL,
        headers=bearer_headers(new_token)
    )

    assert check.status_code == 200


# Некорректный refresh-токен
def test_invalid_refresh_token(client):

    response = client.post(
        REFRESH_URL,
        json={"refresh_token": "invalid_token"}
    )

    assert response.status_code == 401


# Access-токен вместо refresh-токена
def test_access_token_as_refresh(client):

    tokens = login_as(client, "admin", "secret")

    response = client.post(
        REFRESH_URL,
        json={
            "refresh_token": tokens["access_token"]
        }
    )

    assert response.status_code == 401


# Refresh-токен вместо access-токена
def test_refresh_token_as_access(client):

    tokens = login_as(client, "admin", "secret")

    response = client.get(
        BASE_URL,
        headers=bearer_headers(
            tokens["refresh_token"]
        )
    )

    assert response.status_code == 401


# Просроченный refresh-токен
def test_expired_refresh_token(client):

    token = jwt.encode(
        {
            "sub": "admin",
            "type": "refresh",
            "exp": datetime.now(timezone.utc)
            - timedelta(days=1)
        },
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    response = client.post(
        REFRESH_URL,
        json={"refresh_token": token}
    )

    assert response.status_code == 401


# Создание клиента
def test_create_customer(client, admin_headers):

    response = client.post(
        BASE_URL,
        json=CUSTOMER_DATA,
        headers=admin_headers
    )

    assert response.status_code == 201
    assert response.json() == {
        **CUSTOMER_DATA,
        "id": 1
    }


# Получение списка клиентов
def test_list_customers(
    client, admin_headers, created_customer
):

    response = client.get(
        BASE_URL,
        headers=admin_headers
    )

    assert response.status_code == 200
    assert response.json() == [created_customer]


# Получение клиента по ID
def test_get_customer(
    client, admin_headers, created_customer
):

    response = client.get(
        f"{BASE_URL}/{created_customer['id']}",
        headers=admin_headers
    )

    assert response.status_code == 200
    assert response.json() == created_customer


# Обновление клиента
def test_update_customer(
    client, admin_headers, created_customer
):

    customer_id = created_customer["id"]

    updated_data = {
        **CUSTOMER_DATA,
        "phone": "+79119998877",
        "segment": "Corporate"
    }

    response = client.put(
        f"{BASE_URL}/{customer_id}",
        json=updated_data,
        headers=admin_headers
    )

    assert response.status_code == 200
    assert response.json() == {
        **updated_data,
        "id": customer_id
    }

    check = client.get(
        f"{BASE_URL}/{customer_id}",
        headers=admin_headers
    )

    assert check.json() == response.json()


# Удаление клиента
def test_delete_customer(
    client, admin_headers, created_customer
):

    customer_id = created_customer["id"]

    response = client.delete(
        f"{BASE_URL}/{customer_id}",
        headers=admin_headers
    )

    assert response.status_code == 204
    assert response.content == b""

    check = client.get(
        f"{BASE_URL}/{customer_id}",
        headers=admin_headers
    )

    assert check.status_code == 404


# Обращение к несуществующему клиенту
@pytest.mark.parametrize(
    "method",
    ["GET", "PUT", "DELETE"]
)
def test_customer_not_found(
    client, admin_headers, method
):

    kwargs = {"headers": admin_headers}

    if method == "PUT":
        kwargs["json"] = CUSTOMER_DATA

    response = client.request(
        method,
        f"{BASE_URL}/999",
        **kwargs
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Клиент не найден"


# Проверка некорректных данных
def test_invalid_customer_data(
    client, admin_headers
):

    invalid_data = {
        "name": "А",
        "email": "incorrect-email",
        "phone": "123",
        "segment": "Premium"
    }

    response = client.post(
        BASE_URL,
        json=invalid_data,
        headers=admin_headers
    )

    assert response.status_code == 422

    errors = {
        error["loc"][-1]
        for error in response.json()["detail"]
    }

    assert errors == {
        "name", "email", "phone", "segment"
    }

    check = client.get(
        BASE_URL,
        headers=admin_headers
    )

    assert check.json() == []


# Фильтрация клиентов
def test_filter_customers(client, admin_headers):

    for number, segment in enumerate(
        ["VIP", "Regular", "Corporate"],
        start=1
    ):

        response = client.post(
            BASE_URL,
            json={
                **CUSTOMER_DATA,
                "email": f"client{number}@example.com",
                "segment": segment
            },
            headers=admin_headers
        )

        assert response.status_code == 201

    response = client.get(
        BASE_URL,
        params={"segment": "VIP"},
        headers=admin_headers
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["segment"] == "VIP"


# Пагинация
def test_pagination(client, admin_headers):

    for number in range(1, 4):

        response = client.post(
            BASE_URL,
            json={
                **CUSTOMER_DATA,
                "name": f"Клиент {number}",
                "email": f"client{number}@example.com"
            },
            headers=admin_headers
        )

        assert response.status_code == 201

    response = client.get(
        BASE_URL,
        params={"skip": 1, "limit": 1},
        headers=admin_headers
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["id"] == 2


# Некорректные параметры пагинации
def test_invalid_pagination(client, admin_headers):

    response = client.get(
        BASE_URL,
        params={"skip": -1, "limit": 0},
        headers=admin_headers
    )

    assert response.status_code == 422


# Просмотр записей обычным пользователем
def test_user_read_access(
    client, user_headers, created_customer
):

    response = client.get(
        BASE_URL,
        headers=user_headers
    )

    assert response.status_code == 200
    assert response.json() == [created_customer]

    response = client.get(
        f"{BASE_URL}/{created_customer['id']}",
        headers=user_headers
    )

    assert response.status_code == 200
    assert response.json() == created_customer


# Запрет изменения данных обычным пользователем
@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "DELETE"]
)
def test_user_forbidden_operations(
    client,
    user_headers,
    admin_headers,
    created_customer,
    method
):

    customer_id = created_customer["id"]

    url = BASE_URL

    if method != "POST":
        url = f"{BASE_URL}/{customer_id}"

    kwargs = {"headers": user_headers}

    if method in ("POST", "PUT"):
        kwargs["json"] = {
            **CUSTOMER_DATA,
            "segment": "Regular"
        }

    response = client.request(
        method,
        url,
        **kwargs
    )

    assert response.status_code == 403

    assert response.json()["detail"] == (
        "Недостаточно прав. "
        "Требуется роль администратора"
    )

    check = client.get(
        BASE_URL,
        headers=admin_headers
    )

    assert check.json() == [created_customer]


# Проверка сохранения данных между запусками
def test_database_persistence(test_database):

    with TestClient(app) as first_client:

        tokens = login_as(
            first_client,
            "admin",
            "secret"
        )

        response = first_client.post(
            BASE_URL,
            json=CUSTOMER_DATA,
            headers=bearer_headers(
                tokens["access_token"]
            )
        )

        assert response.status_code == 201

        saved_customer = response.json()

    test_database.dispose()

    with TestClient(app) as second_client:

        tokens = login_as(
            second_client,
            "admin",
            "secret"
        )

        response = second_client.get(
            BASE_URL,
            headers=bearer_headers(
                tokens["access_token"]
            )
        )

        assert response.status_code == 200
        assert response.json() == [saved_customer]