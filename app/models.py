from enum import Enum

from pydantic import BaseModel, EmailStr, Field, ConfigDict


class Segment(str, Enum):
    REGULAR = "Regular"
    VIP = "VIP"
    CORPORATE = "Corporate"


class CustomerCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    name: str = Field(
        min_length=2,
        max_length=100,
        description="Имя или наименование клиента"
    )

    email: EmailStr = Field(
        description="Электронная почта клиента"
    )

    phone: str = Field(
        pattern=r"^\+?[0-9]{10,15}$",
        description="Номер телефона клиента"
    )

    segment: Segment = Field(
        description="Сегмент клиента"
    )


class CustomerUpdate(CustomerCreate):
    pass


class Customer(CustomerCreate):
    id: int = Field(
        gt=0,
        description="Уникальный идентификатор клиента"
    )


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshRequest(BaseModel):
    refresh_token: str


class AccessTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"