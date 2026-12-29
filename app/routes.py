from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Response,
    status
)

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import auth_required, admin_required
from app.database import CustomerRecord, get_db
from app.models import (
    Customer,
    CustomerCreate,
    CustomerUpdate,
    Segment
)


router = APIRouter(
    prefix="/api/v1/customers",
    tags=["Клиенты"],
    dependencies=[Depends(auth_required)],
    responses={
        401: {
            "description": "Отсутствует или недействителен токен"
        }
    }
)


@router.get(
    "",
    response_model=list[Customer],
    summary="Получение списка клиентов",
    description=(
        "Получение клиентов с пагинацией и фильтрацией. "
        "Доступно администратору и пользователю."
    )
)
def list_customers(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=10, ge=1, le=100),
    segment: Segment | None = None,
    db: Session = Depends(get_db)
):

    query = select(CustomerRecord)

    if segment is not None:
        query = query.where(
            CustomerRecord.segment == segment.value
        )

    query = (
        query
        .order_by(CustomerRecord.id)
        .offset(skip)
        .limit(limit)
    )

    customers = db.scalars(query).all()

    return [
        Customer.model_validate(c, from_attributes=True)
        for c in customers
    ]


@router.get(
    "/{customer_id}",
    response_model=Customer,
    summary="Получение клиента по ID",
    description="Доступно администратору и пользователю.",
    responses={
        404: {"description": "Клиент не найден"}
    }
)
def get_customer(
    customer_id: int,
    db: Session = Depends(get_db)
):

    customer = db.get(CustomerRecord, customer_id)

    if customer is None:
        raise HTTPException(
            status_code=404,
            detail="Клиент не найден"
        )

    return Customer.model_validate(
        customer,
        from_attributes=True
    )


@router.post(
    "",
    response_model=Customer,
    status_code=status.HTTP_201_CREATED,
    summary="Создание клиента",
    description="Доступно только администратору.",
    dependencies=[Depends(admin_required)],
    responses={
        403: {"description": "Недостаточно прав"}
    }
)
def create_customer(
    data: CustomerCreate,
    db: Session = Depends(get_db)
):

    customer = CustomerRecord(
        **data.model_dump(mode="json")
    )

    db.add(customer)
    db.commit()
    db.refresh(customer)

    return Customer.model_validate(
        customer,
        from_attributes=True
    )


@router.put(
    "/{customer_id}",
    response_model=Customer,
    summary="Обновление клиента",
    description="Доступно только администратору.",
    dependencies=[Depends(admin_required)],
    responses={
        403: {"description": "Недостаточно прав"},
        404: {"description": "Клиент не найден"}
    }
)
def update_customer(
    customer_id: int,
    data: CustomerUpdate,
    db: Session = Depends(get_db)
):

    customer = db.get(CustomerRecord, customer_id)

    if customer is None:
        raise HTTPException(
            status_code=404,
            detail="Клиент не найден"
        )

    for field, value in data.model_dump(mode="json").items():
        setattr(customer, field, value)

    db.commit()
    db.refresh(customer)

    return Customer.model_validate(
        customer,
        from_attributes=True
    )


@router.delete(
    "/{customer_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Удаление клиента",
    description="Доступно только администратору.",
    dependencies=[Depends(admin_required)],
    responses={
        403: {"description": "Недостаточно прав"},
        404: {"description": "Клиент не найден"}
    }
)
def delete_customer(
    customer_id: int,
    db: Session = Depends(get_db)
):

    customer = db.get(CustomerRecord, customer_id)

    if customer is None:
        raise HTTPException(
            status_code=404,
            detail="Клиент не найден"
        )

    db.delete(customer)
    db.commit()

    return Response(
        status_code=status.HTTP_204_NO_CONTENT
    )