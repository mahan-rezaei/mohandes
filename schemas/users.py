from pydantic import BaseModel, EmailStr, field_serializer
from datetime import datetime


class UserBase(BaseModel):
    full_name: str
    username: str
    email: EmailStr


class UserCreate(UserBase):
    password: str


class UserRead(UserBase):
    id: int
    created_at: datetime
    updated_at: datetime

    @field_serializer('created_at', 'updated_at')
    def serialize_dates(self, values: datetime):
        return values.strftime('%Y-%m-%d')


class UserVerify(BaseModel):
    code: str


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class RefreshToken(BaseModel):
    refresh_token: str


class UserChangePassword(BaseModel):
    old_password: str
    password: str
    confirm_password: str


class ProfileRead(BaseModel):
    id: int
    bio: str | None
    image: str | None

    user: UserRead
    created_at: datetime
    updated_at: datetime

    @field_serializer('created_at', 'updated_at')
    def serialize_dates(self, values: datetime):
        return values.strftime('%Y-%m-%d')


class ProfileUpdate(BaseModel):
    bio: str | None