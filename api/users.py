from fastapi import status, HTTPException, Query, APIRouter, UploadFile, File
from fastapi.params import Depends
from dependencies import SessionDep
from schemas.users import (UserCreate, UserVerify, UserLogin, RefreshToken,
                           ProfileRead, UserChangePassword, ProfileUpdate)
from sqlmodel import select, desc
from sqlalchemy.orm import selectinload
from models.users import User, OTP, Profile
from core.security import Hasher
from core.jwt_auth import sign_jwt, decode_jwt, create_token, ACCESS_TOKEN_EXPIRE
from fastapi.background import BackgroundTasks
from services.smtp import send_email
from dependencies import get_current_user
from pathlib import Path
from io import BytesIO
from uuid import uuid4
from PIL import Image, ImageOps, UnidentifiedImageError



router = APIRouter(prefix="/users")

UPLOAD_DIR = Path("uploads/profiles")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
MAX_FILE_SIZE = 5 * 1024 * 1024


@router.post('/register', status_code=status.HTTP_200_OK)
async def register_user(user: UserCreate, session: SessionDep, background_task: BackgroundTasks):
    existing_user = await session.exec(select(User).where((User.email==user.email) | (User.username==user.username)))
    existing_user = existing_user.first()

    if existing_user:
        if existing_user.email == user.email:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail="Email already registered.")

        if existing_user.username == user.username:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail="Username already taken.")

    hashed_password = Hasher.get_hashed_password(user.password)
    user_obj = User.model_validate(user, update={'password': hashed_password})
    session.add(user_obj)
    await session.flush()

    otp = OTP.generate(user_obj.email)
    print("*" * 80)
    print(f"otp code for {user_obj.email}: {otp}")
    print("*" * 80)
    session.add(otp)

    await session.commit()
    await session.refresh(user_obj)
    await session.refresh(otp)

    background_task.add_task(send_email, user_obj.email, otp.code)
    return sign_jwt(user_obj.email, user_obj.id)


@router.post('/verify', status_code=status.HTTP_200_OK)
async def verify_user(code: UserVerify, session: SessionDep, current_user: User=Depends(get_current_user)):
    otp_instance = await session.exec(select(OTP).where(OTP.email==current_user.email, OTP.code==code.code,
                                                        OTP.is_used==False).order_by(desc(OTP.created_at)))
    otp_instance = otp_instance.first()

    if not otp_instance:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail="User does not exist.")
    if otp_instance.is_expired():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="otp expired.")

    current_user.is_verified = True
    otp_instance.is_used = True

    session.add(current_user)
    session.add(otp_instance)
    await session.commit()

    return {'detail': "user verified successfully."}


@router.post('/login', status_code=status.HTTP_200_OK)
async def login_user(user_data: UserLogin, session: SessionDep):
    user_instance = await session.exec(select(User).where(User.email==user_data.email))
    user_instance = user_instance.first()

    if not user_instance:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Invalid email or password.")
    if not user_instance.is_verified:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="please verify your email first.")
    if not Hasher.verify_password(user_data.password, user_instance.password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Invalid email or password.")

    return sign_jwt(user_instance.email, user_instance.id)


@router.post('/refresh', status_code=status.HTTP_200_OK)
async def refresh_token(data: RefreshToken, session: SessionDep):
    payload = decode_jwt(data.refresh_token)

    if not payload or payload.get('type') != 'refresh':
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Invalid refresh token.")

    identifier = payload['identifier']

    access_token = create_token(
        identifier['email'],
        identifier['id'],
        'access',
        ACCESS_TOKEN_EXPIRE)

    return {
        'access_token': access_token,
        'token_type': 'bearer',
    }


@router.post('/change-password', status_code=status.HTTP_200_OK)
async def change_password(data: UserChangePassword, session: SessionDep, current_user: User=Depends(get_current_user)):
    if not Hasher.verify_password(data.old_password, current_user.password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Invalid or password.")

    current_user.password = Hasher.get_hashed_password(data.password)

    session.add(current_user)
    await session.commit()

    return {'detail': "password changed successfully."}


@router.get('/profile', status_code=status.HTTP_200_OK, response_model=ProfileRead)
async def get_user_profile(session: SessionDep, current_user: User=Depends(get_current_user)):
    result = await session.exec(select(Profile).where(Profile.user_id==current_user.id))
    user_profile = result.first()

    if not user_profile:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail="this user does not have profile.")

    return user_profile


@router.post("/profile/image")
async def upload_profile_image(
    image: UploadFile = File(...),
    session: SessionDep = None,
    current_user: User = Depends(get_current_user)
):
    allowed_types = {
        "image/jpeg",
        "image/png",
        "image/webp"
    }

    if image.content_type not in allowed_types:
        raise HTTPException(
            status_code=400,
            detail="Only JPEG, PNG and WEBP images are allowed."
        )

    contents = await image.read(MAX_FILE_SIZE + 1)

    if len(contents) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=400,
            detail="Image size must be less than 5MB."
        )

    if not contents:
        raise HTTPException(
            status_code=400,
            detail="Empty image file."
        )

    try:
        img = Image.open(BytesIO(contents))

        if img.format not in ("JPEG", "PNG", "WEBP"):
            raise HTTPException(
                status_code=400,
                detail="Invalid image format."
            )

        img.verify()

        img = Image.open(BytesIO(contents))
        img = ImageOps.exif_transpose(img)

        if img.mode in ("RGBA", "LA"):
            background = Image.new("RGB", img.size, "white")
            background.paste(img, mask=img.getchannel("A"))
            img = background
        else:
            img = img.convert("RGB")

    except (
        UnidentifiedImageError,
        OSError,
        Image.DecompressionBombError
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid image file."
        )

    result = await session.exec(
        select(Profile).where(
            Profile.user_id == current_user.id
        )
    )

    profile = result.first()

    if not profile:
        raise HTTPException(
            status_code=404,
            detail="Profile not found."
        )

    filename = f"{uuid4().hex}.jpg"
    file_path = UPLOAD_DIR / filename

    try:
        img.save(
            file_path,
            format="JPEG",
            quality=90,
            optimize=True
        )

        old_image = profile.image

        profile.image = f"profiles/{filename}"

        session.add(profile)

        await session.commit()
        await session.refresh(profile)

    except Exception:
        await session.rollback()
        file_path.unlink(missing_ok=True)

        raise HTTPException(
            status_code=500,
            detail="Could not upload profile image."
        )

    if old_image:
        old_path = (Path("uploads") / old_image).resolve()

        if old_path.parent == UPLOAD_DIR.resolve():
            old_path.unlink(missing_ok=True)

    return {
        "message": "Profile image uploaded successfully.",
        "image": f"/uploads/{profile.image}"
    }


@router.put("/profile-update", status_code=status.HTTP_200_OK)
async def update_user_profile(data: ProfileUpdate, session: SessionDep, current_user: User=Depends(get_current_user)):
    result = await session.exec(select(User).options(selectinload(User.profile)).where(User.id == current_user.id))
    user = result.first()

    profile = user.profile

    if not profile:
        raise HTTPException(status_code=404,
                            detail="Profile not found.")

    updated_profile = data.model_dump(exclude_unset=True)

    for key, value in updated_profile.items():
        setattr(profile, key, value)

    session.add(profile)
    await session.commit()
    await session.refresh(profile)

    return profile


@router.get('/search', status_code=status.HTTP_200_OK, response_model=list[ProfileRead])
async def search_user(q: str=Query(min_length=2, max_length=30), session: SessionDep=None):
    statement = (
        select(Profile)
        .join(User)
        .where(User.username.ilike(f"%{q}%"))
        .options(selectinload(Profile.user))
        .limit(10)
    )

    result = await session.exec(statement)
    profiles = result.all()

    if not profiles:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail="no user matched with this username.")

    return profiles
