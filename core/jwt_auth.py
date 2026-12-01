
import jwt
import time
import secrets

from fastapi import Request, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials


JWT_SECRET = "7295d8024fd5108724d4eb2438754489425f4f14c0d2f43e3b2420faa6e418b2"
JWT_ALGORITHM = "HS256"

ACCESS_TOKEN_EXPIRE = 15 * 60
REFRESH_TOKEN_EXPIRE = 7 * 24 * 60 * 60


def create_token(email: str, user_id: int, token_type: str, expires_in: int):
    payload = {
        "identifier": {
            "email": email,
            "id": user_id
        },
        "type": token_type,
        "jti": secrets.token_hex(16),
        "iat": int(time.time()),
        "exp": int(time.time()) + expires_in
    }

    return jwt.encode(
        payload,
        JWT_SECRET,
        algorithm=JWT_ALGORITHM
    )


def sign_jwt(email: str, user_id: int):
    access_token = create_token(
        email, user_id, "access", ACCESS_TOKEN_EXPIRE
    )

    refresh_token = create_token(
        email, user_id, "refresh", REFRESH_TOKEN_EXPIRE
    )

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer"
    }


def decode_jwt(token: str):
    try:
        decoded_token = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM]
        )
        return decoded_token

    except jwt.ExpiredSignatureError:
        print("TOKEN EXPIRED")

    except jwt.InvalidSignatureError:
        print("INVALID SIGNATURE - CHECK JWT_SECRET")

    except jwt.InvalidTokenError as e:
        print(f"INVALID TOKEN: {repr(e)}")

    return None


class JWTBearer(HTTPBearer):

    def __init__(self, auto_error=True):
        super().__init__(auto_error=auto_error)

    async def __call__(self, request: Request):
        credentials: HTTPAuthorizationCredentials = (
            await super().__call__(request)
        )

        payload = decode_jwt(credentials.credentials)

        if not payload or payload.get("type") != "access":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired access token"
            )

        return payload
