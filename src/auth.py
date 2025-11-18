from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm, OAuth2PasswordBearer
from datetime import datetime, timedelta
from jose import jwt, JWTError
from src.schemas import User, UserInDB, Token
from src.utils import verify_password, hash_password
from typing import Optional

SECRET_KEY = "CAMBIAR_ESTA_CLAVE"
ALGORITHM = "HS256"

router = APIRouter(prefix="/auth", tags=["Autenticación"])

fake_db = {}

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def create_access_token(data: dict, expires_minutes: int = 30):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=expires_minutes)
    to_encode.update({"exp": expire})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return token


@router.post("/register", response_model=User)
def register(user: User):
    if user.username in fake_db:
        raise HTTPException(status_code=400, detail="Usuario ya existe")

    hashed = hash_password(user.password)
    fake_db[user.username] = UserInDB(username=user.username, hashed_password=hashed)
    return user


@router.post("/login", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    user = fake_db.get(form_data.username)

    if not user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    if not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Credenciales incorrectas")

    token = create_access_token({"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}


@router.get("/me")
def get_me(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: Optional[str] = payload.get("sub")
    except JWTError:
        raise HTTPException(status_code=401, detail="Token inválido")

    if username not in fake_db:
        raise HTTPException(status_code=404, detail="Usuario no existe")

    return {"username": username}
