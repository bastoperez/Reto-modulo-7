from fastapi import FastAPI
from src.auth import router as auth_router

app = FastAPI(title="Ejemplo JWT + Passlib")

app.include_router(auth_router)

@app.get("/")
def read_root():
    return {
        "message": "Bienvenido a la API JWT + Passlib",
        "routes": {
            "register": "/auth/register",
            "login": "/auth/login",
            "me": "/auth/me",
            "docs": "/docs"
        }
    }
