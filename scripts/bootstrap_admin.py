import getpass

from sqlalchemy import select

from backend.app.auth import hash_password
from backend.app.database import SessionLocal
from backend.app.models import Role, User

email = input("Admin email: ").strip().lower()
password = getpass.getpass("Password (minimum 12 characters): ")
if len(password) < 12:
       raise SystemExit("Password too short")
db = SessionLocal()
try:
       if db.scalar(select(User).where(User.email == email)):
           raise SystemExit("User already exists")
       db.add(User(email=email, password_hash=hash_password(password), role=Role.ADMIN))
       db.commit()
       print(f"Created admin {email}")
finally:
       db.close()
