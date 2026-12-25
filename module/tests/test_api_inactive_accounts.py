"""An inactive account can't sign in, and its open sessions stop working."""

from unittest.mock import Mock

import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from chacc_authentication.module.auth import get_password_hash
from chacc_authentication.module.context_factory import set_module_context
from chacc_authentication.module.models import Privilege, User
from chacc_authentication.module.routes import router
from chacc_authentication.module.services.privilege_provider import has_privileges

pytestmark = pytest.mark.asyncio

PASSWORD = "correct-password"


class FakeContext:
    def __init__(self, sessions):
        self.logger = Mock()
        self._sessions = sessions

    def get_module_config(self, key, module, default=None):
        return "test-secret-key" if key == "SECRET_KEY" else default

    def get_service(self, name):
        return None

    async def get_db_async(self):
        async with self._sessions() as session:
            yield session


@pytest_asyncio.fixture
async def client(tmp_path):
    """Two accounts: `admin`, who may change accounts, and `alice`."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/auth.db")
    async with engine.begin() as conn:
        await conn.run_sync(User.metadata.create_all)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with sessions() as session:
        password_hash = get_password_hash(PASSWORD)
        everything = Privilege(name="ALL", description="Everything", severity="CRITICAL")
        session.add_all(
            [
                User(
                    username="admin",
                    email="admin@example.com",
                    password_hash=password_hash,
                    direct_privileges=[everything],
                ),
                User(username="alice", email="alice@example.com", password_hash=password_hash),
            ]
        )
        await session.commit()

    set_module_context(FakeContext(sessions))
    app = FastAPI()
    app.include_router(router)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as http:
        yield http
    set_module_context(None)
    await engine.dispose()


async def login(client, username, password=PASSWORD):
    return await client.post("/login", json={"username": username, "password": password})


async def signed_in(client, username):
    tokens = (await login(client, username)).json()
    return tokens, {"Authorization": f"Bearer {tokens['access_token']}"}


async def set_active(client, admin_headers, uuid, is_active):
    response = await client.put(f"/users/{uuid}", json={"is_active": is_active}, headers=admin_headers)
    assert response.status_code == 200


@pytest_asyncio.fixture
async def deactivated(client):
    """Alice signs in, then the admin deactivates her account."""
    tokens, headers = await signed_in(client, "alice")
    uuid = (await client.get("/me", headers=headers)).json()["uuid"]
    _, admin_headers = await signed_in(client, "admin")
    await set_active(client, admin_headers, uuid, False)
    return {"tokens": tokens, "headers": headers, "uuid": uuid, "admin_headers": admin_headers}


async def test_sign_in_answers_as_for_a_wrong_password(client, deactivated):
    refused, wrong = await login(client, "alice"), await login(client, "alice", "wrong-password")
    assert refused.status_code == 400
    assert (refused.status_code, refused.json()) == (wrong.status_code, wrong.json())


async def test_an_open_session_stops_working(client, deactivated):
    assert (await client.get("/me", headers=deactivated["headers"])).status_code == 401


async def test_the_session_cannot_be_refreshed(client, deactivated):
    response = await client.post("/refresh", json={"refresh_token": deactivated["tokens"]["refresh_token"]})
    assert response.status_code == 401


async def test_routes_of_other_modules_refuse_the_account(client, deactivated):
    token = HTTPAuthorizationCredentials(scheme="Bearer", credentials=deactivated["tokens"]["access_token"])
    with pytest.raises(HTTPException) as error:
        await has_privileges(token, [])
    assert error.value.status_code == 401


async def test_an_activated_account_works_again(client, deactivated):
    await set_active(client, deactivated["admin_headers"], deactivated["uuid"], True)
    _, headers = await signed_in(client, "alice")
    assert (await client.get("/me", headers=headers)).json()["username"] == "alice"


async def test_nobody_deactivates_their_own_account(client):
    _, headers = await signed_in(client, "admin")
    uuid = (await client.get("/me", headers=headers)).json()["uuid"]
    refused = await client.put(f"/users/{uuid}", json={"is_active": False}, headers=headers)
    assert (refused.status_code, refused.json()["detail"]) == (400, "You cannot deactivate your own account")
    assert (await client.get("/me", headers=headers)).status_code == 200


async def test_an_admin_can_still_edit_their_own_account(client):
    _, headers = await signed_in(client, "admin")
    uuid = (await client.get("/me", headers=headers)).json()["uuid"]
    body = {"first_name": "Asha", "is_active": True}
    assert (await client.put(f"/users/{uuid}", json=body, headers=headers)).json()["first_name"] == "Asha"
