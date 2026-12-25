"""Which privilege each account, role and privilege route needs."""

from unittest.mock import Mock

import pytest
import pytest_asyncio
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from chacc_authentication.module.auth import create_access_token
from chacc_authentication.module.context_factory import set_module_context
from chacc_authentication.module.dependencies import require_privileges
from chacc_authentication.module.models import Privilege, Role, User
from chacc_authentication.module.routes import router as auth_router
from chacc_authentication.module.routes_rbac import router as rbac_router

pytestmark = pytest.mark.asyncio

REQUIRED = {
    "/users": "READ_USERS",
    "/rbac/roles": "READ_ROLES",
    "/rbac/roles/VIEWER": "READ_ROLES",
    "/rbac/privileges": "READ_PRIVILEGES",
    "/rbac/role-groups": "READ_ROLE_GROUPS",
}

NOBODYS_UUID = "00000000-0000-0000-0000-000000000000"

WRITES = [
    ("PUT", f"/users/{NOBODYS_UUID}", "WRITE_USERS"),
    ("DELETE", f"/users/{NOBODYS_UUID}", "WRITE_USERS"),
    ("POST", "/rbac/privileges", "WRITE_PRIVILEGES"),
    ("PUT", "/rbac/privileges/ALL", "WRITE_PRIVILEGES"),
    ("DELETE", "/rbac/privileges/ALL", "WRITE_PRIVILEGES"),
    ("POST", "/rbac/roles", "WRITE_ROLES"),
    ("PUT", "/rbac/roles/VIEWER", "WRITE_ROLES"),
    ("DELETE", "/rbac/roles/VIEWER", "WRITE_ROLES"),
    ("PUT", "/rbac/roles/VIEWER/privileges", "WRITE_ROLES"),
    ("DELETE", "/rbac/roles/VIEWER/privileges", "WRITE_ROLES"),
    ("PUT", f"/rbac/users/{NOBODYS_UUID}/roles", "WRITE_USER_ROLES"),
    ("DELETE", f"/rbac/users/{NOBODYS_UUID}/roles", "WRITE_USER_ROLES"),
    ("PUT", f"/rbac/users/{NOBODYS_UUID}/privileges", "WRITE_USER_PRIVILEGES"),
    ("DELETE", f"/rbac/users/{NOBODYS_UUID}/privileges", "WRITE_USER_PRIVILEGES"),
]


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
    """One user per privilege, plus `nobody` without any and `viewer`, who gets READ_USERS from a role."""
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/auth.db")
    async with engine.begin() as conn:
        await conn.run_sync(User.metadata.create_all)
    sessions = async_sessionmaker(engine, expire_on_commit=False)

    def user(name, **access):
        return User(username=name, email=f"{name}@example.com", password_hash="x", **access)

    privileges = {
        name: Privilege(name=name, description=name, severity="MEDIUM")
        for name in {"ALL", *REQUIRED.values(), *(privilege for _, _, privilege in WRITES)}
    }
    async with sessions() as session:
        session.add_all([user(name, direct_privileges=[privilege]) for name, privilege in privileges.items()])
        viewer = Role(name="VIEWER", description="Reads accounts", privileges=[privileges["READ_USERS"]])
        session.add_all([user("nobody"), user("viewer", roles=[viewer])])
        session.add(user("both", direct_privileges=[privileges["READ_USERS"], privileges["READ_ROLES"]]))
        await session.commit()

    set_module_context(FakeContext(sessions))
    app = FastAPI()
    app.include_router(auth_router)
    app.include_router(rbac_router)

    @app.get("/either")
    async def either(current_user: User = Depends(require_privileges("READ_USERS", "READ_ROLES"))):
        return current_user.username

    @app.get("/every", dependencies=[Depends(require_privileges("READ_USERS", "READ_ROLES", require_all=True))])
    async def every():
        return "ok"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as http:
        yield http
    set_module_context(None)
    await engine.dispose()


def signed_in(username):
    return {"Authorization": f"Bearer {create_access_token({'sub': username})}"}


@pytest.mark.parametrize("path", REQUIRED)
async def test_not_signed_in_is_401(client, path):
    assert (await client.get(path)).status_code == 401


@pytest.mark.parametrize("path, privilege", REQUIRED.items())
async def test_other_privileges_are_403(client, path, privilege):
    for username in {"nobody", "WRITE_USERS", *REQUIRED.values()} - {privilege}:
        response = await client.get(path, headers=signed_in(username))
        assert response.status_code == 403, username
        assert response.json() == {"detail": f"Missing required privilege(s): {privilege}"}


@pytest.mark.parametrize("path, privilege", REQUIRED.items())
async def test_the_privilege_or_all_is_200(client, path, privilege):
    for username in (privilege, "ALL"):
        response = await client.get(path, headers=signed_in(username))
        assert response.status_code == 200, username


async def test_privilege_from_a_role_is_enough(client):
    response = await client.get("/users", params={"search": "nobody"}, headers=signed_in("viewer"))
    assert [u["username"] for u in response.json()["data"]] == ["nobody"]


async def test_unknown_role_is_403_without_the_privilege(client):
    assert (await client.get("/rbac/roles/NOPE", headers=signed_in("nobody"))).status_code == 403
    assert (await client.get("/rbac/roles/NOPE", headers=signed_in("READ_ROLES"))).status_code == 404


async def test_everyone_still_reads_their_own_profile_and_privileges(client):
    headers = signed_in("nobody")
    assert (await client.get("/me", headers=headers)).json()["username"] == "nobody"
    assert (await client.get("/rbac/me/privileges", headers=headers)).json()["privileges"] == []


@pytest.mark.parametrize("method", ["put", "delete"])
async def test_changing_accounts_still_needs_write_users(client, method):
    body = {"json": {"first_name": "New"}} if method == "put" else {}
    accounts = await client.get("/users", params={"search": "nobody"}, headers=signed_in("ALL"))
    url = f"/users/{accounts.json()['data'][0]['uuid']}"
    refused = await getattr(client, method)(url, headers=signed_in("READ_USERS"), **body)
    assert (refused.status_code, refused.json()["detail"]) == (403, "Missing required privilege(s): WRITE_USERS")
    assert (await getattr(client, method)(url, headers=signed_in("WRITE_USERS"), **body)).status_code == 200


@pytest.mark.parametrize("method, path, privilege", WRITES)
async def test_writing_is_refused_without_the_privilege(client, method, path, privilege):
    assert (await client.request(method, path, json={})).status_code == 401
    for username in {"nobody", "viewer", *(name for _, _, name in WRITES)} - {privilege}:
        response = await client.request(method, path, json={}, headers=signed_in(username))
        assert (response.status_code, response.json()) == (
            403,
            {"detail": f"Missing required privilege(s): {privilege}"},
        ), username


@pytest.mark.parametrize("method, path, privilege", WRITES)
async def test_writing_is_let_through_with_the_privilege(client, method, path, privilege):
    response = await client.request(method, path, json={}, headers=signed_in(privilege))
    assert response.status_code not in (401, 403)


@pytest.mark.parametrize(
    "path, allowed",
    [("/either", {"READ_USERS", "READ_ROLES", "both", "ALL"}), ("/every", {"both", "ALL"})],
)
async def test_several_privileges_with_or_and_with_and(client, path, allowed):
    assert (await client.get(path)).status_code == 401
    for username in {"nobody", "READ_USERS", "READ_ROLES", "both", "ALL"}:
        response = await client.get(path, headers=signed_in(username))
        assert response.status_code == (200 if username in allowed else 403), username


async def test_the_route_gets_the_signed_in_user(client):
    assert (await client.get("/either", headers=signed_in("both"))).json() == "both"
