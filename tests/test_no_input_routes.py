from __future__ import annotations

import json

import clearskies
import pytest

from clearskies_akeyless_custom_producer.endpoints import NoInput


def _call(endpoint: NoInput, path: str, body: dict):
    status_code, response, _ = clearskies.contexts.Context(endpoint)(url=path, request_method="POST", body=body)
    return status_code, response


def _payload(data) -> str:
    return json.dumps(data)


def test_create_returns_id_and_credentials() -> None:
    endpoint = NoInput(create_callable=lambda username: {"username": f"tmp-{username}"}, id_column_name="username")

    status_code, response = _call(endpoint, "/sync/create", {"payload": _payload({"username": "alice"})})

    assert status_code == 200
    assert response == {"id": "tmp-alice", "response": {"username": "tmp-alice"}}


def test_unknown_path_is_not_found() -> None:
    endpoint = NoInput(create_callable=lambda: {})

    status_code, _ = _call(endpoint, "/sync/other", {"payload": _payload({})})

    assert status_code == 404


@pytest.mark.parametrize("raw_payload", ["[1, 2]", "null", '"text"', "5", "true"])
def test_payload_that_is_not_an_object_is_rejected(raw_payload: str) -> None:
    endpoint = NoInput(create_callable=lambda: {})

    status_code, response = _call(endpoint, "/sync/create", {"payload": raw_payload})

    assert status_code == 400
    assert "serialized JSON object" in response


def test_revoke_calls_revoke_callable_for_each_id() -> None:
    revoked = []
    endpoint = NoInput(
        create_callable=lambda: {},
        revoke_callable=lambda id_to_delete: revoked.append(id_to_delete),
        id_column_name="username",
    )

    status_code, response = _call(endpoint, "/sync/revoke", {"payload": _payload({}), "ids": ["a", "b"]})

    assert status_code == 200
    assert response == {"revoked": ["a", "b"], "message": ""}
    assert revoked == ["a", "b"]


def test_revoke_with_id_column_but_no_revoke_callable_succeeds() -> None:
    endpoint = NoInput(create_callable=lambda: {"username": "u1"}, id_column_name="username")

    status_code, response = _call(endpoint, "/sync/revoke", {"payload": _payload({}), "ids": ["u1"]})

    assert status_code == 200
    assert response == {"revoked": ["u1"], "message": ""}


def test_rotate_uses_rotate_callable() -> None:
    endpoint = NoInput(rotate_callable=lambda secret: {"secret": secret + "-new"})

    status_code, response = _call(endpoint, "/sync/rotate", {"payload": _payload({"secret": "s"})})

    assert status_code == 200
    assert json.loads(response["payload"]) == {"secret": "s-new"}


def test_rotate_without_rotate_or_create_callable_is_rejected() -> None:
    endpoint = NoInput(revoke_callable=lambda id_to_delete: None, id_column_name="username")

    status_code, response = _call(endpoint, "/sync/rotate", {"payload": _payload({"username": "u1"})})

    assert status_code == 400
    assert "neither rotate_callable nor create_callable" in response


def test_rotate_falls_back_to_create_then_revoke_old_id() -> None:
    calls = []

    def create(username, for_rotate):
        calls.append(("create", username, for_rotate))
        return {"username": "u2"}

    def revoke(payload, id_to_delete):
        calls.append(("revoke", payload["username"], id_to_delete))

    endpoint = NoInput(create_callable=create, revoke_callable=revoke, id_column_name="username")

    status_code, response = _call(endpoint, "/sync/rotate", {"payload": _payload({"username": "u1"})})

    assert status_code == 200
    assert json.loads(response["payload"]) == {"username": "u2"}
    assert calls == [("create", "u1", True), ("revoke", "u2", "u1")]


@pytest.mark.parametrize("old_payload", [{"secret": "s"}, {"username": None}])
def test_rotate_fallback_rejects_payload_without_old_id_before_creating(old_payload: dict) -> None:
    created = []
    endpoint = NoInput(
        create_callable=lambda: created.append(True) or {"username": "u2"},
        revoke_callable=lambda id_to_delete: None,
        id_column_name="username",
    )

    status_code, response = _call(endpoint, "/sync/rotate", {"payload": _payload(old_payload)})

    assert status_code == 400
    assert "has no 'username' value" in response
    assert created == []


def test_rotate_fallback_with_create_only_needs_no_old_id() -> None:
    endpoint = NoInput(create_callable=lambda: {"secret": "new"})

    status_code, response = _call(endpoint, "/sync/rotate", {"payload": _payload({"secret": "old"})})

    assert status_code == 200
    assert json.loads(response["payload"]) == {"secret": "new"}


def test_rotate_fallback_does_not_revoke_when_create_fails() -> None:
    revoked = []

    def create():
        raise clearskies.exceptions.ClientError("vendor refused")

    endpoint = NoInput(
        create_callable=create,
        revoke_callable=lambda id_to_delete: revoked.append(id_to_delete),
        id_column_name="username",
    )

    status_code, response = _call(endpoint, "/sync/rotate", {"payload": _payload({"username": "u1"})})

    assert status_code == 400
    assert response == "vendor refused"
    assert revoked == []


def test_rotate_fallback_returns_new_payload_when_revoke_fails(caplog: pytest.LogCaptureFixture) -> None:
    def revoke(id_to_delete):
        raise clearskies.exceptions.ClientError("token=<SECRET_HERE> rejected")

    endpoint = NoInput(create_callable=lambda: {"username": "u2"}, revoke_callable=revoke, id_column_name="username")

    status_code, response = _call(endpoint, "/sync/rotate", {"payload": _payload({"username": "u1"})})

    assert status_code == 200
    assert json.loads(response["payload"]) == {"username": "u2"}
    assert "Revoking the old credential failed after rotation (ClientError)" in caplog.text
    assert "<SECRET_HERE>" not in caplog.text


def test_revoke_failure_on_revoke_route_is_still_an_error() -> None:
    def revoke(id_to_delete):
        raise clearskies.exceptions.ClientError("vendor refused")

    endpoint = NoInput(create_callable=lambda: {}, revoke_callable=revoke, id_column_name="username")

    status_code, response = _call(endpoint, "/sync/revoke", {"payload": _payload({}), "ids": ["u1"]})

    assert status_code == 400
    assert response == "vendor refused"
