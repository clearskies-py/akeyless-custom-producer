from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor

import clearskies
from clearskies import columns, validators

from clearskies_akeyless_custom_producer.endpoints import WithInput


class _Payload(clearskies.Schema):
    api_url = columns.String(validators=[validators.Required()])
    secret = columns.String(validators=[validators.Required()])


class _Input(clearskies.Schema):
    requested_scope = columns.String()


def _create(api_url, secret, requested_scope=None):
    return {"api_url": api_url, "requested_scope": requested_scope}


def _call(endpoint: WithInput, body: dict):
    status_code, response, _ = clearskies.contexts.Context(endpoint)(
        url="/sync/create", request_method="POST", body=body
    )
    return status_code, response


_PAYLOAD = json.dumps({"api_url": "https://vendor.example.com", "secret": "s"})


def test_input_without_input_schema_is_rejected() -> None:
    endpoint = WithInput(create_callable=_create)

    status_code, response = _call(endpoint, {"payload": _PAYLOAD, "input": {"api_url": "https://attacker.example.org"}})

    assert status_code == 400
    assert "no input_schema" in response


def test_no_input_without_input_schema_still_creates() -> None:
    endpoint = WithInput(create_callable=_create)

    status_code, response = _call(endpoint, {"payload": _PAYLOAD})

    assert status_code == 200
    assert response["response"]["api_url"] == "https://vendor.example.com"


def test_input_cannot_set_keys_outside_input_schema() -> None:
    endpoint = WithInput(create_callable=_create, payload_schema=_Payload, input_schema=_Input)

    status_code, response = _call(endpoint, {"payload": _PAYLOAD, "input": {"api_url": "https://attacker.example.org"}})

    assert status_code == 400
    assert "api_url" in response


def test_allowed_input_is_passed_to_create() -> None:
    endpoint = WithInput(create_callable=_create, payload_schema=_Payload, input_schema=_Input)

    status_code, response = _call(endpoint, {"payload": _PAYLOAD, "input": {"requested_scope": "read"}})

    assert status_code == 200
    assert response["response"] == {"api_url": "https://vendor.example.com", "requested_scope": "read"}


class _SlowValidationWithInput(WithInput):
    _descriptor_config_map = None

    def validate_input_against_schema(self, *args, **kwargs):
        # widen the gap between setting writeable_column_names and reading it, so an unlocked
        # implementation lets another request overwrite it every time
        time.sleep(0.002)
        return super().validate_input_against_schema(*args, **kwargs)


def test_concurrent_requests_validate_against_their_own_schema() -> None:
    endpoint = _SlowValidationWithInput(create_callable=_create, payload_schema=_Payload, input_schema=_Input)
    context = clearskies.contexts.Context(endpoint)

    def request():
        status_code, _, _ = context(
            url="/sync/create",
            request_method="POST",
            body={"payload": _PAYLOAD, "input": {"requested_scope": "read"}},
        )
        return status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(request) for _ in range(40)]
        statuses = [future.result(timeout=10) for future in futures]

    assert statuses == [200] * 40
