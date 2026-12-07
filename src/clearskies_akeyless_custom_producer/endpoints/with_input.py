from __future__ import annotations

from typing import Any, Callable

import clearskies.configs
import clearskies.exceptions
from clearskies.authentication import Authentication, Authorization, Public
from clearskies.autodoc.request import Request
from clearskies.input_outputs import InputOutput
from clearskies.schema import Schema

from .no_input import NoInput


class WithInput(NoInput):
    """
    The necessary endpoints for a custom producer (or rotator) that does accept input from the client.

    It's almost a copy of the NoInput endpoint but with the allowance of an input schema.

    For an example, consider a (fairly) common use case of an OAuth server as in the NoInput example.
    Only now it add's scopes to the request. And we want to the user to override the scope within the allowed scopes:

    ```
    #!/usr/bin/env python
    from clearskies import columns, validators
    import clearskies
    import clearskies_akeyless_custom_producer


    # a schema to describe what we expect the payload to look like:
    # it should contain client_id and client_secret, both of which are required
    class ClientCredentials(clearskies.Schema):
        client_id = columns.String(validators=[validators.Required()])
        client_secret = columns.String(validators=[validators.Required()])
        scopes = columns.String(validators=[validators.Required()])
        allowed_scopes = columns.Json()


    # a schema to describe what we expect the payload to look like:
    # it should contain client_id and client_secret, both of which are required
    class ScopeRequired(clearskies.Schema):
        requested_scope = columns.String()


    def create(client_id, client_secret, scopes, allowed_scopes, requests, requested_scope=None):
        if requested_scope:
            if requested_scope not in allowed_scopes:
                raise clearskies.exceptions.ClientError(
                    f"Requested scope `{requested_scope}` is not allowed."
                )
            scopes = requested_scope

        response = requests.post(
            "https://example.com/oauth/token",
            data={
                "grant_type": "client_credentials",
                "audience": "example.com",
                "client_id": client_id,
                "client_secret": client_secret,
                "scopes": scopes,
            },
            headers={
                "content-type": "application/x-www-form-urlencoded",
            },
        )
        if response.status_code != 200:
            raise clearskies.exceptions.ClientError(
                "Failed to fetch JWT from OAuth server. Response: " + response.content.decode("utf-8")
            )
        return response.json()


    def rotate(client_id, client_secret, scopes, allowed_scopes, requests):
        jwt = create(client_id, client_secret, scopes, allowed_scopes, requests)["access_token"]

        # of course, the details of a rotate request vary wildly from vendor-to-vendor, so this is just
        # a basic placeholder.
        rotate_response = requests.patch(
            f"https://example.com/oauth/rotate",
            headers={
                "content-type": "application/json",
                "Authorization": f"Bearer {jwt}",
            },
        )

        if rotate_response.status_code != 200:
            raise clearskies.exceptions.ClientError(
                "Rotate request rejected by OAuth Serve.  Response: "
                + rotate_response.content.decode("utf-8")
            )
        new_client_secret = rotate_response.json().get("client_secret")
        if not new_client_secret:
            raise clearskies.exceptions.ClientError(
                "Huh, I did not understand the response from the OAuth server after my rotate request.  I could not find my new client secret :("
            )

        return {
            "client_id": client_id,
            "client_secret": new_client_secret,
            "scopes": scopes,
            "allowed_scopes": allowed_scopes,
        }


    # Finally, just wrap it all up in the Endpoint and attach it to the appropriate context
    wsgi = clearskies.contexts.WsgiRef(
        clearskies_akeyless_custom_producer.endpoints.WithInput(
            create_callable=create,
            rotate_callable=rotate,
            payload_schema=ClientCredentials,
            input_schema=ScopeRequired,
        ),
    )
    wsgi()
    ```
    """

    _descriptor_config_map = None

    """
    A schema to describe the allowed client input.

    The `input` comes from the user requesting a secret and is merged on top of the stored payload, so
    only the columns in this schema are accepted.  Without an `input_schema`, any non-empty `input` is
    rejected.  When the endpoints are invoked they will check the provided input against this schema and
    return a detailed error message if they don't match.
    """
    input_schema = clearskies.configs.Schema(default=None)

    def __init__(
        self,
        url: str = "",
        create_callable: Callable | None = None,
        revoke_callable: Callable | None = None,
        rotate_callable: Callable | None = None,
        payload_schema: type[Schema] | None = None,
        input_schema: type[Schema] | None = None,
        id_column_name: str = "",
        authentication: Authentication = Public(),
        authorization: Authorization = Authorization(),
    ):
        """
        Configure a custom producer/rotator endpoint that supports additional client input.

        This extends `NoInput` by allowing request-time `input` data to be validated with
        `input_schema` and merged into the payload before credential creation.

        Example:
        ```python
        import clearskies
        import clearskies_akeyless_custom_producer


        class RootPayload(clearskies.Schema):
            client_id = clearskies.columns.String()
            client_secret = clearskies.columns.String()
            default_scope = clearskies.columns.String()


        class RequestedScopeInput(clearskies.Schema):
            requested_scope = clearskies.columns.String()


        endpoint = clearskies_akeyless_custom_producer.endpoints.WithInput(
            url="/vendor-b",
            create_callable=create,
            payload_schema=RootPayload,
            input_schema=RequestedScopeInput,
        )
        ```
        """
        super().__init__(
            url=url,
            create_callable=create_callable,
            revoke_callable=revoke_callable,
            rotate_callable=rotate_callable,
            payload_schema=payload_schema,
            id_column_name=id_column_name,
            authentication=authentication,
            authorization=authorization,
        )
        if input_schema:
            self.input_schema = input_schema

    def create(self, input_output: InputOutput, payload: dict[str, Any]) -> Any:
        r"""
        Merge optional validated input into payload, then create credentials.

        The `input` object from the request body is validated against `input_schema` when configured.
        Valid input fields are merged on top of payload fields before delegating to `NoInput.create`.

        Example request body:

        ```json
        {
          "payload": "{\"client_id\": \"abc\", \"client_secret\": \"def\", \"default_scope\": \"read\"}",
          "input": {"requested_scope": "write"}
        }
        ```
        """
        try:
            input = self.get_input(input_output)
        except clearskies.exceptions.ClientError as e:
            return input_output.respond(str(e), 400)

        # Input comes from the user requesting a secret and is merged over the stored payload, so only
        # keys allowed by an input_schema may get through.
        if self.input_schema:
            errors = self.schema_errors(input, input_output, self.input_schema)
            if errors:
                return input_output.respond(errors, 400)
        elif input:
            return input_output.respond(
                "'input' was provided, but this endpoint has no input_schema, so it does not accept input", 400
            )

        payload = {**payload, **input}
        return super().create(input_output, payload)

    def get_input(self, input_output: InputOutput) -> dict[str, Any]:
        r"""
        Read the optional `input` object from the request body.

        Missing input is treated as `{}`. When present, the value must be a JSON object.

        Example:
        ```json
        {
          "payload": "{\"client_id\": \"abc\"}",
          "input": {"requested_scope": "reports:read"}
        }
        ```
        """
        request_json = self.get_request_data(input_output, required=True)
        if "input" not in request_json or not request_json["input"]:
            return {}
        if not isinstance(request_json["input"], dict):
            raise clearskies.exceptions.ClientError(f"'input' in the JSON POST body was not a JSON object")
        return request_json["input"]

    def documentation(self) -> list[Request]:
        """
        Extend endpoint autodoc definitions to include the optional `input` field.

        This updates the create requestBody schema so generated docs describe both:
        - required serialized `payload`
        - optional `input` with schema hints from `input_schema`

        Rotate and revoke do not read `input`, so their docs stay unchanged.

        Example:
        ```python
        requests = endpoint.documentation()
        for request in requests:
            print(request.relative_path, request.request_methods)
        ```
        """
        requests = super().documentation()
        if not self.input_schema:
            # without an input_schema, any non-empty input is rejected
            return requests

        input_object_properties = self._schema_hint_properties(self.input_schema)
        input_property_schema = self._string_object_property("Serialized JSON input", input_object_properties)

        for request in requests:
            if ("/" + request.relative_path).endswith("/sync/create"):
                request.root_properties = self._request_body(
                    {
                        **self._base_request_body_properties(),
                        "input": input_property_schema,
                    },
                    required=["payload"],
                )

        return requests
