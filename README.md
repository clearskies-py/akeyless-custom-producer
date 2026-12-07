# Clearskies Akeyless Custom Producer

This clearskies module provides endpoints for building custom producers and rotators in Akeyless.

Akeyless docs:

* <https://docs.akeyless.io/docs/custom-producer>
* <https://docs.akeyless.io/docs/create-a-custom-rotated-secret>

NOTE: these are the bindings for building your own custom Akeyless dynamic producers/rotators.  There is also a (slowly) building library of ready-made custom dynamic producers.  Those are kept in a separate github org just to avoid clutter in the main clear-skies space.  You can find them here:

[https://github.com/clearskies-akeyless-custom-producers](https://github.com/clearskies-akeyless-custom-producers)

## Securing the endpoints

The endpoints default to `Public()` authentication.  Anyone who can reach them can send their own payload and make your server call out from its network position.  In production, protect them with `AkeylessProducerAuthentication` and limit it to your own Akeyless account and gateways:

```python
import clearskies
import clearskies_akeyless_custom_producer

app = clearskies.contexts.Wsgi(
    clearskies_akeyless_custom_producer.endpoints.NoInput(
        create_callable=create,
        authentication=clearskies_akeyless_custom_producer.authentication.AkeylessProducerAuthentication(
            expected_item_name="/my-producer",
            expected_account_id="acc-0000000000",
            allowlist_access_ids=["p-my-gateway"],
        ),
    ),
)
```

Without `expected_account_id` and `allowlist_access_ids`, a valid token from any Akeyless account is accepted.

The allowlist has one exception: Akeyless uses the access ID `p-custom` for the dry run when you create or test the producer, and that ID bypasses the allowlist (the account check still applies).  After setup, set `allow_dry_run=False` if only your gateways may call the endpoints.  You then need to set it back to `True` to test the producer from Akeyless again.
