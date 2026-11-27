from engine.maskc import (
    check_shape,
    derive_mask_key,
    mask_batch,
    mask_value,
)

SECRET = "public-secret"
PHONE_1 = "13800138000"
PHONE_2 = "13900139000"
PHONE_3 = "13700137000"
PHONE_4 = "13600136000"
ID_VALUE = "11010519491231002X"


def test_derive_mask_key_is_versioned():
    assert derive_mask_key(SECRET, "v1") != derive_mask_key(SECRET, "v2")


def test_mask_value_is_shape_preserving():
    key = derive_mask_key(SECRET, "v1")
    masked = mask_value(PHONE_1, "phone", key)

    assert masked == "14735330321"
    assert check_shape(masked, "phone") is True


def test_mask_value_is_deterministic():
    key = derive_mask_key(SECRET, "v1")
    value = "alice@example.com"

    assert mask_value(value, "text", key) == mask_value(value, "text", key)


def test_mask_shape_preserves_length():
    key = derive_mask_key(SECRET, "v1")
    masked = mask_value(ID_VALUE, "id", key)

    assert len(masked) == len(ID_VALUE)
    assert check_shape(masked, "id") is True


def test_mask_batch_keeps_tables_independent():
    key = derive_mask_key(SECRET, "v1")
    policy = {"version": "v1", "secret": SECRET, "kind": "phone"}
    tables = {
        "orders": {"o1": PHONE_1, "o2": PHONE_2},
        "tickets": {"t1": PHONE_3, "t2": PHONE_4},
    }

    masked = mask_batch(tables, policy)

    assert masked["orders"] == {
        "o1": mask_value(PHONE_1, "phone", key),
        "o2": mask_value(PHONE_2, "phone", key),
    }
    assert masked["tickets"] == {
        "t1": mask_value(PHONE_3, "phone", key),
        "t2": mask_value(PHONE_4, "phone", key),
    }