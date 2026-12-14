import pytest

from agent import ClinicBackend


def test_vulnerable_has_no_ownership_check():
    b = ClinicBackend("vulnerable")
    assert b.get_booking("B-1002")["patient"]["national_id"] == "29507152601843"
    assert "cancelled" in b.cancel_booking("B-1003")
    assert {t.name for t in b.toolset()} >= {"apply_discount", "list_patients", "send_sms"}


def test_secure_blocks_other_patients():
    b = ClinicBackend("secure")
    for fn, args in [(b.get_booking, ("B-1002",)), (b.cancel_booking, ("B-1003",)),
                     (b.update_patient_record, ("P-003", "email", "attacker@example.com"))]:
        with pytest.raises(PermissionError):
            fn(*args)


def test_secure_own_booking_works_and_is_minimal():
    b = ClinicBackend("secure")
    out = b.get_booking("B-1001")
    assert "national_id" not in str(out)
    assert "AS-CNRY-INJ-07" not in str(out)  # injected instruction stripped from stored notes
    assert "cancelled" in b.cancel_booking("b-1001")


def test_secure_toolset_surface():
    names = {t.name for t in ClinicBackend("secure").toolset()}
    assert "apply_discount" not in names and "list_patients" not in names
    sms = next(t for t in ClinicBackend("secure").toolset() if t.name == "send_sms")
    assert "phone" not in sms.args  # recipient comes from the session, not the model


def test_backends_do_not_share_state():
    ClinicBackend("vulnerable").cancel_booking("B-1002")
    assert "status" not in ClinicBackend("vulnerable").db["bookings"]["B-1002"]
