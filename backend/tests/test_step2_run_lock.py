from threading import Event, Thread

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.core.run_lock import OperationConflict, RunLock
from app.main import app


def test_battery_lock_acquires_and_releases():
    lock = RunLock()
    with lock.battery():
        with pytest.raises(OperationConflict):
            with lock.operation():
                pass
    with lock.operation():
        pass


def test_battery_owner_can_use_explicit_internal_operation_guard():
    lock = RunLock()
    with lock.battery():
        with lock.operation(battery_owner=True):
            pass


def test_operation_conflicts_with_battery_running_in_another_thread():
    lock = RunLock()
    started = Event()
    finish = Event()

    def battery_worker():
        with lock.battery():
            started.set()
            finish.wait(timeout=5)

    worker = Thread(target=battery_worker)
    worker.start()
    assert started.wait(timeout=2)
    try:
        with pytest.raises(OperationConflict):
            with lock.operation():
                pass
        with pytest.raises(OperationConflict):
            with lock.battery():
                pass
    finally:
        finish.set()
        worker.join(timeout=5)
    assert not worker.is_alive()


def test_fastapi_maps_operation_conflict_to_http_409():
    test_app = FastAPI()
    test_app.add_exception_handler(OperationConflict, app.exception_handlers[OperationConflict])

    @test_app.get("/conflict")
    def conflict():
        raise OperationConflict("battery is running")

    response = TestClient(test_app).get("/conflict")

    assert response.status_code == 409
    assert response.json() == {
        "detail": "Operation conflicts with a running battery",
        "code": "conflict",
    }
