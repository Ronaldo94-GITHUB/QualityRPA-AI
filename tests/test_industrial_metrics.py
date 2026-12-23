import pytest
from pydantic import ValidationError
from app.industrial_metrics import ProductionInput, MaintenanceInput, production_metrics, maintenance_metrics

BASE = dict(planned_minutes=480,running_minutes=420,ideal_cycle_minutes=1,total_units=400,good_units=380,scrap_units=20)

def test_production():
    result = production_metrics(ProductionInput(**BASE))
    assert result["availability_pct"] == pytest.approx(87.5)
    assert result["performance_pct"] == pytest.approx(400/420*100)
    assert result["quality_pct"] == pytest.approx(95)
    assert result["oee_pct"] == pytest.approx(380/480*100)
    assert result["scrap_pct"] == pytest.approx(5)
    assert result["units_per_running_hour"] == pytest.approx(400/7)

@pytest.mark.parametrize("changes", [
    {"planned_minutes":0},{"running_minutes":481},{"total_units":421},
    {"good_units":401},{"scrap_units":21},{"total_units":True},
    {"ideal_cycle_minutes":float("inf")},{"running_minutes":-1},
])
def test_invalid_production(changes):
    with pytest.raises(ValidationError):
        ProductionInput(**(BASE | changes))

def test_no_production():
    result = production_metrics(ProductionInput(**(BASE | dict(running_minutes=0,total_units=0,good_units=0,scrap_units=0))))
    assert result["oee_pct"] == 0
    assert result["performance_pct"] is None
    assert result["quality_pct"] is None

def test_maintenance():
    result = maintenance_metrics(MaintenanceInput(operating_hours=100,failures=4,completed_repairs=3,repair_hours=6))
    assert result["mtbf_hours"] == 25
    assert result["mttr_hours"] == 2

def test_no_failures():
    result = maintenance_metrics(MaintenanceInput(operating_hours=100,failures=0,completed_repairs=0,repair_hours=0))
    assert result["mtbf_hours"] is None
    assert result["mttr_hours"] is None

@pytest.mark.parametrize("changes",[{"completed_repairs":5},{"completed_repairs":0},{"failures":-1}])
def test_invalid_maintenance(changes):
    with pytest.raises(ValidationError):
        MaintenanceInput(**(dict(operating_hours=100,failures=4,completed_repairs=3,repair_hours=6) | changes))
