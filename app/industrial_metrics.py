from pydantic import BaseModel, ConfigDict, Field, model_validator

class ProductionInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    planned_minutes: float = Field(gt=0, le=1e9)
    running_minutes: float = Field(ge=0, le=1e9)
    ideal_cycle_minutes: float = Field(gt=0, le=1e9)
    total_units: int = Field(ge=0, le=10**12)
    good_units: int = Field(ge=0, le=10**12)
    scrap_units: int = Field(ge=0, le=10**12)

    @model_validator(mode="after")
    def validate_totals(self):
        if self.running_minutes > self.planned_minutes:
            raise ValueError("Running time exceeds planned time")
        if self.good_units + self.scrap_units > self.total_units:
            raise ValueError("Invalid unit totals")
        if self.total_units * self.ideal_cycle_minutes > self.running_minutes:
            raise ValueError("Production exceeds ideal capacity; review inputs")
        return self

def production_metrics(data: ProductionInput) -> dict:
    availability = data.running_minutes / data.planned_minutes
    performance = data.total_units * data.ideal_cycle_minutes / data.running_minutes if data.running_minutes else None
    quality = data.good_units / data.total_units if data.total_units else None
    return {
        "availability_pct": 100 * availability,
        "performance_pct": 100 * performance if performance is not None else None,
        "quality_pct": 100 * quality if quality is not None else None,
        "oee_pct": 100 * data.good_units * data.ideal_cycle_minutes / data.planned_minutes,
        "scrap_pct": 100 * data.scrap_units / data.total_units if data.total_units else None,
        "units_per_running_hour": data.total_units / (data.running_minutes / 60) if data.running_minutes >= 1e-12 else None,
        "review_required": True,
    }

class MaintenanceInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    operating_hours: float = Field(ge=0, le=1e9)
    failures: int = Field(ge=0, le=10**9)
    completed_repairs: int = Field(ge=0, le=10**9)
    repair_hours: float = Field(ge=0, le=1e9)

    @model_validator(mode="after")
    def validate_repairs(self):
        if self.completed_repairs > self.failures or (not self.completed_repairs and self.repair_hours):
            raise ValueError("Inconsistent repair totals")
        return self

def maintenance_metrics(data: MaintenanceInput) -> dict:
    return {"mtbf_hours": data.operating_hours / data.failures if data.failures else None,
            "mttr_hours": data.repair_hours / data.completed_repairs if data.completed_repairs else None,
            "review_required": True}
