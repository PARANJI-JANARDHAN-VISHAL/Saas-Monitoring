from pydantic import BaseModel, Field
from typing import Dict, Optional, Any, List
from datetime import datetime, timezone
import uuid

class BehaviorAnalysisRequest(BaseModel):
    user_id: str
    event_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Dict[str, Any] = {}

class BehaviorProfileModel(BaseModel):
    user_id: str
    last_activity_timestamp: datetime
    ewma: Dict[str, float]
    cold_start_pending: bool = False
    access_count: int = 0
    download_count: int = 0
    delete_count: int = 0
    recent_downloads: List[datetime] = []
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class AnomalyFindingModel(BaseModel):
    anomaly_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_id: str
    event_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    activity_rate: float
    ewma: Dict[str, float]
    deviation: float
    window_deviations: Dict[str, float] = {}
    burst_detected: bool = False
    burst_count: int = 0
    
    is_anomaly: bool
    reason: str
    anomaly_type: str = "ACTIVITY_SPIKE"
    business_role: str = "GENERAL"
    role_mismatch: bool = False
    role_anomaly_score: float = 0.0
    observed_resource_categories: List[str] = []
    role_reason: Optional[str] = None
