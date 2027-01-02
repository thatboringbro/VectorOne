from typing import Literal

from pydantic import BaseModel, Field

class Payload(BaseModel):
    filename: str
    username: str
    filetype: str
    datecreated: str
    filehash: str
    filepath: str = ""
    device_name: str = ""
    device_id: str = ""
    file_size: int | None = None
    content_b64: str | None = Field(default=None, max_length=350000)
    observed_at: str | None = None


class ProcessEvent(BaseModel):
    event_type: Literal["start", "exit", "baseline"]
    process_guid: str = Field(min_length=8, max_length=64)
    parent_guid: str | None = Field(default=None, max_length=64)
    pid: int = 0
    ppid: int = 0
    name: str = Field(default="", max_length=512)
    image_path: str = Field(default="", max_length=4096)
    command_line: str = Field(default="", max_length=8192)
    username: str = Field(default="", max_length=256)
    # Version details stored inside a Windows program, which survive renaming it.
    original_file_name: str | None = Field(default=None, max_length=512)
    file_description: str | None = Field(default=None, max_length=512)
    file_product: str | None = Field(default=None, max_length=512)
    file_company: str | None = Field(default=None, max_length=512)
    started_at: str | None = None
    ended_at: str | None = None


class ProcessBatch(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(default="", max_length=256)
    os_product: Literal["windows", "linux", "macos"] | None = None
    events: list[ProcessEvent] = Field(max_length=500)


class AntivirusEvent(BaseModel):
    """Something the endpoint's own antivirus reported."""

    agent_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(default="", max_length=256)
    product: str = Field(default="", max_length=64)
    event_key: str = Field(min_length=1, max_length=128)
    status: Literal[
        "detected", "cleaned", "quarantined", "removed", "blocked", "allowed",
        "no_action", "not_found", "failed", "protection_off",
    ]
    threat_name: str = Field(default="", max_length=4096)
    category: str = Field(default="", max_length=4096)
    severity: Literal["critical", "high", "medium", "low", "unknown"] = "unknown"
    resource: str = Field(default="", max_length=4096)
    process_name: str = Field(default="", max_length=4096)
    username: str = Field(default="", max_length=4096)
    occurred_at: str


class KillProcessRequest(BaseModel):
    include_children: bool = False


class RuleTestRequest(BaseModel):
    rule_type: str
    rule_content: str
    sample_text: str | None = None
    event_id: int | None = None
    telemetry: dict = Field(default_factory=dict)


class EndpointHeartbeat(BaseModel):
    device_id: str
    device_name: str
    username: str
    os_version: str
    domain_name: str = ""


class AgentHeartbeat(BaseModel):
    agent_id: str
    hostname: str
    ip_address: str
    os_version: str
    elevated: bool | None = None
    isolated: bool | None = None
    process_monitoring: str | None = None


class CommandRequest(BaseModel):
    filepath: str
    action: str
    event_id: int | None = None
    target_path: str | None = None


class QuarantineActionRequest(BaseModel):
    target_path: str | None = None


class AgentCommandResult(BaseModel):
    status: str
    quarantine_id: str | None = None
    vault_path: str | None = None
    sha256: str | None = None
    original_path: str | None = None
    file_name: str | None = None
    file_size: int | None = None
    agent_id: str = ""
    hostname: str = ""
    details: str | None = None


class AnalystLogin(BaseModel):
    email: str
    password: str

