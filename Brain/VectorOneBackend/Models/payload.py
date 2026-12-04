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

