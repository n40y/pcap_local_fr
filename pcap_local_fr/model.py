from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Packet:
    number: int
    timestamp: float | None
    src: str
    dst: str
    protocol: str
    src_port: int | None = None
    dst_port: int | None = None
    syn: bool = False
    ack: bool = False
    retransmitted: bool = False
    http_basic_auth: bool = False
    ftp_request_command: str | None = None
    ftp_request_argument: str | None = None
    ftp_data: bool = False
    ftp_data_command: str | None = None
    ftp_data_command_frame: int | None = None
    ftp_data_bytes: int | None = None
    telnet: bool = False


@dataclass(frozen=True)
class Finding:
    id: str
    rule: str
    severity: str
    title: str
    description: str
    evidence_frames: tuple[int, ...]
    metadata: dict[str, Any] = field(default_factory=dict)
