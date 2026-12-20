"""Agent settings, read from the shared ../.env file (environment variables win)."""
import ipaddress
import socket
from pathlib import Path
from typing import Literal

from pydantic import SecretStr, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

AGENT_DIR = Path(__file__).resolve().parents[1]  # .../agent
ROOT_DIR = AGENT_DIR.parent  # repository root

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse_cidrs(value: str) -> list[Network]:
    return [ipaddress.ip_network(p.strip(), strict=True) for p in value.split(",") if p.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=ROOT_DIR / ".env", extra="ignore")

    # ── identity & security ──
    agent_id: str = Field(default_factory=lambda: f"agent-{socket.gethostname().lower()}", alias="XENONET_AGENT_ID")
    port: int = Field(8100, alias="XENONET_AGENT_PORT")
    internal_token: str = Field(..., alias="XENONET_INTERNAL_TOKEN", min_length=16)
    ingest_key: str = Field(..., alias="XENONET_AGENT_INGEST_KEY", min_length=16)
    backend_url: str = Field("http://127.0.0.1:5000", alias="XENONET_BACKEND_URL")

    # ── data source ──
    # simulation: synthetic traffic (clearly labelled), no privileges needed
    # live:       real packets via Scapy + Npcap, needs administrator rights
    # replay:     read a .pcap/.pcapng file through the same pipeline
    mode: Literal["simulation", "live", "replay"] = Field("simulation", alias="XENONET_AGENT_MODE")
    capture_iface: str = Field("", alias="XENONET_CAPTURE_IFACE")  # empty = Scapy's default route interface
    bpf_filter: str = Field("ip", alias="XENONET_BPF_FILTER")  # IPv4 only for now
    pcap_path: str = Field("", alias="XENONET_PCAP_PATH")
    replay_realtime: bool = Field(False, alias="XENONET_REPLAY_REALTIME")
    sim_anomalies: bool = Field(True, alias="XENONET_SIM_ANOMALIES")

    # ── flow building ──
    flow_idle_timeout: float = Field(30.0, alias="XENONET_FLOW_IDLE_TIMEOUT", gt=0)
    flow_active_timeout: float = Field(120.0, alias="XENONET_FLOW_ACTIVE_TIMEOUT", gt=0)
    max_active_flows: int = Field(100_000, alias="XENONET_MAX_ACTIVE_FLOWS", gt=0)
    window_seconds: int = Field(60, alias="XENONET_WINDOW_SECONDS", gt=0)

    # ── transport ──
    send_interval: float = Field(3.0, alias="XENONET_SEND_INTERVAL", gt=0)
    metrics_interval: float = Field(5.0, alias="XENONET_METRICS_INTERVAL", gt=0)
    batch_max_flows: int = Field(1000, alias="XENONET_BATCH_MAX_FLOWS", gt=0, le=5000)
    buffer_dir: Path = Field(AGENT_DIR / "buffer", alias="XENONET_BUFFER_DIR")
    # Milestone 9: active lab blocks (so expiry survives restarts)
    containment_state: Path = Field(AGENT_DIR / "state" / "containment.json", alias="XENONET_CONTAINMENT_STATE")
    buffer_max_mb: int = Field(50, alias="XENONET_BUFFER_MAX_MB", gt=0)

    # ── networks ──
    # "Internal" hosts get per-host behaviour windows. Default: private ranges.
    local_cidrs: str = Field("10.0.0.0/8,172.16.0.0/12,192.168.0.0/16", alias="XENONET_LOCAL_CIDRS")
    # Only IPs inside these may ever be restricted (Milestone 9).
    lab_cidrs: str = Field("192.168.56.0/24", alias="XENONET_LAB_CIDRS")
    # Networks you own/are authorized to ARP-sweep. Default: only the VirtualBox lab.
    sweep_cidrs: str = Field("192.168.56.0/24", alias="XENONET_SWEEP_CIDRS")

    # ── VirtualBox lab (Milestone 6): the lab VM's test account, used only by
    #    `python -m xenonet_agent.lab` for the legitimate-SSH and failed-login scenarios ──
    lab_ssh_user: str = Field("labuser", alias="XENONET_LAB_SSH_USER")
    lab_ssh_password: SecretStr = Field(SecretStr(""), alias="XENONET_LAB_SSH_PASSWORD")
    lab_ssh_key: str = Field("", alias="XENONET_LAB_SSH_KEY")  # private-key file for the lab account

    # ── discovery & probes (Milestone 3) ──
    discovery_enabled: bool = Field(True, alias="XENONET_DISCOVERY_ENABLED")  # passive ARP-table reading
    discovery_interval: float = Field(60.0, alias="XENONET_DISCOVERY_INTERVAL", ge=15)
    probe_targets: str = Field("gateway,1.1.1.1", alias="XENONET_PROBE_TARGETS")  # "gateway" = default gateway
    probe_interval: float = Field(60.0, alias="XENONET_PROBE_INTERVAL", ge=15)

    @field_validator("probe_targets")
    @classmethod
    def _validate_probe_targets(cls, value: str) -> str:
        from xenonet_agent.validation import validate_target

        for t in value.split(","):
            if t.strip() and t.strip() != "gateway":
                validate_target(t.strip())
        return value

    @property
    def probe_target_list(self) -> list[str]:
        return [t.strip() for t in self.probe_targets.split(",") if t.strip()]

    @property
    def sweep_networks(self) -> list[Network]:
        return _parse_cidrs(self.sweep_cidrs)

    @field_validator("lab_cidrs", "local_cidrs", "sweep_cidrs")
    @classmethod
    def _validate_cidrs(cls, value: str) -> str:
        _parse_cidrs(value)  # fail at startup, not during an incident
        return value

    @property
    def lab_networks(self) -> list[Network]:
        return _parse_cidrs(self.lab_cidrs)

    @property
    def local_networks(self) -> list[Network]:
        """Configured ranges PLUS the subnets this machine is attached to.
        (Many campus/ISP networks use addresses outside the private ranges.)"""
        from xenonet_agent.netinfo import own_networks

        nets = _parse_cidrs(self.local_cidrs)
        for n in own_networks():
            if not any(n["network"].subnet_of(x) for x in nets if x.version == n["network"].version):
                nets.append(n["network"])
        return nets


settings = Settings()
FEATURE_SPEC_PATH = ROOT_DIR / "shared" / "feature_spec.json"
