from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NETPROOF_", env_file=ROOT / ".env", extra="ignore")

    database_url: str
    rpc_url: str = "http://127.0.0.1:8545"
    chain_id: int = 31337
    contract_address: str = ""
    # Unset on a Hardhat node, which signs for its own unlocked accounts.
    anchorer_key: str = ""
    anchorer_address: str = ""
    anchor_interval_s: int = 15
    anchor_max_batch: int = 1024
    model_dir: Path = ROOT / "models"
    max_pcap_bytes: int = 50_000_000
    max_flows_per_request: int = 5000
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
