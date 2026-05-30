"""
Log Ingestor
=============
Downloads the UNSW-NB15 dataset (or loads local CSV) and streams
records into the database to simulate live log ingestion.
"""
import asyncio
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
from pathlib import Path

from config import DATA_DIR, FEATURE_COLUMNS
from db import database, logs_table

# ── Column mapping from UNSW-NB15 → our schema ────────
UNSW_COL_MAP = {
    "srcip": "src_ip",
    "dstip": "dst_ip",
    "sport": "src_port",
    "dsport": "dst_port",
    "proto": "protocol",
    "service": "service",
    "dur": "dur",
    "Spkts": "spkts",
    "Dpkts": "dpkts",
    "Sbytes": "sbytes",
    "Dbytes": "dbytes",
    "rate": "rate",
    "sttl": "sttl",
    "dttl": "dttl",
    "Sload": "sload",
    "Dload": "dload",
    "Sinpkt": "sinpkt",
    "Dinpkt": "dinpkt",
    "Sjit": "sjit",
    "Djit": "djit",
    "ct_srv_src": "ct_srv_src",
    "ct_dst_sport_ltm": "ct_dst_sport_ltm",
    "Label": "label",
    "attack_cat": "attack_cat",
}


def generate_synthetic_logs(n: int = 5000) -> pd.DataFrame:
    """
    Generate synthetic network logs when no real dataset is available.
    Creates a mix of normal traffic and anomalous patterns.
    """
    np.random.seed(42)
    normal_count = int(n * 0.92)
    anomaly_count = n - normal_count

    # ── Normal traffic ─────────────────────────────────
    normal = pd.DataFrame({
        "src_ip": [f"192.168.1.{np.random.randint(2,254)}" for _ in range(normal_count)],
        "dst_ip": [f"10.0.0.{np.random.randint(1,50)}" for _ in range(normal_count)],
        "src_port": np.random.randint(1024, 65535, normal_count),
        "dst_port": np.random.choice([80, 443, 22, 53, 8080, 3306], normal_count),
        "protocol": np.random.choice(["tcp", "udp", "icmp"], normal_count, p=[0.7, 0.25, 0.05]),
        "service": np.random.choice(["http", "https", "dns", "ssh", "ftp", "-"], normal_count),
        "dur": np.random.exponential(0.5, normal_count),
        "spkts": np.random.poisson(8, normal_count),
        "dpkts": np.random.poisson(6, normal_count),
        "sbytes": np.random.lognormal(6, 1.5, normal_count).astype(int),
        "dbytes": np.random.lognormal(7, 1.5, normal_count).astype(int),
        "rate": np.random.exponential(50, normal_count),
        "sttl": np.random.choice([62, 64, 128, 254], normal_count),
        "dttl": np.random.choice([62, 64, 128, 252], normal_count),
        "sload": np.random.exponential(5000, normal_count),
        "dload": np.random.exponential(8000, normal_count),
        "sinpkt": np.random.exponential(20, normal_count),
        "dinpkt": np.random.exponential(25, normal_count),
        "sjit": np.random.exponential(5, normal_count),
        "djit": np.random.exponential(5, normal_count),
        "ct_srv_src": np.random.poisson(3, normal_count),
        "ct_dst_sport_ltm": np.random.poisson(2, normal_count),
        "label": "Normal",
        "attack_cat": "Normal",
    })

    # ── Anomalous traffic (simulating various attacks) ─
    attack_types = ["DoS", "Exploits", "Reconnaissance", "Backdoor", "Shellcode"]
    anomalous = pd.DataFrame({
        "src_ip": [f"{np.random.randint(1,223)}.{np.random.randint(0,255)}.{np.random.randint(0,255)}.{np.random.randint(1,254)}" for _ in range(anomaly_count)],
        "dst_ip": [f"10.0.0.{np.random.randint(1,50)}" for _ in range(anomaly_count)],
        "src_port": np.random.randint(1024, 65535, anomaly_count),
        "dst_port": np.random.choice([80, 443, 22, 445, 3389, 4444, 1433], anomaly_count),
        "protocol": np.random.choice(["tcp", "udp", "icmp"], anomaly_count, p=[0.8, 0.1, 0.1]),
        "service": np.random.choice(["http", "https", "ssh", "ftp", "-"], anomaly_count),
        "dur": np.random.exponential(5, anomaly_count),              # longer sessions
        "spkts": np.random.poisson(80, anomaly_count),               # way more packets
        "dpkts": np.random.poisson(3, anomaly_count),                # asymmetric
        "sbytes": np.random.lognormal(10, 2, anomaly_count).astype(int),  # massive payloads
        "dbytes": np.random.lognormal(4, 1, anomaly_count).astype(int),
        "rate": np.random.exponential(500, anomaly_count),           # high rate
        "sttl": np.random.choice([15, 30, 255], anomaly_count),      # unusual TTLs
        "dttl": np.random.choice([15, 30, 252], anomaly_count),
        "sload": np.random.exponential(50000, anomaly_count),        # high load
        "dload": np.random.exponential(1000, anomaly_count),
        "sinpkt": np.random.exponential(2, anomaly_count),           # rapid-fire
        "dinpkt": np.random.exponential(100, anomaly_count),
        "sjit": np.random.exponential(50, anomaly_count),            # jitter anomaly
        "djit": np.random.exponential(50, anomaly_count),
        "ct_srv_src": np.random.poisson(25, anomaly_count),          # many connections
        "ct_dst_sport_ltm": np.random.poisson(20, anomaly_count),
        "label": "Anomaly",
        "attack_cat": np.random.choice(attack_types, anomaly_count),
    })

    df = pd.concat([normal, anomalous], ignore_index=True).sample(frac=1, random_state=42)

    # Assign timestamps spread over the last 24 hours
    base_time = datetime.now() - timedelta(hours=24)
    df["timestamp"] = [base_time + timedelta(seconds=i * (86400 / len(df))) for i in range(len(df))]
    df["anomaly_score"] = None
    df["is_flagged"] = False
    df["processed"] = False

    return df


def load_unsw_csv(path: Path) -> pd.DataFrame:
    """Load a real UNSW-NB15 CSV file and normalize columns."""
    df = pd.read_csv(path, low_memory=False)

    # Try to map columns
    rename = {}
    for orig, mapped in UNSW_COL_MAP.items():
        # case-insensitive matching
        matches = [c for c in df.columns if c.lower() == orig.lower()]
        if matches:
            rename[matches[0]] = mapped
    df = df.rename(columns=rename)

    # Ensure all required columns exist
    for col in FEATURE_COLUMNS:
        if col not in df.columns:
            df[col] = 0

    base_time = datetime.now() - timedelta(hours=24)
    df["timestamp"] = [base_time + timedelta(seconds=i * (86400 / len(df))) for i in range(len(df))]

    if "label" not in df.columns:
        df["label"] = "Unknown"
    if "attack_cat" not in df.columns:
        df["attack_cat"] = "Unknown"

    df["anomaly_score"] = None
    df["is_flagged"] = False
    df["processed"] = False

    return df


async def ingest_dataframe(df: pd.DataFrame, batch_size: int = 500):
    """Insert a DataFrame into the logs table in batches."""
    records = df.to_dict(orient="records")

    # Select only columns that exist in our schema
    valid_cols = {c.name for c in logs_table.columns if c.name != "id"}

    for i in range(0, len(records), batch_size):
        batch = records[i:i + batch_size]
        clean_batch = [{k: v for k, v in r.items() if k in valid_cols} for r in batch]
        # Replace NaN with None
        for rec in clean_batch:
            for k, v in rec.items():
                if isinstance(v, float) and np.isnan(v):
                    rec[k] = None
        await database.execute_many(logs_table.insert(), clean_batch)

    return len(records)


async def get_unprocessed_logs(limit: int = 500) -> list[dict]:
    """Fetch logs that haven't been scored by the ML model yet."""
    query = logs_table.select().where(logs_table.c.processed == False).limit(limit)
    return [dict(r._mapping) for r in await database.fetch_all(query)]


async def mark_logs_processed(log_ids: list[int], scores: list[float], threshold: float):
    """Update logs with anomaly scores and flag those above threshold."""
    for log_id, score in zip(log_ids, scores):
        flagged = score < threshold  # isolation forest: more negative = more anomalous
        await database.execute(
            logs_table.update().where(logs_table.c.id == log_id).values(
                anomaly_score=float(score),
                is_flagged=flagged,
                processed=True,
            )
        )
