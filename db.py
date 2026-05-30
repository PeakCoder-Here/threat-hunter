"""
Database layer — SQLAlchemy models + async helpers.
Uses SQLite for portability; swap DATABASE_URL for PostgreSQL in prod.
"""
import sqlalchemy as sa
from sqlalchemy import MetaData
from databases import Database
from config import DATABASE_URL

metadata = MetaData()

# ── Raw ingested logs ──────────────────────────────────
logs_table = sa.Table(
    "logs", metadata,
    sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
    sa.Column("timestamp", sa.DateTime, index=True),
    sa.Column("src_ip", sa.String(45)),
    sa.Column("dst_ip", sa.String(45)),
    sa.Column("src_port", sa.Integer),
    sa.Column("dst_port", sa.Integer),
    sa.Column("protocol", sa.String(10)),
    sa.Column("service", sa.String(30)),
    sa.Column("dur", sa.Float),
    sa.Column("spkts", sa.Integer),
    sa.Column("dpkts", sa.Integer),
    sa.Column("sbytes", sa.Integer),
    sa.Column("dbytes", sa.Integer),
    sa.Column("rate", sa.Float),
    sa.Column("sttl", sa.Integer),
    sa.Column("dttl", sa.Integer),
    sa.Column("sload", sa.Float),
    sa.Column("dload", sa.Float),
    sa.Column("sinpkt", sa.Float),
    sa.Column("dinpkt", sa.Float),
    sa.Column("sjit", sa.Float),
    sa.Column("djit", sa.Float),
    sa.Column("ct_srv_src", sa.Integer),
    sa.Column("ct_dst_sport_ltm", sa.Integer),
    sa.Column("label", sa.String(20)),         # ground truth if available
    sa.Column("attack_cat", sa.String(30)),     # attack category
    sa.Column("anomaly_score", sa.Float),       # ML score (filled post-detection)
    sa.Column("is_flagged", sa.Boolean, default=False),
    sa.Column("processed", sa.Boolean, default=False),
)

# ── Alerts raised by ML detector ──────────────────────
alerts_table = sa.Table(
    "alerts", metadata,
    sa.Column("id", sa.Integer, primary_key=True, autoincrement=True),
    sa.Column("created_at", sa.DateTime, server_default=sa.func.now()),
    sa.Column("log_id", sa.Integer, sa.ForeignKey("logs.id")),
    sa.Column("src_ip", sa.String(45)),
    sa.Column("dst_ip", sa.String(45)),
    sa.Column("anomaly_score", sa.Float),
    sa.Column("severity", sa.String(10)),       # low / medium / high / critical
    sa.Column("status", sa.String(20), default="open"),  # open / investigating / resolved
    sa.Column("agent_report", sa.Text),         # markdown report from agents
    sa.Column("threat_intel", sa.Text),         # JSON blob from threat intel lookup
    sa.Column("remediation_cmd", sa.Text),      # generated blocking command
)

database = Database(DATABASE_URL)

async def init_db():
    engine = sa.create_engine(DATABASE_URL.replace("+aiosqlite", "") if "+aiosqlite" in DATABASE_URL else DATABASE_URL)
    metadata.create_all(engine)
    engine.dispose()
    await database.connect()

async def shutdown_db():
    await database.disconnect()
