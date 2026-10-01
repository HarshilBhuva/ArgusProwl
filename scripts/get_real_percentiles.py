import clickhouse_connect
import pandas as pd
import numpy as np

# Connect to the correct database
client = clickhouse_connect.get_client(host='localhost', port=8123, database='argusprowl')

print("[*] Fetching raw C2 timestamps from ClickHouse...")
res = client.query("SELECT ts FROM raw_zeek_ssl WHERE id_resp_h = '1.1.1.1' ORDER BY ts ASC")
df = pd.DataFrame(res.result_rows, columns=['ts'])

# Convert to datetime and calculate delta_t in seconds
df['ts'] = pd.to_datetime(df['ts'])
df['delta_t'] = df['ts'].diff().dt.total_seconds()

# Drop the very first packet (NaN delta_t)
df = df.dropna()

# The maximum theoretical interval in our sweep is 30s + 1.0 jitter = 60s.
# Therefore, any gap larger than ~75 seconds represents the boundary between two different sweep cells.
df['run_boundary'] = df['delta_t'] > 75
df['run_id'] = df['run_boundary'].cumsum()

# Group by the reconstructed run IDs and calculate the percentiles
stats = df.groupby('run_id')['delta_t'].agg(
    conn_count='count',
    mean_dt=lambda x: round(x.mean(), 2),
    p50=lambda x: round(x.quantile(0.50), 2),
    p90=lambda x: round(x.quantile(0.90), 2),
    p99=lambda x: round(x.quantile(0.99), 2),
    max_dt=lambda x: round(x.max(), 2)
).reset_index()

# The 7-hour sweep was exactly 18 runs. Let's look at the most recent 18 blocks of traffic.
sweep_stats = stats.tail(18).copy()

print("\n=== EMPIRICAL LATENCY PERCENTILES (LAST 18 RUNS) ===")
print(sweep_stats.to_string(index=False))
