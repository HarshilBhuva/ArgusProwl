import clickhouse_connect
import pandas as pd

# Connect to ClickHouse
client = clickhouse_connect.get_client(host='localhost', port=8123, username='default', password='')

query = """
SELECT
    interval,
    jitter,
    count() as flow_count,
    round(avg(delta_t), 2) as mean_dt,
    round(quantile(0.50)(delta_t), 2) as p50_dt,
    round(quantile(0.90)(delta_t), 2) as p90_dt,
    round(quantile(0.99)(delta_t), 2) as p99_dt,
    round(max(delta_t), 2) as max_dt
FROM flow_features
GROUP BY interval, jitter
ORDER BY interval ASC, jitter ASC
"""

result = client.query(query)
df = pd.DataFrame(result.result_rows, columns=result.column_names)

print("=== EMPIRICAL LATENCY DISTRIBUTION ACROSS SWEEP MATRIX ===")
print(df.to_string(index=False))

# Calculate empirical tail cost relative to p50 baseline
df['c_op_mean_rel'] = (df['mean_dt'] - df.groupby('interval')['mean_dt'].transform('first')) / df.groupby('interval')['mean_dt'].transform('first')
df['c_op_p99_rel'] = (df['p99_dt'] - df.groupby('interval')['p50_dt'].transform('first')) / df.groupby('interval')['p50_dt'].transform('first')

df.to_csv("runs/empirical_percentiles.csv", index=False)
print("\n[+] Empirical percentiles saved to runs/empirical_percentiles.csv")
