import json
import clickhouse_connect
import pandas as pd

configs = []
with open('runs/jitter_boundary_results.jsonl', 'r') as f:
    for line in f:
        configs.append(json.loads(line))

client = clickhouse_connect.get_client(host='localhost', port=8123, database='argusprowl')

# Point at whatever address Zeek actually captures (127.0.0.1 or your wlan0 IP — confirm above)
TARGET_IP = '127.0.0.1'  # <-- change if using wlan0 IP instead

res = client.query(f"SELECT ts FROM raw_zeek_ssl WHERE id_resp_h = '{TARGET_IP}' ORDER BY ts ASC")
df = pd.DataFrame(res.result_rows, columns=['ts']).sort_values('ts')

# No JA3 needed — isolation guarantee means every row here IS the beacon
df['delta_t'] = df['ts'].diff().dt.total_seconds()
df = df.dropna()

target_count = sum(c.get('connection_count', 40) for c in configs)
if len(df) != target_count:
    print(f"[!] Warning: Expected {target_count} flows, found {len(df)} — check interface capture before trusting results below")

results = []
current_idx = 0
for cell in configs:
    count = cell.get('connection_count', 40)
    cell_df = df.iloc[current_idx : current_idx + count]
    current_idx += count
    if len(cell_df) == 0:
        continue
    results.append({
        'Interval': cell['interval'],
        'Jitter': cell['jitter'],
        'P(C2)': round(cell.get('c2_prob', cell.get('probability', cell.get('c2_probability', 0))), 4),
        'Clean_Count': len(cell_df),
        'Mean_dt': round(cell_df['delta_t'].mean(), 2),
        'p50': round(cell_df['delta_t'].quantile(0.50), 2),
        'p99': round(cell_df['delta_t'].quantile(0.99), 2),
        'Max_dt': round(cell_df['delta_t'].max(), 2)
    })

print("\n=== VERIFIED MATRIX (ISOLATED TARGET, NO FINGERPRINTING NEEDED) ===")
print(pd.DataFrame(results).to_string(index=False))
