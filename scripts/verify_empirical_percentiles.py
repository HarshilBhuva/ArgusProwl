import clickhouse_connect
import pandas as pd

# Connect to ClickHouse
client = clickhouse_connect.get_client(host='localhost', port=8123, database='argusprowl')

print("[*] Fetching raw timestamps for 1.1.1.1...")
res = client.query("SELECT ts FROM raw_zeek_ssl WHERE id_resp_h = '1.1.1.1' ORDER BY ts ASC")
df = pd.DataFrame(res.result_rows, columns=['ts'])

df['ts'] = pd.to_datetime(df['ts'])
df['delta_t'] = df['ts'].diff().dt.total_seconds()
df = df.dropna()

# 1. Reconstruct runs using a safe gap threshold (120s is double the max expected 60s interval)
df['run_boundary'] = df['delta_t'] > 120
df['run_id'] = df['run_boundary'].cumsum()

# 2. Extract metrics per run
results = []
for run_id, group in df.groupby('run_id'):
    if len(group) < 10:
        continue  # Skip stray OS noise fragments
        
    raw_p50 = group['delta_t'].quantile(0.50)
    
    # Infer base interval tier from median (5s, 15s, or 30s)
    if raw_p50 < 10:
        base_interval = 5
    elif raw_p50 < 22:
        base_interval = 15
    else:
        base_interval = 30
        
    # 3. Apply the user's bound filter: exclude contamination > (interval * 3)
    upper_bound = base_interval * 3
    clean_group = group[group['delta_t'] < upper_bound]
    
    if len(clean_group) == 0:
        continue
        
    results.append({
        'run_id': run_id,
        'inferred_interval': base_interval,
        'raw_count': len(group),
        'clean_count': len(clean_group),
        'clean_mean': round(clean_group['delta_t'].mean(), 2),
        'clean_p50': round(clean_group['delta_t'].quantile(0.50), 2),
        'clean_p90': round(clean_group['delta_t'].quantile(0.90), 2),
        'clean_p99': round(clean_group['delta_t'].quantile(0.99), 2),
        'clean_max': round(clean_group['delta_t'].max(), 2)
    })

stats_df = pd.DataFrame(results).tail(18)  # Grab the 18 synthetic sweep cells
print("\n=== VERIFIED EMPIRICAL LATENCIES (BOUND-FILTERED) ===")
print(stats_df.to_string(index=False))
