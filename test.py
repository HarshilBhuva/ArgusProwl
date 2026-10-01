import json

print(f"{'Interval':>8} | {'Jitter':>6} | {'Conn Count':>10} | {'Mean dt':>8} | {'CV':>7} | {'P(C2)':>7}")
print("-" * 60)
with open("runs/jitter_boundary_results.jsonl") as f:
    for line in f:
        d = json.loads(line)
        print(f"{d.get('interval', 0):8d} | {d.get('jitter', 0):6.2f} | {d.get('connection_count', 0):10d} | {d.get('mean_delta_t', 0):8.2f} | {d.get('cv', 0):7.4f} | {d.get('c2_prob', 0):7.4f}")
