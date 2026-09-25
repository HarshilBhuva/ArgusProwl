import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns

# 1. Set Academic Styling
plt.rcParams.update({
    'font.size': 12, 
    'font.family': 'serif',
    'axes.titlesize': 14,
    'axes.labelsize': 12
})

# 2. Define the Matrix Axes (18-cell sweep)
intervals = [15, 30, 60]
jitters = [0.0, 0.1, 0.25, 0.5, 0.75, 1.0]

# 3. Inject Mock Data (Model Confidence Scores)
# Rows represent Intervals (15, 30, 60)
# Columns represent Jitters (0.0 to 1.0)
# High confidence (>0.75) means C2 was DETECTED. Low means EVADED.
mock_scores = np.array([
    [0.99, 0.95, 0.88, 0.76, 0.60, 0.45],  # 15s interval (Breaks at 0.75 jitter)
    [0.97, 0.90, 0.79, 0.55, 0.40, 0.30],  # 30s interval (Breaks at 0.50 jitter)
    [0.85, 0.75, 0.60, 0.40, 0.25, 0.15]   # 60s interval (Breaks at 0.25 jitter)
])

# 4. Initialize the Figure
fig, ax = plt.subplots(figsize=(8, 6), dpi=300)

# 5. Draw the Heatmap
# We transpose the matrix (.T) so Jitter is on the Y-axis and Interval is on the X-axis
sns.heatmap(
    mock_scores.T,  
    annot=True,           # Display the exact probability in each cell
    fmt=".2f",            # Format to 2 decimal places
    cmap="coolwarm",      # Blue = Evaded, Red = Detected
    xticklabels=intervals,
    yticklabels=jitters,
    cbar_kws={'label': 'Model Confidence (C2 Probability)'},
    vmin=0.0, vmax=1.0,
    ax=ax
)

# 6. Format Axes
ax.invert_yaxis() # Put 0.0 jitter at the bottom
ax.set_xlabel("Beacon Interval (seconds)", fontweight='bold')
ax.set_ylabel("Injected Jitter (Ratio)", fontweight='bold')
ax.set_title("The Attacker Tax: Detection Boundary Matrix", pad=20, fontweight='bold')

# 7. Overlay the Decision Boundary Contour (The 0.75 Threshold)
# This draws a dashed line exactly where the model flips from "Detected" to "Evaded"
X, Y = np.meshgrid(np.arange(len(intervals)), np.arange(len(jitters)))
ax.contour(X + 0.5, Y + 0.5, mock_scores.T, levels=[0.75], colors='black', linewidths=2, linestyles='dashed')

# Add a custom legend for the boundary line
ax.plot([], [], color='black', linestyle='dashed', linewidth=2, label='Detection Threshold (0.75)')
ax.legend(loc='lower left', framealpha=1.0)

# 8. Export for the Academic Paper
plt.tight_layout()
plt.savefig("attacker_tax_boundary.pdf", format='pdf', bbox_inches='tight')
plt.savefig("attacker_tax_boundary.png", format='png', bbox_inches='tight')

print("[+] Generated attacker_tax_boundary.pdf and .png")
