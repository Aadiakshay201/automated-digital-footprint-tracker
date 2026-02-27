import subprocess
import time
import re

print("Starting Cloudflare Tunnel on port 8000...")
process = subprocess.Popen(
    ["cloudflared", "tunnel", "--url", "http://localhost:8000"],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True
)

url_found = False
for line in process.stdout:
    # TryCloudflare prints URLs containing "trycloudflare.com"
    if "trycloudflare.com" in line:
        match = re.search(r"https://[A-Za-z0-9\-]+\.trycloudflare\.com", line)
        if match:
            print(f"\nSUCCESS! PUBLIC URL: {match.group(0)}")
            url_found = True
            break

if not url_found:
    print("Could not find the TryCloudflare URL in the output.")

# Keep it running
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    process.terminate()
