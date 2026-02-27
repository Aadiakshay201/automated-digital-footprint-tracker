import subprocess
import time
import re
import sys

print("Starting SSH Tunnel to localhost.run on port 8000...")
process = subprocess.Popen(
    ["ssh", "-o", "StrictHostKeyChecking=no", "-R", "80:localhost:8000", "nokey@localhost.run"],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True
)

url_found = False
for line in process.stdout:
    # "tunneled with tls termination, https://xxxx.lhr.life"
    if "https://" in line and ".lhr" in line:
        match = re.search(r"https://[A-Za-z0-9\-]+\.lhr\.life", line)
        if match:
            print(f"\nSUCCESS! PUBLIC URL: {match.group(0)}")
            url_found = True
            break
    elif "https://" in line and ".localhost.run" in line:
        match = re.search(r"https://[A-Za-z0-9\-]+\.localhost\.run", line)
        if match:
            print(f"\nSUCCESS! PUBLIC URL: {match.group(0)}")
            url_found = True
            break

if not url_found:
    print("Could not find the URL. The tunnel might have failed or the service is down.")

try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    process.terminate()
