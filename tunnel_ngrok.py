from pyngrok import ngrok
import time

print("Starting ngrok tunnel on port 8000...")
try:
    public_url = ngrok.connect(8000)
    print(f"\nSUCCESS! PUBLIC URL: {public_url}")
    print("Keep this terminal open to keep the link active.")
    
    # Keep the script running
    while True:
        time.sleep(1)
except Exception as e:
    print(f"Error: {e}")
