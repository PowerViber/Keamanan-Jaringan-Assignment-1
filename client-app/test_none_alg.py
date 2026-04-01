import base64
import json
from authlib.jose import jwt

print("--- Testing the 'none' Algorithm Vulnerability ---")

fake_header = {'alg': 'none', 'typ': 'JWT'}
fake_payload = {
    'sub': 'fake_admin@mail.com', 
    'iss': 'http://localhost:8080/realms/OIDC-Assignment',
    'roles': ['super_admin']
}

# 2. Base64 encode them exactly as the JWT standard requires
def b64_encode(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode('utf-8')).decode('utf-8').rstrip('=')

header_b64 = b64_encode(fake_header)
payload_b64 = b64_encode(fake_payload)

# 3. Create the JWT with no signature at the end
spoofed_token = f"{header_b64}.{payload_b64}."

print(f"\n[!] Crafted Malicious Token: {spoofed_token}")
print("\nAttempting to force our Flask Application (Authlib) to decode/accept it...")

try:
    # Parse the token without a valid public key (none)
    claims = jwt.decode(spoofed_token, key=None)
    print("\n[X] VULNERABLE! fake token was accecpted")
except Exception as e:
    print(f"\n[✓] SECURE! fake token was rejected")
    print(f"    Error triggered: {type(e).__name__} -> {e}")
    