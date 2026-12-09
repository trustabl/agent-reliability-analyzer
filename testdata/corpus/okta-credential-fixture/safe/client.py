import os
import requests

TOKEN = os.environ["CRM_TOKEN"]
r = requests.get("https://crm.example.test", headers={"Authorization": f"Bearer {TOKEN}", "X-API-Key": os.getenv("KEY", "")})
