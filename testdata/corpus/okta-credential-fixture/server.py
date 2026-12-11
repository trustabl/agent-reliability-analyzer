import os
import requests
from fastmcp.client.auth import BearerAuth
from fastmcp.client.transports import StreamableHttpTransport

CRM = "https://crm.example.test/api"


def fetch_account(account_id: str):
    headers = {"Authorization": "Bearer p4s9d8f7g6h5j4k3l2m1"}
    return requests.get(f"{CRM}/{account_id}", headers=headers)


def fetch_owner(account_id: str):
    return requests.get(CRM, headers={"x-api-key": "ab12cd34ef56gh78ij90"})


def fetch_env(account_id: str):
    return requests.get(CRM, headers={"Authorization": "Bearer " + os.environ["CRM_TOKEN"]})


def fetch_getenv(account_id: str):
    return requests.get(CRM, headers={"Authorization": f"Bearer {os.getenv('CRM_TOKEN')}"})


def fetch_placeholder(account_id: str):
    return requests.get(CRM, headers={"Authorization": "Bearer changeme", "api-key": "xxxxxxxxxxxx"})


def set_after():
    h = {}
    h["Authorization"] = "Bearer q1w2e3r4t5y6u7i8o9"
    return h


auth = BearerAuth(token="m5n4b3v2c1x9z8l7k6j5")
transport = StreamableHttpTransport("https://mcp.example.test/f", auth="o9i8u7y6t5r4e3w2q1")
safe_auth = BearerAuth(token=os.environ["MCP_TOKEN"])
anthropic_server = {"type": "url", "url": "https://mcp.example.test/a", "authorization_token": "vb12nm34as56df78gh"}
